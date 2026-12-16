package egress_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"golang.org/x/sys/unix"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// sourceHost is a third-party source's hostname that only the fake DNS answers: a lookup through
// the system resolver fails.
const sourceHost = "api.source.test"

// countingServer is a loopback HTTP server that answers "ok", closes each connection after its
// response, so that every request dials again, and counts the requests it serves.
type countingServer struct {
	srv  *httptest.Server
	hits atomic.Int32
}

func (s *countingServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)
		w.Header().Set("Connection", "close")
		_, _ = w.Write([]byte("ok"))
	})
}

// serveOn starts a countingServer on ln, or on a new IPv4 loopback listener when ln is nil.
func serveOn(t *testing.T, ln net.Listener) *countingServer {
	t.Helper()
	s := &countingServer{}
	s.srv = httptest.NewUnstartedServer(s.handler())
	if ln != nil {
		_ = s.srv.Listener.Close()
		s.srv.Listener = ln
	}
	s.srv.Start()
	t.Cleanup(s.srv.Close)
	return s
}

// port is the port the server listens on.
func (s *countingServer) port() int {
	a, _ := s.srv.Listener.Addr().(*net.TCPAddr)
	return a.Port
}

// resolvingEgress is an Egress whose third-party requests to sourceHost go to base (a URL whose
// host is sourceHost, so the transport must resolve it), with the fake d as its resolver and o's
// dns options.
func resolvingEgress(t *testing.T, d *egresstest.DNS, o egress.Options, base string) *egress.Egress {
	t.Helper()
	if len(o.ResolverAddrs) == 0 {
		o.ResolverAddrs = []string{d.Addr}
	}
	if o.DNSTimeout == 0 {
		o.DNSTimeout = 200 * time.Millisecond
	}
	if o.RateDNS == 0 {
		o.RateDNS = 1000
	}
	o.ConnectTimeout, o.HTTPTimeout = time.Second, 3*time.Second
	return thirdPartyEgress(t, map[string]string{sourceHost: base}, o)
}

// sourceDo makes one third-party GET of sourceHost through e.
func sourceDo(e *egress.Egress) (egress.ThirdPartyResponse, error) {
	return e.Clients(false, []string{sourceHost}).ThirdParty.Do(context.Background(), sourceGet(sourceHost, "/q"))
}

// resolvingSettings are the dns settings that make the third-party transport resolve source
// hostnames itself.
var resolvingSettings = map[string]egress.Options{
	"configured resolvers": {ConfiguredResolvers: true},
	"tcp only":             {DNSTCPOnly: true},
	"both":                 {ConfiguredResolvers: true, DNSTCPOnly: true},
}

// --- B3: third-party hostnames through nyx's resolver ---

// With dns.resolvers or dns.tcp_only set, a source's hostname is asked of nyx's resolver
// (over TCP only under tcp_only), and the request connects to the address it gives, even a
// loopback one: third-party addresses get no guard.
func TestSourceHostnameIsResolvedThroughNyxsResolver(t *testing.T) {
	t.Parallel()
	for name, o := range resolvingSettings {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := serveOn(t, nil)
			d := egresstest.NewDNS(t)
			d.A(sourceHost, "127.0.0.1")
			e := resolvingEgress(t, d, o, "http://"+sourceHost+":"+strconv.Itoa(srv.port()))
			resp, err := sourceDo(e)
			if err != nil || resp.Status != http.StatusOK || string(resp.Body) != "ok" {
				t.Fatalf("third-party request: %+v, %v; want the source's answer", resp, err)
			}
			if n := d.Count(sourceHost, "A"); n == 0 {
				t.Errorf("the resolver was not asked for %s's address", sourceHost)
			}
			if n := srv.hits.Load(); n != 1 {
				t.Errorf("the source served %d requests, want 1", n)
			}
			if o.DNSTCPOnly {
				assertNoUDP(t, name, d)
			}
		})
	}
}

// listenBothFamilies reserves the same port on IPv4 and IPv6 loopback.
// When refuseIPv4 is set the port refuses connections on IPv4 loopback: see reserveRefusedPort.
func listenBothFamilies(t *testing.T, refuseIPv4 bool) (v4, v6 net.Listener) {
	t.Helper()
	for range 20 {
		l6, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
		if err != nil {
			t.Skipf("no IPv6 loopback: %v", err)
		}
		port := l6.Addr().(*net.TCPAddr).Port
		if refuseIPv4 {
			if reserveRefusedPort(t, port) {
				return nil, l6
			}
		} else if l4, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}); err == nil {
			return l4, l6
		}
		_ = l6.Close()
	}
	t.Skip("no port free on both 127.0.0.1 and ::1")
	return nil, nil
}

// reserveRefusedPort makes port refuse connections on 127.0.0.1, reporting false when it is in
// use there. It keeps the port bound without listening, as egresstest.ClosedAddr does, except on
// macOS, which drops a SYN to such a socket instead of refusing it: there it only checks that the
// port is free.
func reserveRefusedPort(t *testing.T, port int) bool {
	t.Helper()
	if runtime.GOOS == "darwin" {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			return false
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		return true
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	unix.CloseOnExec(fd)
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EADDRINUSE) {
			return false
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return true
}

// A hostname with IPv4 and IPv6 addresses is dialled at its IPv4 address first.
func TestSourceHostnameTriesIPv4First(t *testing.T) {
	t.Parallel()
	l4, l6 := listenBothFamilies(t, false)
	v4, v6 := serveOn(t, l4), serveOn(t, l6)
	d := egresstest.NewDNS(t)
	d.A(sourceHost, "::1", "127.0.0.1")
	e := resolvingEgress(t, d, egress.Options{ConfiguredResolvers: true}, "http://"+sourceHost+":"+strconv.Itoa(v4.port()))
	for range 5 {
		if _, err := sourceDo(e); err != nil {
			t.Fatalf("third-party request: %v", err)
		}
	}
	if n4, n6 := v4.hits.Load(), v6.hits.Load(); n4 != 5 || n6 != 0 {
		t.Errorf("IPv4 served %d and IPv6 %d of 5 requests; want every one at the IPv4 address", n4, n6)
	}
}

// An address that refuses the connection is passed over for the next: here the IPv4 address
// refuses and the IPv6 one answers.
func TestSourceHostnameMovesOnPastARefusedAddress(t *testing.T) {
	t.Parallel()
	_, l6 := listenBothFamilies(t, true)
	v6 := serveOn(t, l6)
	d := egresstest.NewDNS(t)
	d.A(sourceHost, "127.0.0.1", "::1")
	e := resolvingEgress(t, d, egress.Options{ConfiguredResolvers: true}, "http://"+sourceHost+":"+strconv.Itoa(v6.port()))
	if resp, err := sourceDo(e); err != nil || string(resp.Body) != "ok" {
		t.Fatalf("third-party request: %+v, %v; want the IPv6 address's answer", resp, err)
	}
	if n := v6.hits.Load(); n != 1 {
		t.Errorf("the IPv6 address served %d requests, want 1", n)
	}
}

// One family's lookup failing doesn't fail the request when the other gives an address.
func TestSourceHostnameNeedsOnlyOneFamily(t *testing.T) {
	t.Parallel()
	srv := serveOn(t, nil)
	d := egresstest.NewDNS(t)
	d.A(sourceHost, "127.0.0.1")
	d.RcodeType(sourceHost, "AAAA", mdns.RcodeServerFailure)
	e := resolvingEgress(t, d, egress.Options{ConfiguredResolvers: true}, "http://"+sourceHost+":"+strconv.Itoa(srv.port()))
	if resp, err := sourceDo(e); err != nil || string(resp.Body) != "ok" {
		t.Errorf("third-party request with a SERVFAIL for AAAA: %+v, %v; want the IPv4 address's answer", resp, err)
	}
}

// A failed lookup of a source's hostname is the request's error, as an unreachable source is,
// and nothing is sent to the source.
func TestSourceHostnameLookupFailureIsAnError(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		setup func(a, b *egresstest.DNS)
		want  string // in the error, when set
	}{
		"NXDOMAIN": {setup: func(a, b *egresstest.DNS) {
			a.Rcode(sourceHost, mdns.RcodeNameError)
			b.Rcode(sourceHost, mdns.RcodeNameError)
		}},
		"no address": {setup: func(a, b *egresstest.DNS) {
			a.Rcode(sourceHost, mdns.RcodeSuccess)
			b.Rcode(sourceHost, mdns.RcodeSuccess)
		}},
		"SERVFAIL": {setup: func(a, b *egresstest.DNS) {
			a.Rcode(sourceHost, mdns.RcodeServerFailure)
			b.Rcode(sourceHost, mdns.RcodeServerFailure)
		}},
		"every resolver refused": {setup: func(a, b *egresstest.DNS) {
			a.Rcode(sourceHost, mdns.RcodeRefused)
			b.Rcode(sourceHost, mdns.RcodeRefused)
		}, want: "every resolver refused or gave no answer"},
		"timeout": {setup: func(a, b *egresstest.DNS) {
			a.Drop(sourceHost)
			b.Drop(sourceHost)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := serveOn(t, nil)
			a, b := egresstest.NewDNS(t), egresstest.NewDNS(t)
			c.setup(a, b)
			e := resolvingEgress(t, a, egress.Options{ResolverAddrs: []string{a.Addr, b.Addr}, ConfiguredResolvers: true},
				"http://"+sourceHost+":"+strconv.Itoa(srv.port()))
			resp, err := sourceDo(e)
			if err == nil {
				t.Fatalf("a failed lookup gave a response %+v; want an error", resp)
			}
			if c.want != "" && !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %q; want it to say %q", err, c.want)
			}
			if a.Count(sourceHost, "A")+b.Count(sourceHost, "A") == 0 {
				t.Errorf("err = %v, but nyx's resolver was never asked for %s", err, sourceHost)
			}
			if n := srv.hits.Load(); n != 0 {
				t.Errorf("the source served %d requests", n)
			}
		})
	}
}

// A source hostname's lookups wait on the DNS rate limiter that nyx's other queries use.
func TestSourceHostnameLookupsWaitOnTheDNSLimiter(t *testing.T) {
	t.Parallel()
	srv := serveOn(t, nil)
	d := egresstest.NewDNS(t)
	d.A(sourceHost, "127.0.0.1")
	d.A("www.example.com", "192.0.2.10")
	e := resolvingEgress(t, d, egress.Options{ConfiguredResolvers: true, RateDNS: 2},
		"http://"+sourceHost+":"+strconv.Itoa(srv.port()))
	for range 2 { // the limiter's burst of two
		queryOK(t, e.Clients(false, nil).DNS, "www.example.com", mdns.TypeA, "192.0.2.10")
	}
	start := time.Now()
	if _, err := sourceDo(e); err != nil {
		t.Fatalf("third-party request: %v", err)
	}
	if el := time.Since(start); el < 400*time.Millisecond {
		t.Errorf("a source request after the DNS burst was spent took %v; at 2 queries/s its lookup should wait >= 500ms", el)
	}
}

// A source given by IP address is dialled directly: nothing is asked of the resolver.
func TestSourceIPLiteralIsNotLookedUp(t *testing.T) {
	t.Parallel()
	srv := serveOn(t, nil)
	d := egresstest.NewDNS(t)
	e := resolvingEgress(t, d, egress.Options{ConfiguredResolvers: true, DNSTCPOnly: true}, srv.srv.URL)
	if resp, err := sourceDo(e); err != nil || string(resp.Body) != "ok" {
		t.Fatalf("third-party request: %+v, %v", resp, err)
	}
	if n := d.Total(); n != 0 {
		t.Errorf("the resolver received %d queries for an IP-literal source", n)
	}
}

// A source reached through nyx's resolver still negotiates HTTP/2 over TLS.
func TestSourceHostnameKeepsHTTP2(t *testing.T) {
	t.Parallel()
	var (
		mu     sync.Mutex
		protos []int // the HTTP major version of each request
	)
	cert, pool := sourceCert(t, sourceHost)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		protos = append(protos, r.ProtoMajor)
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	d := egresstest.NewDNS(t)
	d.A(sourceHost, "127.0.0.1")
	e := resolvingEgress(t, d, egress.Options{ConfiguredResolvers: true, DNSTCPOnly: true},
		"https://"+sourceHost+":"+strconv.Itoa(portOf(t, srv.Listener.Addr().String())))
	tr := egress.ThirdPartyTransport(e)
	if tr == nil {
		t.Fatal("the third-party client has no *http.Transport")
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if _, err := sourceDo(e); err != nil {
		t.Fatalf("third-party request: %v", err)
	}
	mu.Lock()
	got := append([]int(nil), protos...)
	mu.Unlock()
	if len(got) != 1 || got[0] != 2 {
		t.Errorf("the source saw HTTP major versions %v, want [2]", got)
	}
}

// Without dns.resolvers and dns.tcp_only, the third-party transport dials with the system
// resolver through the plain dialler that records each connection, with HTTP/2 kept, whatever
// resolver or local resolver addresses the Options carry.
func TestThirdPartyTransportWithoutDNSSettingsIsUnchanged(t *testing.T) {
	t.Parallel()
	for name, o := range map[string]egress.Options{
		"test resolvers":       {ResolverAddrs: []string{"127.0.0.1:5300"}, LocalResolverAddr: "127.0.0.1:5301"},
		"local resolver alone": {LocalResolverAddr: "192.168.1.1:53", LocalResolverName: "dns.local_resolver (192.168.1.1:53)"},
	} {
		tr := egress.ThirdPartyTransport(egress.New(o))
		if tr == nil {
			t.Fatalf("%s: the third-party client has no *http.Transport", name)
		}
		if tr.DialContext == nil || !tr.ForceAttemptHTTP2 {
			t.Errorf("%s: DialContext set %v, ForceAttemptHTTP2 %v; want the recording dialler with HTTP/2 kept", name, tr.DialContext != nil, tr.ForceAttemptHTTP2)
		}
	}
}

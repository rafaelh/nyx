package egress_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/scope"
)

// relaySentinels are every error egress attributes to the relay.
var relaySentinels = []error{egress.ErrRelayUnusable, egress.ErrRelayAuth, egress.ErrRelayRefused,
	egress.ErrRelayNoIPv6, egress.ErrRelayFailed}

// worldConfig shapes a relayWorld. Zero values get the defaults each field names.
type worldConfig struct {
	resolvers  int           // resolver addresses, each routed to its own fake DNS server; default 1
	connect    time.Duration // ConnectTimeout; default 300ms
	user, pass string        // the relay credentials in the configuration
	relayAddr  string        // the configured relay address, instead of the fake relay's
}

// relayWorld is an Egress whose Options carry a session with a fake SOCKS5 relay.
//
// Nothing a test reaches is reachable except through the relay: every target destination a test
// names is also mapped (Options.DialMap) to a canary listener, the resolver addresses and the
// local resolver address are canaries the relay routes on to the fake DNS servers, and the
// servers themselves listen on ports egress is never told. A connection that bypasses the relay
// hits a canary, and the test fails when it ends.
type relayWorld struct {
	t     *testing.T
	relay *egresstest.SOCKS5
	sess  *egress.Relay
	opts  egress.Options
	eg    *egress.Egress
	pol   *egress.Policy

	canary    *canary   // where DialMap sends every target destination
	resolvers []*canary // the addresses in ResolverAddrs
	dns       []*egresstest.DNS
	local     *canary // LocalResolverAddr

	mu    sync.Mutex
	downs []error // each onDown call's error
}

// worldResolutions are the names the world's policy resolves.
var worldResolutions = map[string][]netip.Addr{
	"www.example.com":     {addr("192.0.2.10")},
	"v6.example.com":      {addr("2001:db8::10")},
	"two.example.com":     {addr("192.0.2.11"), addr("192.0.2.12")},
	"mixed6.example.com":  {addr("2001:db8::11"), addr("192.0.2.13")},
	"inblock.example.com": {addr("10.0.0.5")},
	"private.example.com": {addr("10.1.0.1")},
	"lo.example.com":      {addr("127.0.0.2")},
}

func newRelayWorld(t *testing.T, c worldConfig) *relayWorld {
	t.Helper()
	if c.resolvers == 0 {
		c.resolvers = 1
	}
	if c.connect == 0 {
		c.connect = 300 * time.Millisecond
	}
	w := &relayWorld{t: t, relay: egresstest.NewSOCKS5(t), canary: newCanary(t, "a target destination")}
	w.local = newCanary(t, "the local resolver")
	var resolverAddrs []string
	for range c.resolvers {
		rc := newCanary(t, "a resolver")
		d := egresstest.NewDNS(t)
		w.relay.Route(rc.addr, d.Addr)
		w.resolvers = append(w.resolvers, rc)
		w.dns = append(w.dns, d)
		resolverAddrs = append(resolverAddrs, rc.addr)
	}
	cfg := config.Relay{Addr: w.relay.AddrPort(), Username: c.user, Password: config.Secret(c.pass)}
	if c.relayAddr != "" {
		cfg.Addr = netip.MustParseAddrPort(c.relayAddr)
	}
	w.sess = egress.NewRelay(cfg, func(err error) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.downs = append(w.downs, err)
	})
	w.opts = egress.Options{
		Relay:             w.sess,
		ResolverAddrs:     resolverAddrs,
		LocalResolverAddr: w.local.addr,
		DialMap:           map[string]string{},
		PublicRanges:      egresstest.DocumentationRanges,
		ConnectTimeout:    c.connect,
		BannerWait:        300 * time.Millisecond,
		HTTPTimeout:       2 * time.Second,
		DNSTimeout:        300 * time.Millisecond,
		RateDNS:           1000, RatePerHost: 1000, RatePerSource: 1000,
	}
	w.eg = egress.New(w.opts)
	w.pol = &egress.Policy{
		Scope: scope.New(scope.Config{
			Roots: []string{"example.com"},
			Netblocks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32"),
				netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("127.0.0.1/32")},
			Resolutions: worldResolutions,
		}),
		Ack:   true,
		Ports: []int{22, 80, 443},
	}
	w.eg.SetPolicy(w.pol)
	return w
}

// relayAddr is the fake relay's host:port, as an error names it.
func (w *relayWorld) relayAddr() string { return w.relay.Addr }

// target makes dest (ip:port, IPv6 bracketed, or host:port) reachable through the relay at the
// loopback server to, and a direct dial of it a canary hit.
func (w *relayWorld) target(dest, to string) {
	w.relay.Route(dest, to)
	w.opts.DialMap[dest] = w.canary.addr
}

// script sets the relay's answer to CONNECTs for dest, and makes a direct dial of it a canary hit.
func (w *relayWorld) script(dest string, a egresstest.Action) {
	w.relay.Script(dest, a)
	w.opts.DialMap[dest] = w.canary.addr
}

func (w *relayWorld) tcp() egress.TargetTCP   { return w.eg.Clients(true, nil).TCP }
func (w *relayWorld) http() egress.TargetHTTP { return w.eg.Clients(true, nil).HTTP }
func (w *relayWorld) dnsc() egress.Resolver   { return w.eg.Clients(false, nil).DNS }

// tls is the TLS client of a probe Egress for a and port, built from the world's Options.
func (w *relayWorld) tls(a netip.Addr, port int) egress.TargetTLS {
	return egress.NewProbe(w.opts, egress.ProbePolicy(a, []string{"tls.example.com"}, []int{port})).TLS
}

func (w *relayWorld) thirdParty(sources ...string) egress.ThirdPartyHTTP {
	return w.eg.Clients(false, sources).ThirdParty
}

// downCalls is every error onDown was called with.
func (w *relayWorld) downCalls() []error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]error(nil), w.downs...)
}

// assertUp fails unless the relay session is still usable and onDown was never called.
func (w *relayWorld) assertUp(what string) {
	w.t.Helper()
	if err := w.sess.Down(); err != nil {
		w.t.Errorf("%s: the relay was marked down: %v", what, err)
	}
	if n := len(w.downCalls()); n != 0 {
		w.t.Errorf("%s: onDown was called %d times, want none", what, n)
	}
}

// assertDown fails unless the session is down with an error wrapping want, and onDown was called
// exactly once with it.
func (w *relayWorld) assertDown(what string, want error) {
	w.t.Helper()
	down := w.sess.Down()
	if !errors.Is(down, want) {
		w.t.Errorf("%s: Down() = %v, want an error wrapping %q", what, down, want)
	}
	calls := w.downCalls()
	if len(calls) != 1 {
		w.t.Errorf("%s: onDown was called %d times, want once", what, len(calls))
		return
	}
	if !errors.Is(calls[0], want) {
		w.t.Errorf("%s: onDown got %v, want an error wrapping %q", what, calls[0], want)
	}
}

// connect is the CONNECT the relay received for dest, if any.
func (w *relayWorld) connect(dest string) (egresstest.Connect, bool) {
	for _, c := range w.relay.Connects() {
		if c.Dest() == dest {
			return c, true
		}
	}
	return egresstest.Connect{}, false
}

// assertConnect fails unless the relay received a CONNECT for host and port with address type
// atyp.
func (w *relayWorld) assertConnect(what string, atyp byte, host string, port int) {
	w.t.Helper()
	dest := net.JoinHostPort(host, strconv.Itoa(port))
	c, ok := w.connect(dest)
	switch {
	case !ok:
		w.t.Errorf("%s: the relay received no CONNECT for %s; it received %v", what, dest, w.relay.Dests())
	case c.Atyp != atyp:
		w.t.Errorf("%s: CONNECT %s has address type %#02x, want %#02x", what, dest, c.Atyp, atyp)
	}
}

// relayErr fails unless err wraps want and names the relay, and res is no result.
func (w *relayWorld) relayErr(what string, res any, err error, want error) {
	w.t.Helper()
	if !errors.Is(err, want) {
		w.t.Errorf("%s: %#v, %v; want an error wrapping %q", what, res, err, want)
		return
	}
	if res != nil {
		w.t.Errorf("%s: a relay error came with a result %#v", what, res)
	}
	if !strings.Contains(err.Error(), w.relayAddr()) {
		w.t.Errorf("%s: %q does not name the relay %s", what, err, w.relayAddr())
	}
}

// canary is a loopback port listening on TCP and UDP that counts whatever reaches it. A TCP
// connection is accepted and closed; a datagram is never answered.
type canary struct {
	addr string
	hits atomic.Int32
}

func newCanary(t *testing.T, what string) *canary {
	t.Helper()
	c := &canary{}
	var lastErr error
	for range 20 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err != nil {
			lastErr = err
			_ = pc.Close()
			continue
		}
		c.addr = pc.LocalAddr().String()
		t.Cleanup(func() { _ = pc.Close(); _ = ln.Close() })
		go func() {
			buf := make([]byte, 2048)
			for {
				if _, _, err := pc.ReadFrom(buf); err != nil {
					return
				}
				c.hits.Add(1)
			}
		}()
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				c.hits.Add(1)
				_ = conn.Close()
			}
		}()
		t.Cleanup(func() {
			if n := c.hits.Load(); n != 0 {
				t.Errorf("%d connections or datagrams bypassed the relay to %s", n, what)
			}
		})
		return c
	}
	t.Fatalf("no loopback port free for both UDP and TCP: %v", lastErr)
	return nil
}

// webServer is a loopback HTTP or HTTPS server that answers "ok" and records the Host header and
// TLS server name of each request.
type webServer struct {
	addr string
	mu   sync.Mutex
	host []string
	sni  []string
}

func newWebServer(t *testing.T, useTLS bool) *webServer {
	t.Helper()
	s := &webServer{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.host = append(s.host, r.Host)
		s.mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	if useTLS {
		srv.TLS = &tls.Config{GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			s.mu.Lock()
			s.sni = append(s.sni, hi.ServerName)
			s.mu.Unlock()
			return nil, nil
		}}
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	s.addr = srv.Listener.Addr().String()
	return s
}

func (s *webServer) seen() (hosts, snis []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.host...), append([]string(nil), s.sni...)
}

// sourceServer is a third-party source served over HTTPS with a certificate for its hostname,
// reachable only through the relay. The world's third-party transport trusts its certificate.
type sourceServer struct {
	mu     sync.Mutex
	protos []int // the HTTP major version of each request
}

func newSourceServer(t *testing.T, w *relayWorld, host string, h2 bool) *sourceServer {
	t.Helper()
	s := &sourceServer{}
	cert, pool := sourceCert(t, host)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.protos = append(s.protos, r.ProtoMajor)
		s.mu.Unlock()
		_, _ = rw.Write([]byte(`{"ok":true}`))
	}))
	srv.EnableHTTP2 = h2
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	w.relay.Route(host+":443", srv.Listener.Addr().String())
	tr := egress.ThirdPartyTransport(w.eg)
	if tr == nil {
		t.Fatal("the third-party client has no *http.Transport")
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return s
}

func (s *sourceServer) requests() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.protos...)
}

// sourceCert is a self-signed certificate for host, valid around the current time, and a pool
// that trusts it.
func sourceCert(t *testing.T, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		DNSNames: []string{host}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// probeServer is a TLS server for tls.example.com that completes handshakes and records the
// server name of each.
func probeServer(t *testing.T) *probeTLSServer {
	t.Helper()
	return startProbeTLSServer(t, &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t, "tls.example.com")}})
}

func loopback(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }

// sourceGet is a GET of path from the third-party source host.
func sourceGet(host, path string) egress.ThirdPartyRequest {
	return egress.ThirdPartyRequest{Method: http.MethodGet, URL: "https://" + host + path}
}

// cancelSoon cancels a context after d.
func cancelSoon(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	time.AfterFunc(d, cancel)
	return ctx
}

package egress_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// With a relay set, every client sends its connections through the relay and nothing else is
// contacted: the target clients, the TLS probe, both resolvers, the third-party client and the
// local resolver. The servers listen only where the relay forwards; every address egress could
// reach directly is a canary.
func TestRelayCarriesEveryClientsConnections(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.target("192.0.2.10:22", loopback(serveTCP(t, sshBanner)))
	web := newWebServer(t, false)
	w.target("192.0.2.10:80", web.addr)
	probe := probeServer(t)
	w.target("192.0.2.20:443", loopback(probe.port))
	w.dns[0].A("www.example.com", "192.0.2.10")
	w.dns[0].TXT("txt.example.com", "hello")
	newSourceServer(t, w, "api.source.test", false)
	ctx := context.Background()

	res, err := w.tcp().Connect(ctx, addr("192.0.2.10"), 22)
	if o, ok := res.(egress.Open); err != nil || !ok || !strings.HasPrefix(string(o.Banner), "SSH-2.0") {
		t.Errorf("port check: %#v, %v; want open with the banner", res, err)
	}
	hres, err := w.http().Get(ctx, egress.Root("www.example.com", "http", 80))
	if r, ok := hres.(egress.Response); err != nil || !ok || string(r.Body) != "ok" {
		t.Errorf("HTTP: %#v, %v; want the page", hres, err)
	}
	tres, err := w.tls(addr("192.0.2.20"), 443).Handshake(ctx, addr("192.0.2.20"), 443, "tls.example.com")
	if _, ok := tres.(egress.TLSCert); err != nil || !ok {
		t.Errorf("TLS probe: %#v, %v; want the certificate", tres, err)
	}
	dres, err := w.dnsc().Query(ctx, "www.example.com", egress.TypeA)
	if err != nil || len(dres.Answers) != 1 || dres.Answers[0].Value != "192.0.2.10" {
		t.Errorf("DNS: %+v, %v; want the A record", dres, err)
	}
	dres, err = w.eg.DNSWithTimeout(time.Second).Query(ctx, "txt.example.com", egress.TypeTXT)
	if err != nil || len(dres.Answers) != 1 || dres.Answers[0].Value != "hello" {
		t.Errorf("DNSWithTimeout: %+v, %v; want the TXT record", dres, err)
	}
	sres, err := w.thirdParty("api.source.test").Do(ctx, sourceGet("api.source.test", "/v1"))
	if err != nil || sres.Status != 200 || string(sres.Body) != `{"ok":true}` {
		t.Errorf("third party: %+v, %v; want the source's answer", sres, err)
	}
	// This machine's resolver is never asked under a relay; whatever the lookups return, the
	// local resolver's canary must stay silent.
	_, _ = w.eg.Local().Addrs(ctx, "www.example.com")
	_, _ = w.eg.Local().PTR(ctx, addr("192.0.2.10"))

	for _, dest := range []string{"192.0.2.10:22", "192.0.2.10:80", "192.0.2.20:443", w.resolvers[0].addr, "api.source.test:443"} {
		if _, ok := w.connect(dest); !ok {
			t.Errorf("the relay received no CONNECT for %s; it received %v", dest, w.relay.Dests())
		}
	}
	if n := w.dns[0].Count("txt.example.com", "TXT"); n != 1 {
		t.Errorf("the resolver behind the relay answered %d TXT queries, want 1", n)
	}
	for _, c := range []*canary{w.canary, w.local, w.resolvers[0]} {
		if n := c.hits.Load(); n != 0 {
			t.Errorf("%d connections bypassed the relay to %s", n, c.addr)
		}
	}
}

// A target connection sends the relay the target's IP address (IPv4 as address type 01, IPv6
// as 04), never its hostname, while the Host header and TLS server name still carry the name.
func TestRelayTargetsAreSentByAddress(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	banner := loopback(serveTCP(t, sshBanner))
	w.target("192.0.2.10:22", banner)
	w.target("[2001:db8::10]:22", banner)
	web := newWebServer(t, false)
	w.target("192.0.2.10:80", web.addr)
	w.target("[2001:db8::10]:80", web.addr)
	secure := newWebServer(t, true)
	w.target("192.0.2.10:443", secure.addr)
	probe := probeServer(t)
	w.target("192.0.2.20:443", loopback(probe.port))
	ctx := context.Background()

	for _, a := range []string{"192.0.2.10", "2001:db8::10"} {
		if res, err := w.tcp().Connect(ctx, addr(a), 22); err != nil || !isOpen(res) {
			t.Errorf("port check of %s: %#v, %v; want open", a, res, err)
		}
	}
	for _, host := range []string{"www.example.com", "v6.example.com"} {
		if res, err := w.http().Get(ctx, egress.Root(host, "http", 80)); err != nil || !isResponse(res) {
			t.Errorf("HTTP to %s: %#v, %v; want a response", host, res, err)
		}
	}
	if res, err := w.http().Get(ctx, egress.Root("www.example.com", "https", 443)); err != nil || !isResponse(res) {
		t.Errorf("HTTPS to www.example.com: %#v, %v; want a response", res, err)
	}
	if res, err := w.tls(addr("192.0.2.20"), 443).Handshake(ctx, addr("192.0.2.20"), 443, "tls.example.com"); err != nil {
		t.Errorf("TLS probe: %#v, %v", res, err)
	}

	w.assertConnect("IPv4 port check", egresstest.AtypIPv4, "192.0.2.10", 22)
	w.assertConnect("IPv6 port check", egresstest.AtypIPv6, "2001:db8::10", 22)
	w.assertConnect("HTTP by an IPv4 address", egresstest.AtypIPv4, "192.0.2.10", 80)
	w.assertConnect("HTTP by an IPv6 address", egresstest.AtypIPv6, "2001:db8::10", 80)
	w.assertConnect("HTTPS", egresstest.AtypIPv4, "192.0.2.10", 443)
	w.assertConnect("TLS probe", egresstest.AtypIPv4, "192.0.2.20", 443)
	for _, c := range w.relay.Connects() {
		if c.Atyp == egresstest.AtypDomain || strings.Contains(c.Host, "example.com") {
			t.Errorf("a target connection sent the relay a hostname: %+v", c)
		}
	}

	hosts, _ := web.seen()
	if len(hosts) != 2 || hosts[0] != "www.example.com" || hosts[1] != "v6.example.com" {
		t.Errorf("HTTP Host headers = %q, want the hostnames", hosts)
	}
	hosts, snis := secure.seen()
	if len(hosts) != 1 || hosts[0] != "www.example.com" || len(snis) != 1 || snis[0] != "www.example.com" {
		t.Errorf("HTTPS Host headers %q and server names %q, want www.example.com", hosts, snis)
	}
	if sni := probe.serverName(t); sni != "tls.example.com" {
		t.Errorf("TLS probe server name = %q, want tls.example.com", sni)
	}
}

// Loopback and private addresses in an in-scope netblock are sent to the relay, which reaches
// them on its own network; the rules that refuse other non-public addresses are unchanged and
// send the relay nothing.
func TestRelayNonPublicAddresses(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	banner := loopback(serveTCP(t, sshBanner))
	w.target("10.0.0.5:22", banner)
	w.target("127.0.0.1:22", banner)
	web := newWebServer(t, false)
	w.target("10.0.0.5:80", web.addr)
	ctx := context.Background()

	for _, a := range []string{"10.0.0.5", "127.0.0.1"} {
		if res, err := w.tcp().Connect(ctx, addr(a), 22); err != nil || !isOpen(res) {
			t.Errorf("port check of %s: %#v, %v; want open", a, res, err)
		}
	}
	if res, err := w.http().Get(ctx, egress.Root("inblock.example.com", "http", 80)); err != nil || !isResponse(res) {
		t.Errorf("HTTP to a private in-scope address: %#v, %v; want a response", res, err)
	}
	w.assertConnect("private port check", egresstest.AtypIPv4, "10.0.0.5", 22)
	w.assertConnect("loopback port check", egresstest.AtypIPv4, "127.0.0.1", 22)
	w.assertConnect("HTTP to a private address", egresstest.AtypIPv4, "10.0.0.5", 80)

	before := w.relay.Accepts()
	for host, kind := range map[string]string{"private.example.com": "private", "lo.example.com": "loopback"} {
		res, err := w.http().Get(ctx, egress.Root(host, "http", 80))
		r, ok := res.(egress.Refused)
		if want := "non-public address (" + kind + ") from public DNS"; err != nil || !ok || !strings.Contains(r.Reason, want) {
			t.Errorf("%s: %#v, %v; want a refusal naming %q", host, res, err, want)
		}
	}
	res, err := w.http().Get(ctx, egress.OriginCheck("www.example.com", "https", addr("169.254.169.254")))
	if r, ok := res.(egress.Refused); err != nil || !ok || !strings.Contains(r.Reason, "non-public address (link-local)") {
		t.Errorf("origin check of a link-local address: %#v, %v; want a non-public refusal", res, err)
	}
	if n := w.relay.Accepts() - before; n != 0 {
		t.Errorf("refused requests reached the relay %d times", n)
	}
}

// A third-party call sends the relay the source's hostname (address type 03). A source the
// policy refuses is refused before anything is dialled.
func TestRelayThirdPartySendsTheSourceHostname(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	newSourceServer(t, w, "api.source.test", false)
	ctx := context.Background()

	if _, err := w.thirdParty("api.source.test").Do(ctx, sourceGet("api.source.test", "/q")); err != nil {
		t.Fatalf("third-party call: %v", err)
	}
	w.assertConnect("third party", egresstest.AtypDomain, "api.source.test", 443)

	before := w.relay.Accepts()
	if _, err := w.thirdParty("www.example.com").Do(ctx, sourceGet("www.example.com", "/")); err == nil {
		t.Error("an in-scope host listed as a source was not refused")
	}
	if _, err := w.thirdParty("api.source.test").Do(ctx, sourceGet("other.source.test", "/")); err == nil {
		t.Error("a host outside the procedure's sources was not refused")
	}
	if n := w.relay.Accepts() - before; n != 0 {
		t.Errorf("refused third-party requests reached the relay %d times", n)
	}
}

// Sources keep getting HTTP/2 when a relay carries the calls.
func TestRelayThirdPartyKeepsHTTP2(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	src := newSourceServer(t, w, "api.source.test", true)
	if _, err := w.thirdParty("api.source.test").Do(context.Background(), sourceGet("api.source.test", "/")); err != nil {
		t.Fatalf("third-party call: %v", err)
	}
	if got := src.requests(); len(got) != 1 || got[0] != 2 {
		t.Errorf("the source saw HTTP major versions %v, want [2]", got)
	}
}

// Without a relay, the third-party transport dials as it always has: straight to the source, with
// no proxy, looking its hostname up through this machine's resolver, and keeping HTTP/2 when the
// source offers it.
func TestThirdPartyTransportWithoutRelayIsUnchanged(t *testing.T) {
	t.Parallel()
	ca := egresstest.NewCA(t)
	var mu sync.Mutex
	var protos []int
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		protos = append(protos, r.ProtoMajor)
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.Leaf(t, []string{"localhost"}, net.IPv4(127, 0, 0, 1), net.IPv6loopback)}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	e := egress.New(egress.Options{RatePerSource: 1000,
		SourceBaseURLs: map[string]string{"api.source.test": "https://localhost:" + strconv.Itoa(portOf(t, srv.Listener.Addr().String()))}})
	tr := egress.ThirdPartyTransport(e)
	if tr == nil {
		t.Fatal("the third-party client has no *http.Transport")
	}
	if tr.Proxy != nil {
		t.Error("without a relay, the third-party transport has a proxy")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	resp, err := e.Clients(false, []string{"api.source.test"}).ThirdParty.Do(context.Background(), sourceGet("api.source.test", "/"))
	if err != nil || string(resp.Body) != "ok" {
		t.Fatalf("third-party call: %+v, %v; want the source's answer", resp, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(protos) != 1 || protos[0] != 2 {
		t.Errorf("the source saw HTTP major versions %v, want [2]", protos)
	}
}

const (
	relayUser = "relay-user-q7k2"
	relayPass = "relay-pass-z9w4"
)

// Credentials are sent (RFC 1929) only when the configuration carries them.
func TestRelayCredentialsAreSentOnlyWhenConfigured(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("configured", func(t *testing.T) {
		t.Parallel()
		w := newRelayWorld(t, worldConfig{user: relayUser, pass: relayPass})
		w.relay.RequireAuth(relayUser, relayPass)
		w.target("192.0.2.10:22", loopback(serveTCP(t, sshBanner)))
		if res, err := w.tcp().Connect(ctx, addr("192.0.2.10"), 22); err != nil || !isOpen(res) {
			t.Fatalf("port check: %#v, %v; want open", res, err)
		}
		ss := w.relay.Sessions()
		if len(ss) != 1 || ss[0].User != relayUser || ss[0].Pass != relayPass {
			t.Errorf("sessions = %+v, want one that authenticated with the configured credentials", ss)
		}
	})

	t.Run("not configured", func(t *testing.T) {
		t.Parallel()
		w := newRelayWorld(t, worldConfig{})
		w.target("192.0.2.10:22", loopback(serveTCP(t, sshBanner)))
		if res, err := w.tcp().Connect(ctx, addr("192.0.2.10"), 22); err != nil || !isOpen(res) {
			t.Fatalf("port check: %#v, %v; want open", res, err)
		}
		for _, s := range w.relay.Sessions() {
			if s.User != "" || s.Pass != "" {
				t.Errorf("credentials %q/%q were sent when none are configured", s.User, s.Pass)
			}
		}
	})

	t.Run("demanded but not configured", func(t *testing.T) {
		t.Parallel()
		w := newRelayWorld(t, worldConfig{})
		w.relay.RequireAuth(relayUser, relayPass)
		w.target("192.0.2.10:22", loopback(serveTCP(t, sshBanner)))
		res, err := w.tcp().Connect(ctx, addr("192.0.2.10"), 22)
		w.relayErr("port check", res, err, egress.ErrRelayUnusable)
		if errors.Is(err, egress.ErrRelayAuth) {
			t.Errorf("a relay demanding credentials nyx wasn't given is unusable, not a rejected login: %v", err)
		}
		for _, s := range w.relay.Sessions() {
			if s.User != "" || s.Pass != "" {
				t.Errorf("credentials %q/%q were sent when none are configured", s.User, s.Pass)
			}
		}
	})
}

// The relay username and password never appear in an error, whatever went wrong, nor in the
// error the session goes down with.
func TestRelayErrorsNeverCarryTheCredentials(t *testing.T) {
	t.Parallel()
	for name, setup := range map[string]func(w *relayWorld){
		"credentials rejected": func(w *relayWorld) { w.relay.RequireAuth(relayUser, "another-password") },
		"username rejected":    func(w *relayWorld) { w.relay.RequireAuth("another-user", relayPass) },
		"no acceptable method": func(w *relayWorld) { w.relay.SetHandshake(egresstest.HandshakeNoAcceptable) },
		"closed after the greeting": func(w *relayWorld) {
			w.relay.SetHandshake(egresstest.HandshakeCloseAfterGreeting)
		},
		"not allowed":     func(w *relayWorld) { w.script("192.0.2.10:22", egresstest.Action{Rep: egresstest.RepNotAllowed}) },
		"general failure": func(w *relayWorld) { w.script("192.0.2.10:22", egresstest.Action{Rep: egresstest.RepGeneralFailure}) },
		"closed after the request": func(w *relayWorld) {
			w.script("192.0.2.10:22", egresstest.Action{Close: true})
		},
		"address type not supported": func(w *relayWorld) {
			w.script("192.0.2.10:22", egresstest.Action{Rep: egresstest.RepAddrNotSupported})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newRelayWorld(t, worldConfig{user: relayUser, pass: relayPass})
			w.relay.RequireAuth(relayUser, relayPass)
			w.opts.DialMap["192.0.2.10:22"] = w.canary.addr
			setup(w)
			ctx := context.Background()
			_, err1 := w.tcp().Connect(ctx, addr("192.0.2.10"), 22)
			_, err2 := w.thirdParty("api.source.test").Do(ctx, sourceGet("api.source.test", "/"))
			errs := append([]error{err1, err2, w.sess.Down()}, w.downCalls()...)
			if err1 == nil {
				t.Errorf("the port check gave no error")
			}
			for _, err := range errs {
				if err == nil {
					continue
				}
				if msg := err.Error(); strings.Contains(msg, relayUser) || strings.Contains(msg, relayPass) {
					t.Errorf("an error carries a credential: %q", msg)
				}
			}
		})
	}
}

func isOpen(r egress.TCPResult) bool      { _, ok := r.(egress.Open); return ok }
func isResponse(r egress.HTTPResult) bool { _, ok := r.(egress.Response); return ok }
func errorsAny(err error, errs []error) bool {
	return slices.ContainsFunc(errs, func(e error) bool { return errors.Is(err, e) })
}

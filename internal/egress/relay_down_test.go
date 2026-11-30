package egress_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// A relay that fails before or during authentication is unusable: the error names the relay
// and is never a port state, the session goes down with it, onDown is called once, and every
// later connection returns that error without contacting the relay. A rejected login is the
// same, as ErrRelayAuth.
func TestRelayUnusable(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		setup func(w *relayWorld)
		cfg   func(t *testing.T) worldConfig
		want  error
	}{
		{name: "can't be reached", cfg: func(t *testing.T) worldConfig {
			t.Helper()
			return worldConfig{relayAddr: closedAddr(t)}
		}, want: egress.ErrRelayUnusable},
		{name: "closes on accept", setup: func(w *relayWorld) { w.relay.SetHandshake(egresstest.HandshakeClose) }, want: egress.ErrRelayUnusable},
		{name: "closes after the greeting", setup: func(w *relayWorld) { w.relay.SetHandshake(egresstest.HandshakeCloseAfterGreeting) }, want: egress.ErrRelayUnusable},
		{name: "stalls", setup: func(w *relayWorld) { w.relay.SetHandshake(egresstest.HandshakeStall) }, want: egress.ErrRelayUnusable},
		{name: "bad version", setup: func(w *relayWorld) { w.relay.SetHandshake(egresstest.HandshakeBadVersion) }, want: egress.ErrRelayUnusable},
		{name: "no acceptable method", setup: func(w *relayWorld) { w.relay.SetHandshake(egresstest.HandshakeNoAcceptable) }, want: egress.ErrRelayUnusable},
		{name: "demands credentials not given", setup: func(w *relayWorld) { w.relay.RequireAuth("someone", "secret") }, want: egress.ErrRelayUnusable},
		{name: "rejects the credentials", cfg: func(*testing.T) worldConfig { return worldConfig{user: relayUser, pass: relayPass} },
			setup: func(w *relayWorld) { w.relay.RequireAuth(relayUser, "another-password") }, want: egress.ErrRelayAuth},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var cfg worldConfig
			if c.cfg != nil {
				cfg = c.cfg(t)
			}
			w := newRelayWorld(t, cfg)
			w.target("192.0.2.10:22", loopback(serveTCP(t, sshBanner)))
			w.target("192.0.2.11:22", loopback(serveTCP(t, sshBanner)))
			if c.setup != nil {
				c.setup(w)
			}
			checkUnusable(t, w, c.want)
		})
	}
}

// checkUnusable makes a port check through w's relay and checks that it is unusable with want,
// that the session went down once, and that a later port check doesn't contact the relay.
func checkUnusable(t *testing.T, w *relayWorld, want error) {
	t.Helper()
	relay := w.sess.String()
	ctx := context.Background()
	start := time.Now()
	res, err := w.tcp().Connect(ctx, addr("192.0.2.10"), 22)
	if el := time.Since(start); el > 3*time.Second {
		t.Errorf("took %v, want the connect timeout's bound", el)
	}
	if !errors.Is(err, want) || !errors.Is(err, egress.ErrRelayUnusable) || res != nil {
		t.Fatalf("%#v, %v; want only an error wrapping %q", res, err, want)
	}
	if !errors.Is(want, egress.ErrRelayAuth) && errors.Is(err, egress.ErrRelayAuth) {
		t.Errorf("%v wraps %q", err, egress.ErrRelayAuth)
	}
	if !strings.Contains(err.Error(), relay) {
		t.Errorf("%q does not name the relay %s", err, relay)
	}
	w.assertDown("unusable", want)

	accepts := w.relay.Accepts()
	res, err = w.tcp().Connect(ctx, addr("192.0.2.11"), 22)
	if !errors.Is(err, want) || res != nil {
		t.Errorf("a later port check: %#v, %v; want the relay's error", res, err)
	}
	if n := w.relay.Accepts() - accepts; n != 0 {
		t.Errorf("a later port check contacted the relay %d times", n)
	}
	if n := len(w.downCalls()); n != 1 {
		t.Errorf("onDown was called %d times, want once", n)
	}
}

// Once the relay is down, no client sends anything: each returns the relay's error.
func TestRelayDownStopsEveryClient(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.target("192.0.2.10:22", loopback(serveTCP(t, sshBanner)))
	w.target("192.0.2.10:80", newWebServer(t, false).addr)
	w.target("192.0.2.20:443", loopback(probeServer(t).port))
	w.dns[0].A("www.example.com", "192.0.2.10")
	w.relay.SetHandshake(egresstest.HandshakeNoAcceptable)
	ctx := context.Background()
	if _, err := w.tcp().Connect(ctx, addr("192.0.2.10"), 22); !errors.Is(err, egress.ErrRelayUnusable) {
		t.Fatalf("the first port check: %v; want the relay unusable", err)
	}
	w.relay.SetHandshake(egresstest.HandshakeOK) // a client that still tried would now get through
	accepts := w.relay.Accepts()

	res, err := w.tcp().Connect(ctx, addr("192.0.2.10"), 22)
	w.relayErr("port check", res, err, egress.ErrRelayUnusable)
	hres, err := w.http().Get(ctx, egress.Root("www.example.com", "http", 80))
	w.relayErr("HTTP", hres, err, egress.ErrRelayUnusable)
	hres, err = w.http().Head(ctx, egress.Root("www.example.com", "http", 80))
	w.relayErr("HTTP HEAD", hres, err, egress.ErrRelayUnusable)
	tres, err := w.tls(addr("192.0.2.20"), 443).Handshake(ctx, addr("192.0.2.20"), 443, "tls.example.com")
	w.relayErr("TLS probe", tres, err, egress.ErrRelayUnusable)
	if _, err := w.dnsc().Query(ctx, "www.example.com", egress.TypeA); !errors.Is(err, egress.ErrRelayUnusable) {
		t.Errorf("DNS: %v; want the relay unusable", err)
	}
	if _, err := w.eg.DNSWithTimeout(time.Second).Query(ctx, "www.example.com", egress.TypeA); !errors.Is(err, egress.ErrRelayUnusable) {
		t.Errorf("DNSWithTimeout: %v; want the relay unusable", err)
	}
	if _, err := w.thirdParty("api.source.test").Do(ctx, sourceGet("api.source.test", "/")); !errors.Is(err, egress.ErrRelayUnusable) {
		t.Errorf("third party: %v; want the relay unusable", err)
	}
	if n := w.relay.Accepts() - accepts; n != 0 {
		t.Errorf("clients contacted the relay %d times after it went down", n)
	}
	if n := w.dns[0].Total(); n != 0 {
		t.Errorf("the resolver received %d queries after the relay went down", n)
	}
	w.assertDown("after every client", egress.ErrRelayUnusable)
}

// A relay that replies 0x08 to a third-party hostname can't carry the sources' calls: it is
// unusable.
func TestRelayRefusingHostnamesIsUnusable(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.relay.Script("api.source.test:443", egresstest.Action{Rep: egresstest.RepAddrNotSupported})
	w.target("192.0.2.10:22", loopback(serveTCP(t, sshBanner)))
	ctx := context.Background()
	_, err := w.thirdParty("api.source.test").Do(ctx, sourceGet("api.source.test", "/"))
	if !errors.Is(err, egress.ErrRelayUnusable) || !strings.Contains(errString(err), w.relayAddr()) {
		t.Errorf("third party: %v; want the relay unusable, named", err)
	}
	w.assertDown("0x08 to a hostname", egress.ErrRelayUnusable)

	accepts := w.relay.Accepts()
	res, err := w.tcp().Connect(ctx, addr("192.0.2.10"), 22)
	w.relayErr("a later port check", res, err, egress.ErrRelayUnusable)
	if n := w.relay.Accepts() - accepts; n != 0 {
		t.Errorf("a later port check contacted the relay %d times", n)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

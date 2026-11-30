package egress_test

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// outcome is what a target connection's relay reply must give each client.
type outcome struct {
	kind string // "ok", "refused", "timeout" or "unreachable" when err is nil
	err  error  // the relay sentinel the error must wrap
}

// assertTCP checks a port check's result against want.
func assertTCP(t *testing.T, w *relayWorld, res egress.TCPResult, err error, want outcome) {
	t.Helper()
	if want.err != nil {
		w.relayErr("port check", res, err, want.err)
		return
	}
	var got string
	switch r := res.(type) {
	case egress.Open:
		got = "ok"
		if !strings.HasPrefix(string(r.Banner), "SSH-2.0") {
			t.Errorf("port check: open without the banner: %q", r.Banner)
		}
	case egress.Closed:
		got = "refused"
	case egress.Filtered:
		got = map[string]string{"timeout": "timeout", "unreachable": "unreachable"}[want.kind]
	}
	if err != nil || got != want.kind {
		t.Errorf("port check: %#v, %v; want %s", res, err, want.kind)
	}
}

// noServiceKind is the outcome kind a NoService reason stands for.
var noServiceKind = map[string]string{
	egress.NoServiceRefused: "refused",
	egress.NoServiceTimeout: "timeout",
	egress.NoServiceOther:   "unreachable",
}

func assertHTTP(t *testing.T, w *relayWorld, res egress.HTTPResult, err error, want outcome) {
	t.Helper()
	if want.err != nil {
		w.relayErr("HTTP", res, err, want.err)
		return
	}
	var got string
	switch r := res.(type) {
	case egress.Response:
		got = "ok"
	case egress.NoService:
		got = noServiceKind[r.Reason]
	}
	if err != nil || got != want.kind {
		t.Errorf("HTTP: %#v, %v; want %s", res, err, want.kind)
	}
}

func assertTLS(t *testing.T, w *relayWorld, res egress.TLSResult, err error, want outcome) {
	t.Helper()
	if want.err != nil {
		w.relayErr("TLS probe", res, err, want.err)
		return
	}
	var got string
	switch r := res.(type) {
	case egress.TLSCert:
		got = "ok"
	case egress.NoService:
		got = noServiceKind[r.Reason]
	}
	if err != nil || got != want.kind {
		t.Errorf("TLS probe: %#v, %v; want %s", res, err, want.kind)
	}
}

// The relay's reply to a target CONNECT decides the outcome of the port check, the HTTP request
// and the TLS probe, and a reply nyx attributes to the relay is an error, never a port state or
// a missing service. None of these replies marks the relay down.
func TestRelayReplyOutcomes(t *testing.T) {
	t.Parallel()
	const ct = 300 * time.Millisecond
	for _, c := range []struct {
		name string
		act  egresstest.Action
		v6   bool
		want outcome
	}{
		{"success", egresstest.Action{}, false, outcome{kind: "ok"}},
		{"connection refused", egresstest.Action{Rep: egresstest.RepRefused}, false, outcome{kind: "refused"}},
		{"TTL expired", egresstest.Action{Rep: egresstest.RepTTLExpired}, false, outcome{kind: "timeout"}},
		{"no reply", egresstest.Action{Stall: true}, false, outcome{kind: "timeout"}},
		{"a reply after the connect timeout", egresstest.Action{Delay: 3 * ct}, false, outcome{kind: "timeout"}},
		{"network unreachable", egresstest.Action{Rep: egresstest.RepNetUnreachable}, false, outcome{kind: "unreachable"}},
		{"host unreachable", egresstest.Action{Rep: egresstest.RepHostUnreachable}, false, outcome{kind: "unreachable"}},
		{"not allowed by ruleset", egresstest.Action{Rep: egresstest.RepNotAllowed}, false, outcome{err: egress.ErrRelayRefused}},
		{"not allowed by ruleset, IPv6", egresstest.Action{Rep: egresstest.RepNotAllowed}, true, outcome{err: egress.ErrRelayRefused}},
		{"address type not supported, IPv6", egresstest.Action{Rep: egresstest.RepAddrNotSupported}, true, outcome{err: egress.ErrRelayNoIPv6}},
		{"address type not supported, IPv4", egresstest.Action{Rep: egresstest.RepAddrNotSupported}, false, outcome{err: egress.ErrRelayFailed}},
		{"general failure", egresstest.Action{Rep: egresstest.RepGeneralFailure}, false, outcome{err: egress.ErrRelayFailed}},
		{"command not supported", egresstest.Action{Rep: egresstest.RepCmdNotSupported}, false, outcome{err: egress.ErrRelayFailed}},
		{"an unassigned reply", egresstest.Action{Rep: 0x09}, false, outcome{err: egress.ErrRelayFailed}},
		{"another unassigned reply", egresstest.Action{Rep: 0x7f}, false, outcome{err: egress.ErrRelayFailed}},
		{"closed without a reply", egresstest.Action{Close: true}, false, outcome{err: egress.ErrRelayFailed}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newRelayWorld(t, worldConfig{connect: ct})
			a, host := "192.0.2.10", "www.example.com"
			if c.v6 {
				a, host = "2001:db8::10", "v6.example.com"
			}
			dest := func(port string) string { return net.JoinHostPort(a, port) }
			if c.want.kind == "ok" {
				w.target(dest("22"), loopback(serveTCP(t, sshBanner)))
				w.target(dest("80"), newWebServer(t, false).addr)
				w.target(dest("443"), loopback(probeServer(t).port))
			} else {
				for _, p := range []string{"22", "80", "443"} {
					w.script(dest(p), c.act)
				}
			}
			ctx := context.Background()
			res, err := w.tcp().Connect(ctx, addr(a), 22)
			assertTCP(t, w, res, err, c.want)
			hres, err := w.http().Get(ctx, egress.Root(host, "http", 80))
			assertHTTP(t, w, hres, err, c.want)
			tres, err := w.tls(addr(a), 443).Handshake(ctx, addr(a), 443, "tls.example.com")
			assertTLS(t, w, tres, err, c.want)
			w.assertUp(c.name)
		})
	}
}

// A relay refusal (0x02) names the relay and the refused address and port.
func TestRelayRefusalNamesTheDestination(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.script("192.0.2.10:22", egresstest.Action{Rep: egresstest.RepNotAllowed})
	w.script("[2001:db8::10]:22", egresstest.Action{Rep: egresstest.RepNotAllowed})
	for a, dest := range map[string]string{"192.0.2.10": "192.0.2.10:22", "2001:db8::10": "[2001:db8::10]:22"} {
		res, err := w.tcp().Connect(context.Background(), addr(a), 22)
		w.relayErr(dest, res, err, egress.ErrRelayRefused)
		if err != nil && !strings.Contains(err.Error(), dest) {
			t.Errorf("%q does not name the refused destination %s", err, dest)
		}
		for _, other := range []error{egress.ErrRelayUnusable, egress.ErrRelayFailed, egress.ErrRelayNoIPv6} {
			if errors.Is(err, other) {
				t.Errorf("a refusal also wraps %q: %v", other, err)
			}
		}
	}
	w.assertUp("after refusals")
}

// The connect timeout counts from the CONNECT request: a relay that takes most of the timeout to
// answer the greeting, and most of it again to answer the CONNECT, still gives an open port.
func TestRelayConnectTimeoutStartsAtTheRequest(t *testing.T) {
	t.Parallel()
	const ct = 400 * time.Millisecond
	w := newRelayWorld(t, worldConfig{connect: ct})
	w.relay.HandshakeDelay(250 * time.Millisecond)
	w.target("192.0.2.10:22", loopback(serveTCP(t, sshBanner)))
	w.relay.Script("192.0.2.10:22", egresstest.Action{Delay: 250 * time.Millisecond})
	start := time.Now()
	res, err := w.tcp().Connect(context.Background(), addr("192.0.2.10"), 22)
	if err != nil || !isOpen(res) {
		t.Errorf("slow greeting, then a CONNECT reply within the timeout: %#v, %v; want open", res, err)
	}
	if el := time.Since(start); el < ct {
		t.Errorf("the exchange took %v, under the %v connect timeout; the fixture is not slow enough", el, ct)
	}

	w.script("192.0.2.11:22", egresstest.Action{Delay: 2 * ct})
	res, err = w.tcp().Connect(context.Background(), addr("192.0.2.11"), 22)
	if _, ok := res.(egress.Filtered); err != nil || !ok {
		t.Errorf("a CONNECT reply later than the connect timeout: %#v, %v; want filtered", res, err)
	}
	w.assertUp("after slow replies")
}

// Under a relay, this machine's routes play no part: a host-unreachable reply is filtered even
// when the local route lookup would report the address unroutable.
func TestRelayOutcomeIgnoresLocalRoutes(t *testing.T) {
	t.Parallel()
	unroutable := addr("192.0.2.77")
	egress.StubRoute(t, unroutable, &net.OpError{Op: "dial", Net: "udp", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)})

	// The stub is what the route lookup reports: without a relay, a host-unreachable dial to the
	// address is this machine's own failure.
	if _, err := egress.ClassifyDial(dialError(syscall.EHOSTUNREACH), unroutable, egress.UDPRoute); err == nil {
		t.Fatal("the route lookup does not report the stubbed route; the test can't show it is ignored")
	}

	w := newRelayWorld(t, worldConfig{})
	w.script("192.0.2.77:22", egresstest.Action{Rep: egresstest.RepHostUnreachable})
	res, err := w.tcp().Connect(context.Background(), unroutable, 22)
	if _, ok := res.(egress.Filtered); err != nil || !ok {
		t.Errorf("relay host-unreachable to an address this machine can't route: %#v, %v; want filtered", res, err)
	}
}

// Cancelling during either relay phase gives the context's error, never a relay error, and
// doesn't mark the relay down.
func TestRelayCancellationIsTheContextsError(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"greeting", "connect request"} {
		for _, client := range []string{"port check", "HTTP", "TLS probe"} {
			t.Run(phase+"/"+client, func(t *testing.T) {
				t.Parallel()
				w := newRelayWorld(t, worldConfig{connect: 3 * time.Second})
				for _, p := range []string{"22", "80", "443"} {
					w.script("192.0.2.10:"+p, egresstest.Action{Stall: true})
				}
				if phase == "greeting" {
					w.relay.SetHandshake(egresstest.HandshakeStall)
				}
				ctx := cancelSoon(t, 100*time.Millisecond)
				start := time.Now()
				var res any
				var err error
				switch client {
				case "port check":
					res, err = w.tcp().Connect(ctx, addr("192.0.2.10"), 22)
				case "HTTP":
					res, err = w.http().Get(ctx, egress.Root("www.example.com", "http", 80))
				default:
					res, err = w.tls(addr("192.0.2.10"), 443).Handshake(ctx, addr("192.0.2.10"), 443, "tls.example.com")
				}
				if !errors.Is(err, context.Canceled) || errorsAny(err, relaySentinels) {
					t.Errorf("%#v, %v; want the context's error and no relay error", res, err)
				}
				if el := time.Since(start); el > 2*time.Second {
					t.Errorf("returned %v after the call, want soon after the cancel", el)
				}
				w.assertUp("after a cancel")
			})
		}
	}
}

// An HTTP request to a host with several addresses moves on after a relay refusal, a relay
// failure or the IPv6 latch, and fails with the first relay error only when no address
// connected. An unusable relay ends it at once.
func TestRelayHTTPTriesTheNextAddress(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for name, first := range map[string]egresstest.Action{
		"refused":         {Rep: egresstest.RepNotAllowed},
		"general failure": {Rep: egresstest.RepGeneralFailure},
	} {
		t.Run(name+" then success", func(t *testing.T) {
			t.Parallel()
			w := newRelayWorld(t, worldConfig{})
			w.script("192.0.2.11:80", first)
			w.target("192.0.2.12:80", newWebServer(t, false).addr)
			res, err := w.http().Get(ctx, egress.Root("two.example.com", "http", 80))
			if err != nil || !isResponse(res) {
				t.Errorf("%#v, %v; want the second address's response", res, err)
			}
			w.assertConnect("first address", egresstest.AtypIPv4, "192.0.2.11", 80)
		})
	}

	t.Run("IPv6 not supported then IPv4", func(t *testing.T) {
		t.Parallel()
		w := newRelayWorld(t, worldConfig{})
		w.script("[2001:db8::11]:80", egresstest.Action{Rep: egresstest.RepAddrNotSupported})
		w.target("192.0.2.13:80", newWebServer(t, false).addr)
		res, err := w.http().Get(ctx, egress.Root("mixed6.example.com", "http", 80))
		if err != nil || !isResponse(res) {
			t.Errorf("%#v, %v; want the IPv4 address's response", res, err)
		}
	})

	t.Run("refused then closed", func(t *testing.T) {
		t.Parallel()
		w := newRelayWorld(t, worldConfig{})
		w.script("192.0.2.11:80", egresstest.Action{Rep: egresstest.RepNotAllowed})
		w.script("192.0.2.12:80", egresstest.Action{Rep: egresstest.RepRefused})
		res, err := w.http().Get(ctx, egress.Root("two.example.com", "http", 80))
		w.relayErr("refused then closed", res, err, egress.ErrRelayRefused)
		if err != nil && !strings.Contains(err.Error(), "192.0.2.11:80") {
			t.Errorf("%q does not name the refused address", err)
		}
	})

	t.Run("unusable", func(t *testing.T) {
		t.Parallel()
		w := newRelayWorld(t, worldConfig{})
		w.relay.SetHandshake(egresstest.HandshakeNoAcceptable)
		w.script("192.0.2.11:80", egresstest.Action{})
		w.script("192.0.2.12:80", egresstest.Action{})
		res, err := w.http().Get(ctx, egress.Root("two.example.com", "http", 80))
		w.relayErr("unusable", res, err, egress.ErrRelayUnusable)
		if n := w.relay.Accepts(); n != 1 {
			t.Errorf("the relay was contacted %d times, want once", n)
		}
	})
}

// A general failure, an unsupported command, an unassigned reply and a close after the CONNECT
// each fail only that connection: the error names the relay and the reply, and the next
// connection goes to the relay as usual.
func TestRelayFailureFailsOnlyThatConnection(t *testing.T) {
	t.Parallel()
	for name, act := range map[string]egresstest.Action{
		"general failure":       {Rep: egresstest.RepGeneralFailure},
		"command not supported": {Rep: egresstest.RepCmdNotSupported},
		"an unassigned reply":   {Rep: 0x09},
		"closed after CONNECT":  {Close: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newRelayWorld(t, worldConfig{})
			w.script("192.0.2.10:22", act)
			w.target("192.0.2.11:22", loopback(serveTCP(t, sshBanner)))
			res, err := w.tcp().Connect(context.Background(), addr("192.0.2.10"), 22)
			w.relayErr(name, res, err, egress.ErrRelayFailed)
			if errors.Is(err, egress.ErrRelayUnusable) {
				t.Errorf("a failed connection marks the relay unusable: %v", err)
			}
			var re *egress.RelayError
			switch {
			case !errors.As(err, &re):
				t.Errorf("%v is not a *RelayError", err)
			case act.Close && re.HasReply:
				t.Errorf("a close without a reply has reply %#02x", re.Reply)
			case !act.Close && (!re.HasReply || re.Reply != act.Rep):
				t.Errorf("reply = %#02x (has reply %v), want %#02x", re.Reply, re.HasReply, act.Rep)
			}
			w.assertUp(name)

			before := w.relay.Accepts()
			if res, err := w.tcp().Connect(context.Background(), addr("192.0.2.11"), 22); err != nil || !isOpen(res) {
				t.Errorf("the next connection: %#v, %v; want open", res, err)
			}
			if w.relay.Accepts() == before {
				t.Error("the next connection didn't go to the relay")
			}
		})
	}
}

// The error of a failed connection says which reply the relay gave.
func TestRelayFailureNamesTheReply(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.script("192.0.2.10:22", egresstest.Action{Rep: egresstest.RepGeneralFailure})
	w.script("192.0.2.11:22", egresstest.Action{Rep: egresstest.RepCmdNotSupported})
	_, err1 := w.tcp().Connect(context.Background(), addr("192.0.2.10"), 22)
	_, err2 := w.tcp().Connect(context.Background(), addr("192.0.2.11"), 22)
	if err1 == nil || err2 == nil {
		t.Fatalf("errors %v and %v; want both connections to fail", err1, err2)
	}
	strip := func(err error, ip string) string { return strings.ReplaceAll(err.Error(), ip, "IP") }
	if strip(err1, "192.0.2.10") == strip(err2, "192.0.2.11") {
		t.Errorf("a general failure and an unsupported command read the same: %q", err1)
	}
}

// A third-party call the relay fails, with any reply but 0x08, keeps ErrRelayFailed in its
// error, and doesn't mark the relay down.
func TestRelayThirdPartyFailureKeepsTheRelayError(t *testing.T) {
	t.Parallel()
	for name, act := range map[string]egresstest.Action{
		"general failure":        {Rep: egresstest.RepGeneralFailure},
		"not allowed by ruleset": {Rep: egresstest.RepNotAllowed},
		"connection refused":     {Rep: egresstest.RepRefused},
		"closed after CONNECT":   {Close: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newRelayWorld(t, worldConfig{})
			w.relay.Script("api.source.test:443", act)
			_, err := w.thirdParty("api.source.test").Do(context.Background(), sourceGet("api.source.test", "/"))
			if !errors.Is(err, egress.ErrRelayFailed) || errors.Is(err, egress.ErrRelayUnusable) {
				t.Errorf("%v; want an error wrapping %q and not %q", err, egress.ErrRelayFailed, egress.ErrRelayUnusable)
			}
			w.assertUp(name)
		})
	}
}

// A relay that doesn't support IPv6 (0x08 to an IPv6 target) stops IPv6 target connections for
// the session without contacting the relay again; IPv4 targets are unaffected and the relay is
// not marked down.
func TestRelayWithoutIPv6StopsIPv6Targets(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.script("[2001:db8::10]:22", egresstest.Action{Rep: egresstest.RepAddrNotSupported})
	banner := loopback(serveTCP(t, sshBanner))
	w.target("[2001:db8::11]:22", banner)
	w.target("[2001:db8::10]:80", newWebServer(t, false).addr)
	w.target("[2001:db8::10]:443", loopback(probeServer(t).port))
	w.target("192.0.2.10:22", banner)
	ctx := context.Background()

	res, err := w.tcp().Connect(ctx, addr("2001:db8::10"), 22)
	w.relayErr("first IPv6 port check", res, err, egress.ErrRelayNoIPv6)

	before := w.relay.Accepts()
	res, err = w.tcp().Connect(ctx, addr("2001:db8::11"), 22)
	w.relayErr("later IPv6 port check", res, err, egress.ErrRelayNoIPv6)
	hres, err := w.http().Get(ctx, egress.Root("v6.example.com", "http", 80))
	w.relayErr("later IPv6 HTTP", hres, err, egress.ErrRelayNoIPv6)
	tres, err := w.tls(addr("2001:db8::10"), 443).Handshake(ctx, addr("2001:db8::10"), 443, "tls.example.com")
	w.relayErr("later IPv6 TLS probe", tres, err, egress.ErrRelayNoIPv6)
	if n := w.relay.Accepts() - before; n != 0 {
		t.Errorf("IPv6 connections after the relay refused IPv6 reached it %d times", n)
	}

	if res, err := w.tcp().Connect(ctx, addr("192.0.2.10"), 22); err != nil || !isOpen(res) {
		t.Errorf("IPv4 port check after the IPv6 refusal: %#v, %v; want open", res, err)
	}
	if w.relay.Accepts() == before {
		t.Error("the IPv4 port check didn't go to the relay")
	}
	w.assertUp("without IPv6")
}

// 0x08 to an IPv4 target fails that connection only; IPv6 targets still go to the relay.
func TestRelayAddressTypeRefusedForIPv4IsAFailure(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.script("192.0.2.10:22", egresstest.Action{Rep: egresstest.RepAddrNotSupported})
	w.target("[2001:db8::10]:22", loopback(serveTCP(t, sshBanner)))
	res, err := w.tcp().Connect(context.Background(), addr("192.0.2.10"), 22)
	w.relayErr("IPv4 0x08", res, err, egress.ErrRelayFailed)
	if res, err := w.tcp().Connect(context.Background(), addr("2001:db8::10"), 22); err != nil || !isOpen(res) {
		t.Errorf("IPv6 port check after an IPv4 0x08: %#v, %v; want open", res, err)
	}
	w.assertUp("after an IPv4 0x08")
}

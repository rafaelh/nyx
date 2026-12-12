package egress

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"syscall"
	"testing"
	"time"
)

// A URL in a url.Error's message does not decide the reason: a reset on a path holding "tls:"
// or "x509:" is not a TLS failure, while a TLS failure inside one still is.
func TestClassifyIgnoresTheRequestURL(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"reset on a tls: path": {&url.Error{Op: "Get", URL: "http://h/tls:x", Err: syscall.ECONNRESET}, NoServiceOther},
		"reset on an x509: path": {
			&url.Error{Op: "Get", URL: "http://h/static/x509:bundle.js", Err: syscall.ECONNRESET}, NoServiceOther,
		},
		"timeout on an x509: path": {
			&url.Error{Op: "Get", URL: "http://h/x509:a", Err: context.DeadlineExceeded}, NoServiceTimeout,
		},
		"a TLS failure": {
			&url.Error{Op: "Get", URL: "https://h/", Err: errors.New("tls: handshake failure")}, NoServiceTLSFailed,
		},
		"a bare TLS failure": {errors.New("x509: certificate signed by unknown authority"), NoServiceTLSFailed},
	} {
		if got := classify(tc.err); got != tc.want {
			t.Errorf("%s: classify = %q, want %q", name, got, tc.want)
		}
	}
}

// A host limiter whose next token comes after the caller's deadline is a timeout, not a failure
// to connect: nothing was sent.
func TestDialFirstLimiterPastTheDeadlineIsATimeout(t *testing.T) {
	t.Parallel()
	a := netip.MustParseAddr("192.0.2.7")
	e := New(Options{RatePerHost: 0.001, ConnectTimeout: time.Second})
	e.hostLimiter(a).Allow() // spend the one token
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := e.dialFirst([]netip.Addr{a}, 80, func() *time.Timer { return nil }, nil)(ctx, "tcp", "")
	if !errors.Is(err, context.DeadlineExceeded) || classify(err) != NoServiceTimeout {
		t.Errorf("error %v (%s), want a deadline exceeded classified as %s", err, classify(err), NoServiceTimeout)
	}
}

// Close drops the third-party transport's idle keep-alive connections, so an Egress built for
// one key test or threat-data update leaves none open in nyx setup.
func TestCloseDropsIdleThirdPartyConnections(t *testing.T) {
	t.Parallel()
	closed := make(chan struct{}, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closed <- struct{}{}
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)

	e := New(Options{})
	resp, err := e.thirdParty.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = resp.Body.Read(make([]byte, 8))
	_ = resp.Body.Close()
	e.Close()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("the idle third-party connection is still open after Close")
	}
}

// A link takes the ordinary page cap even when found in a script response; only a redirect keeps
// the cap of the request it answers.
func TestLinkDoesNotKeepTheScriptCap(t *testing.T) {
	t.Parallel()
	script := Response{origin: &origin{scheme: "http", host: "www.example.com", port: 80, uri: "/a.js", maxBody: MaxScriptBody}}
	link, err := Link(script, "/page")
	if err != nil {
		t.Fatal(err)
	}
	if got := link.target().bodyCap(); got != MaxTargetBody {
		t.Errorf("link from a script response reads up to %d bytes, want MaxTargetBody", got)
	}
	script.Location = "/b.js"
	redirect, err := Redirect(script)
	if err != nil {
		t.Fatal(err)
	}
	if got := redirect.target().bodyCap(); got != MaxScriptBody {
		t.Errorf("redirect from a script response reads up to %d bytes, want MaxScriptBody", got)
	}
}

// ParseService rejects a web_service key whose port is out of range.
func TestParseServicePortRange(t *testing.T) {
	t.Parallel()
	for origin, want := range map[string]bool{
		"https://a.example":       true,
		"http://a.example:1":      true,
		"http://a.example:65535":  true,
		"http://a.example:0":      false,
		"http://a.example:65536":  false,
		"https://a.example:99999": false,
	} {
		if _, ok := ParseService(origin); ok != want {
			t.Errorf("ParseService(%q) ok = %v, want %v", origin, ok, want)
		}
	}
}

// Link compares an IP-literal host in its canonical form, as the page's host is kept.
func TestLinkComparesAnAddressCanonically(t *testing.T) {
	t.Parallel()
	page := func(host string) Response {
		return Response{origin: &origin{scheme: "http", host: host, port: 80, uri: "/"}}
	}
	for name, tc := range map[string]struct {
		page, href string
		same       bool
	}{
		"IPv6 written long":        {"2001:db8::1", "http://[2001:db8:0:0::1]/favicon.ico", true},
		"IPv6 in upper case":       {"2001:db8::ab", "http://[2001:DB8::AB]/x", true},
		"another IPv6 address":     {"2001:db8::1", "http://[2001:db8::2]/x", false},
		"IPv4":                     {"192.0.2.1", "http://192.0.2.1/x", true},
		"another IPv4 address":     {"192.0.2.1", "http://192.0.2.2/x", false},
		"a hostname":               {"www.example.com", "http://WWW.example.com./x", true},
		"another hostname":         {"www.example.com", "http://a.example.com/x", false},
		"a relative link (IPv6)":   {"2001:db8::1", "/next", true},
		"a hostname on an IP page": {"192.0.2.1", "http://www.example.com/x", false},
	} {
		_, err := Link(page(tc.page), tc.href)
		if (err == nil) != tc.same {
			t.Errorf("%s: Link(%s, %s) error %v, want same host = %v", name, tc.page, tc.href, err, tc.same)
		}
	}
}

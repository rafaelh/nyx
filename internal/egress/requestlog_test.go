package egress_test

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// --- Helpers shared by the request log tests ---

// refBase is where a refClock starts: a time no real clock gives while these tests run, so a
// recorded time can only have come from Options.Now.
var refBase = time.Date(2031, 3, 4, 5, 6, 7, 0, time.UTC)

// refClock is an Options.Now that moves on a millisecond at every call.
type refClock struct{ n atomic.Int64 }

func (c *refClock) now() time.Time {
	return refBase.Add(time.Duration(c.n.Add(1)) * time.Millisecond)
}

func (c *refClock) last() time.Time { return refBase.Add(time.Duration(c.n.Load()) * time.Millisecond) }

// checkTimes fails unless r has a sent_at, and each time r has came from the clock. opened says
// whether r must have an opened_at (true), must not (false), or may have either (nil).
func (c *refClock) checkTimes(t *testing.T, what string, r egress.RequestRecord, opened *bool) {
	t.Helper()
	last := c.last()
	fromClock := func(ts time.Time) bool { return !ts.Before(refBase) && !ts.After(last) }
	switch {
	case r.SentAt.IsZero():
		t.Errorf("%s: no sent_at in %+v", what, r)
	case !fromClock(r.SentAt):
		t.Errorf("%s: sent_at %v did not come from Options.Now (%v to %v)", what, r.SentAt, refBase, last)
	}
	switch {
	case opened != nil && *opened && r.OpenedAt.IsZero():
		t.Errorf("%s: no opened_at in %+v", what, r)
	case opened != nil && !*opened && !r.OpenedAt.IsZero():
		t.Errorf("%s: opened_at %v, want none", what, r.OpenedAt)
	case !r.OpenedAt.IsZero() && !fromClock(r.OpenedAt):
		t.Errorf("%s: opened_at %v did not come from Options.Now (%v to %v)", what, r.OpenedAt, refBase, last)
	}
}

var (
	yes = func() *bool { b := true; return &b }()
	no  = func() *bool { b := false; return &b }()
)

// shape is r without what a test checks on its own: its ID, its times and its local address. A
// DNS name is given without the root's trailing dot.
func shape(r egress.RequestRecord) egress.RequestRecord {
	r.ID, r.OpenedAt, r.SentAt, r.Local = "", time.Time{}, time.Time{}, ""
	r.Name = strings.TrimSuffix(r.Name, ".")
	return r
}

// wantShape fails unless r, but for what shape leaves out, is want.
func wantShape(t *testing.T, what string, r, want egress.RequestRecord) {
	t.Helper()
	if got := shape(r); got != want {
		t.Errorf("%s: recorded\n  %+v\nwant\n  %+v", what, got, want)
	}
}

// recorded is every request rec holds, failing the test unless there are n of them.
func recorded(t *testing.T, what string, rec *egress.RelayRecorder, n int) []egress.RequestRecord {
	t.Helper()
	got := rec.Requests()
	if len(got) != n {
		t.Fatalf("%s: %d requests recorded, want %d: %+v", what, len(got), n, got)
	}
	return got
}

// ofType is the records of type typ, in the order they were made.
func ofType(rs []egress.RequestRecord, typ string) []egress.RequestRecord {
	var out []egress.RequestRecord
	for _, r := range rs {
		if r.Type == typ {
			out = append(out, r)
		}
	}
	return out
}

// distinctIDs fails unless every record has an ID and no two share one.
func distinctIDs(t *testing.T, what string, rs ...egress.RequestRecord) {
	t.Helper()
	seen := map[string]bool{}
	for _, r := range rs {
		switch {
		case r.ID == "":
			t.Errorf("%s: a request has no ID: %+v", what, r)
		case seen[r.ID]:
			t.Errorf("%s: two requests share the ID %q", what, r.ID)
		}
		seen[r.ID] = true
	}
}

// isLoopbackHostPort reports whether s is a loopback ip:port with a port.
func isLoopbackHostPort(s string) bool {
	ap, err := netip.ParseAddrPort(s)
	return err == nil && ap.Addr().IsLoopback() && ap.Port() != 0
}

// seenServer is a loopback HTTP or HTTPS server that records each request it receives: the
// client's address, the request URI and the headers.
type seenServer struct {
	srv  *httptest.Server
	port int

	mu   sync.Mutex
	reqs []seenRequest
}

type seenRequest struct {
	remote, uri string
	header      http.Header
}

// newSeenServer starts a seenServer that answers with h, or with "ok" when h is nil.
func newSeenServer(t *testing.T, useTLS bool, h http.HandlerFunc) *seenServer {
	t.Helper()
	s := &seenServer{}
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.reqs = append(s.reqs, seenRequest{remote: r.RemoteAddr, uri: r.URL.RequestURI(), header: r.Header.Clone()})
		s.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	if useTLS {
		s.srv.StartTLS()
	} else {
		s.srv.Start()
	}
	t.Cleanup(s.srv.Close)
	s.port = portOf(t, s.srv.Listener.Addr().String())
	return s
}

func (s *seenServer) requests() []seenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.reqs)
}

// only is the one request s received, failing the test unless there was exactly one.
func (s *seenServer) only(t *testing.T, what string) seenRequest {
	t.Helper()
	got := s.requests()
	if len(got) != 1 {
		t.Fatalf("%s: the server received %d requests, want 1", what, len(got))
	}
	return got[0]
}

// refResolutions are the names a refTarget policy resolves: each to loopback but two.example.com,
// whose documentation addresses a test maps with DialMap.
var refResolutions = map[string][]netip.Addr{
	"www.example.com": {addr("127.0.0.1")},
	"two.example.com": {addr("192.0.2.11"), addr("192.0.2.12")},
}

// refTarget is an Egress for target requests with the clock clk, o's settings and test defaults,
// whose policy allows ports and the netblock 127.0.0.1/32.
func refTarget(t *testing.T, clk *refClock, o egress.Options, ports ...int) *egress.Egress {
	t.Helper()
	o.Now = clk.now
	o.RatePerHost = cmp.Or(o.RatePerHost, 1000)
	o.RateDNS = cmp.Or(o.RateDNS, 1000)
	o.RatePerSource = cmp.Or(o.RatePerSource, 1000)
	o.HTTPTimeout = cmp.Or(o.HTTPTimeout, 2*time.Second)
	o.ConnectTimeout = cmp.Or(o.ConnectTimeout, time.Second)
	o.BannerWait = cmp.Or(o.BannerWait, 200*time.Millisecond)
	if o.PublicRanges == nil {
		o.PublicRanges = testPublic
	}
	eg := egress.New(o)
	eg.SetPolicy(&egress.Policy{
		Scope: fixture.Scope(t, "example.com").Netblocks("127.0.0.1/32").Resolutions(refResolutions).Build(),
		Ports: ports,
	})
	return eg
}

func get(t *testing.T, ctx context.Context, eg *egress.Egress, r egress.Request) egress.HTTPResult {
	t.Helper()
	res, err := eg.Clients(true, nil).HTTP.Get(ctx, r)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	return res
}

func hostPort(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }

// relayTap stands between nyx and a relay, forwarding every connection, so a test can see the
// address and port each of nyx's sockets to the relay came from.
type relayTap struct {
	addr string

	mu     sync.Mutex
	up     string
	locals []string
	conns  []net.Conn
}

func newRelayTap(t *testing.T) *relayTap {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tap := &relayTap{addr: ln.Addr().String()}
	t.Cleanup(func() {
		_ = ln.Close()
		tap.mu.Lock()
		defer tap.mu.Unlock()
		closeConns(tap.conns)
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go tap.forward(c)
		}
	}()
	return tap
}

func closeConns(cs []net.Conn) {
	for _, c := range cs {
		_ = c.Close()
	}
}

// to sends what the tap receives on to the relay at up.
func (r *relayTap) to(up string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.up = up
}

func (r *relayTap) forward(c net.Conn) {
	r.mu.Lock()
	r.locals = append(r.locals, c.RemoteAddr().String())
	up := r.up
	r.mu.Unlock()
	u, err := net.Dial("tcp", up)
	if err != nil {
		_ = c.Close()
		return
	}
	r.mu.Lock()
	r.conns = append(r.conns, c, u)
	r.mu.Unlock()
	go func() { _, _ = io.Copy(u, c); _ = u.Close() }()
	_, _ = io.Copy(c, u)
	_ = c.Close()
}

// seen is the address and port of each connection nyx opened to the relay.
func (r *relayTap) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.locals)
}

// fromRelaySocket fails unless local is the address of one of nyx's connections to the relay.
func (r *relayTap) fromRelaySocket(t *testing.T, what, local string) {
	t.Helper()
	if !slices.Contains(r.seen(), local) {
		t.Errorf("%s: local %q is not one of nyx's sockets to the relay %v", what, local, r.seen())
	}
}

// refRelayWorld is a relayWorld shaped by c whose relay nyx reaches through a relayTap, with the
// clock clk and o's changes to its Options.
func refRelayWorld(t *testing.T, clk *refClock, c worldConfig, o func(*egress.Options)) (*relayWorld, *relayTap) {
	t.Helper()
	tap := newRelayTap(t)
	c.relayAddr = tap.addr
	w := newRelayWorld(t, c)
	tap.to(w.relay.Addr)
	w.opts.Now = clk.now
	if o != nil {
		o(&w.opts)
	}
	w.eg = egress.New(w.opts)
	w.eg.SetPolicy(w.pol)
	return w, tap
}

// tapDNS is a loopback DNS server that answers every A query with 192.0.2.1 and records the
// transport and client address of each query.
type tapDNS struct {
	addr string

	mu   sync.Mutex
	from map[string][]string // by transport, udp or tcp
}

func newTapDNS(t *testing.T) *tapDNS {
	t.Helper()
	d := &tapDNS{from: map[string][]string{}}
	pc, ln := egresstest.ListenPair(t)
	t.Cleanup(func() { _ = pc.Close(); _ = ln.Close() })
	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		network := "tcp"
		if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			network = "udp"
		}
		d.mu.Lock()
		d.from[network] = append(d.from[network], w.RemoteAddr().String())
		d.mu.Unlock()
		m := new(mdns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		if q := r.Question[0]; q.Qtype == mdns.TypeA {
			m.Answer = append(m.Answer, &mdns.A{Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A: net.IPv4(192, 0, 2, 1)})
		}
		_ = w.WriteMsg(m)
	})
	for _, srv := range []*mdns.Server{{PacketConn: pc, Handler: handler}, {Listener: ln, Handler: handler}} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go func() { _ = srv.ActivateAndServe() }()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("the DNS server did not start")
		}
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	d.addr = pc.LocalAddr().String()
	return d
}

// clients is the client address of each query received over network.
func (d *tapDNS) clients(network string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.from[network])
}

// --- What a request is ---

// A target HTTP request is recorded as nyx sent it: the address and port dialled, the URL, the
// direct route, the local socket the target saw, and when the connection opened and the request
// was sent, both from the injected clock. Fields with no value are left empty. A second request
// is a second record with its own ID.
func TestRequestLogTargetHTTP(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	srv := newSeenServer(t, false, nil)
	eg := refTarget(t, clk, egress.Options{}, srv.port)
	ctx, rec := egress.WithRelayRecorder(context.Background())

	if _, ok := get(t, ctx, eg, egress.Root("www.example.com", "http", srv.port)).(egress.Response); !ok {
		t.Fatal("GET did not reach the server")
	}
	if _, err := eg.Clients(true, nil).HTTP.Head(ctx, egress.Root("www.example.com", "http", srv.port)); err != nil {
		t.Fatalf("HEAD: %v", err)
	}
	got := recorded(t, "GET then HEAD", rec, 2)
	seen := srv.requests()
	want := egress.RequestRecord{Type: "http", Address: "127.0.0.1", Port: srv.port,
		URL: "http://www.example.com:" + strconv.Itoa(srv.port) + "/", Route: "direct"}
	for i, r := range got {
		what := []string{"GET", "HEAD"}[i]
		wantShape(t, what, r, want)
		clk.checkTimes(t, what, r, yes)
		if r.OpenedAt.After(r.SentAt) {
			t.Errorf("%s: opened_at %v is after sent_at %v", what, r.OpenedAt, r.SentAt)
		}
		if i < len(seen) && r.Local != seen[i].remote {
			t.Errorf("%s: local %q, but the target saw the request come from %q", what, r.Local, seen[i].remote)
		}
	}
	distinctIDs(t, "GET then HEAD", got...)
	if !got[0].SentAt.Before(got[1].SentAt) {
		t.Errorf("the HEAD's sent_at %v is not after the GET's %v", got[1].SentAt, got[0].SentAt)
	}
}

// An HTTPS target request records the TLS server name it sent, and none when the host is an
// address.
func TestRequestLogTargetHTTPSServerName(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	srv := newSeenServer(t, true, nil)
	eg := refTarget(t, clk, egress.Options{}, srv.port)
	p := strconv.Itoa(srv.port)

	for _, c := range []struct {
		host, url, serverName string
	}{
		{"www.example.com", "https://www.example.com:" + p + "/", "www.example.com"},
		{"127.0.0.1", "https://127.0.0.1:" + p + "/", ""},
	} {
		ctx, rec := egress.WithRelayRecorder(context.Background())
		if _, ok := get(t, ctx, eg, egress.Root(c.host, "https", srv.port)).(egress.Response); !ok {
			t.Fatalf("%s: the HTTPS request got no response", c.host)
		}
		r := recorded(t, c.host, rec, 1)[0]
		wantShape(t, c.host, r, egress.RequestRecord{Type: "http", Address: "127.0.0.1", Port: srv.port,
			URL: c.url, ServerName: c.serverName, Route: "direct"})
		clk.checkTimes(t, c.host, r, yes)
	}
}

// Each redirect hop a caller follows is its own request.
func TestRequestLogTargetRedirectHops(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	srv := newSeenServer(t, false, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/landing", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("landed"))
	})
	eg := refTarget(t, clk, egress.Options{}, srv.port)
	ctx, rec := egress.WithRelayRecorder(context.Background())

	first, ok := get(t, ctx, eg, egress.Root("www.example.com", "http", srv.port)).(egress.Response)
	if !ok || first.Status != http.StatusFound {
		t.Fatalf("the first hop gave %#v, want a redirect", first)
	}
	next, err := egress.Redirect(first)
	if err != nil {
		t.Fatal(err)
	}
	get(t, ctx, eg, next)

	got := recorded(t, "two hops", rec, 2)
	base := "http://www.example.com:" + strconv.Itoa(srv.port)
	for i, path := range []string{"/", "/landing"} {
		wantShape(t, "hop "+path, got[i], egress.RequestRecord{Type: "http", Address: "127.0.0.1", Port: srv.port,
			URL: base + path, Route: "direct"})
		clk.checkTimes(t, "hop "+path, got[i], yes)
	}
	distinctIDs(t, "two hops", got...)
}

// Every address a target request tries is its own request: one that refused the connection has
// the refused outcome and no opened_at, and the one that answered has the local socket the target
// saw. The addresses recorded are the ones nyx dialled.
func TestRequestLogTargetEachAddressTried(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	srv := newSeenServer(t, false, nil)
	p := srv.port
	eg := refTarget(t, clk, egress.Options{DialMap: map[string]string{
		hostPort("192.0.2.11", p): closedAddr(t),
		hostPort("192.0.2.12", p): hostPort("127.0.0.1", p),
	}}, p)
	ctx, rec := egress.WithRelayRecorder(context.Background())

	if _, ok := get(t, ctx, eg, egress.Root("two.example.com", "http", p)).(egress.Response); !ok {
		t.Fatal("the second address did not answer")
	}
	got := recorded(t, "two addresses", rec, 2)
	url := "http://two.example.com:" + strconv.Itoa(p) + "/"
	wantShape(t, "the refused address", got[0], egress.RequestRecord{Type: "http", Address: "192.0.2.11", Port: p,
		URL: url, Route: "direct", Outcome: "refused"})
	clk.checkTimes(t, "the refused address", got[0], no)
	wantShape(t, "the answering address", got[1], egress.RequestRecord{Type: "http", Address: "192.0.2.12", Port: p,
		URL: url, Route: "direct"})
	clk.checkTimes(t, "the answering address", got[1], yes)
	if s := srv.only(t, "two addresses"); got[1].Local != s.remote {
		t.Errorf("the answering address: local %q, but the target saw %q", got[1].Local, s.remote)
	}
	distinctIDs(t, "two addresses", got...)
}

// A target that accepts the request and never answers gives no-answer; a TLS handshake that fails
// gives failed; a closed port gives refused.
func TestRequestLogTargetHTTPOutcomes(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	var mu sync.Mutex
	var silentFrom []string
	silent := serveTCP(t, func(c net.Conn) {
		mu.Lock()
		silentFrom = append(silentFrom, c.RemoteAddr().String())
		mu.Unlock()
		_, _ = io.Copy(io.Discard, c) // reads the request and never answers
	})
	plain := newSeenServer(t, false, nil)
	closed := portOf(t, closedAddr(t))
	eg := refTarget(t, clk, egress.Options{HTTPTimeout: 300 * time.Millisecond}, silent, plain.port, closed)

	for _, c := range []struct {
		what, scheme string
		port         int
		outcome      string
		opened       *bool
		serverName   string
	}{
		{"no answer", "http", silent, "no-answer", yes, ""},
		{"TLS to a plain HTTP server", "https", plain.port, "failed", yes, "www.example.com"},
		{"closed port", "http", closed, "refused", no, ""},
	} {
		ctx, rec := egress.WithRelayRecorder(context.Background())
		res := get(t, ctx, eg, egress.Root("www.example.com", c.scheme, c.port))
		if _, ok := res.(egress.NoService); !ok {
			t.Errorf("%s: %#v, want no service", c.what, res)
		}
		r := recorded(t, c.what, rec, 1)[0]
		wantShape(t, c.what, r, egress.RequestRecord{Type: "http", Address: "127.0.0.1", Port: c.port,
			URL: c.scheme + "://www.example.com:" + strconv.Itoa(c.port) + "/", ServerName: c.serverName, Route: "direct", Outcome: c.outcome})
		clk.checkTimes(t, c.what, r, c.opened)
		if c.what == "no answer" {
			mu.Lock()
			from := slices.Clone(silentFrom)
			mu.Unlock()
			if !slices.Contains(from, r.Local) {
				t.Errorf("%s: local %q, but the target saw connections from %v", c.what, r.Local, from)
			}
		}
	}
}

// Through the relay, a target request has the relay route and, as its local address, nyx's
// socket to the relay; the address and port are the target's.
func TestRequestLogTargetHTTPThroughRelay(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	w, tap := refRelayWorld(t, clk, worldConfig{}, nil)
	w.target("192.0.2.10:80", newWebServer(t, false).addr)
	ctx, rec := egress.WithRelayRecorder(context.Background())

	res, err := w.http().Get(ctx, egress.Root("www.example.com", "http", 80))
	if !isResponse(res) || err != nil {
		t.Fatalf("GET through the relay: %#v, %v", res, err)
	}
	r := recorded(t, "through the relay", rec, 1)[0]
	wantShape(t, "through the relay", r, egress.RequestRecord{Type: "http", Address: "192.0.2.10", Port: 80,
		URL: "http://www.example.com/", Route: "relay"})
	clk.checkTimes(t, "through the relay", r, yes)
	tap.fromRelaySocket(t, "through the relay", r.Local)
}

// A port check is a tcp request: sent_at is when the connect started and opened_at when it
// completed. A closed port is refused, with no opened_at.
func TestRequestLogPortCheck(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	var mu sync.Mutex
	var from []string
	open := serveTCP(t, func(c net.Conn) {
		mu.Lock()
		from = append(from, c.RemoteAddr().String())
		mu.Unlock()
		sshBanner(c)
	})
	closed := portOf(t, closedAddr(t))
	eg := refTarget(t, clk, egress.Options{}, open, closed)
	tcp := eg.Clients(true, nil).TCP

	ctx, rec := egress.WithRelayRecorder(context.Background())
	if res, err := tcp.Connect(ctx, addr("127.0.0.1"), open); !isOpen(res) || err != nil {
		t.Fatalf("open port: %#v, %v", res, err)
	}
	r := recorded(t, "open port", rec, 1)[0]
	wantShape(t, "open port", r, egress.RequestRecord{Type: "tcp", Address: "127.0.0.1", Port: open, Route: "direct"})
	clk.checkTimes(t, "open port", r, yes)
	if r.OpenedAt.Before(r.SentAt) {
		t.Errorf("open port: opened_at %v is before sent_at %v, the connect's start", r.OpenedAt, r.SentAt)
	}
	mu.Lock()
	if len(from) != 1 || r.Local != from[0] {
		t.Errorf("open port: local %q, but the target saw connections from %v", r.Local, from)
	}
	mu.Unlock()

	ctx, rec = egress.WithRelayRecorder(context.Background())
	if res, err := tcp.Connect(ctx, addr("127.0.0.1"), closed); err != nil {
		t.Fatalf("closed port: %#v, %v", res, err)
	}
	r = recorded(t, "closed port", rec, 1)[0]
	wantShape(t, "closed port", r, egress.RequestRecord{Type: "tcp", Address: "127.0.0.1", Port: closed, Route: "direct", Outcome: "refused"})
	clk.checkTimes(t, "closed port", r, no)
}

// What the relay answers to a port check's CONNECT is its outcome: refused for 0x05, timeout for
// 0x06 or no reply in time, unreachable for 0x03 and 0x04, and failed for 0x01, 0x02, 0x07 and
// 0x08. Each is recorded with the relay route and nyx's socket to the relay.
func TestRequestLogPortCheckOutcomesThroughRelay(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	w, tap := refRelayWorld(t, clk, worldConfig{}, nil)
	cases := []struct {
		what    string
		act     egresstest.Action
		outcome string
	}{
		{"0x05", egresstest.Action{Rep: egresstest.RepRefused}, "refused"},
		{"0x06", egresstest.Action{Rep: egresstest.RepTTLExpired}, "timeout"},
		{"no reply", egresstest.Action{Stall: true}, "timeout"},
		{"0x03", egresstest.Action{Rep: egresstest.RepNetUnreachable}, "unreachable"},
		{"0x04", egresstest.Action{Rep: egresstest.RepHostUnreachable}, "unreachable"},
		{"0x01", egresstest.Action{Rep: egresstest.RepGeneralFailure}, "failed"},
		{"0x02", egresstest.Action{Rep: egresstest.RepNotAllowed}, "failed"},
		{"0x07", egresstest.Action{Rep: egresstest.RepCmdNotSupported}, "failed"},
		{"0x08", egresstest.Action{Rep: egresstest.RepAddrNotSupported}, "failed"},
	}
	for i, c := range cases {
		a := "192.0.2." + strconv.Itoa(20+i)
		if c.what == "0x08" {
			a = "2001:db8::20" // 0x08 to an IPv6 target says the relay has no IPv6
		}
		w.script(hostPort(a, 22), c.act)
		ctx, rec := egress.WithRelayRecorder(context.Background())
		_, _ = w.tcp().Connect(ctx, addr(a), 22)
		got := rec.Requests()
		if len(got) != 1 {
			t.Errorf("%s: %d requests recorded, want 1: %+v", c.what, len(got), got)
			continue
		}
		wantShape(t, c.what, got[0], egress.RequestRecord{Type: "tcp", Address: a, Port: 22, Route: "relay", Outcome: c.outcome})
		clk.checkTimes(t, c.what, got[0], nil)
		tap.fromRelaySocket(t, c.what, got[0].Local)
	}
	w.assertUp("after the scripted replies")
}

// --- What is not a request ---

// A request nyx refuses itself sends nothing and records nothing: the policy's refusal of a host,
// an address or a port, passive mode, a third-party call to an in-scope host and a rate wait the
// context cancels. A permitted request made with the same context is the only one recorded.
func TestRequestLogRefusalsRecordNothing(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	srv := newSeenServer(t, false, nil)
	eg := refTarget(t, clk, egress.Options{}, srv.port)
	c := eg.Clients(true, []string{"www.example.com"})
	ctx, rec := egress.WithRelayRecorder(context.Background())

	refusals := map[string]func() (any, error){
		"out-of-scope host": func() (any, error) {
			return c.HTTP.Get(ctx, egress.Root("www.other.test", "http", srv.port))
		},
		"port not allowed": func() (any, error) {
			return c.HTTP.Get(ctx, egress.Root("www.example.com", "http", srv.port+1))
		},
		"port check of a port not configured": func() (any, error) {
			return c.TCP.Connect(ctx, addr("127.0.0.1"), srv.port+1)
		},
		"port check outside scope": func() (any, error) {
			return c.TCP.Connect(ctx, addr("198.51.100.1"), srv.port)
		},
		"third party to an in-scope host": func() (any, error) {
			return c.ThirdParty.Do(ctx, sourceGet("www.example.com", "/"))
		},
	}
	for what, call := range refusals {
		res, err := call()
		if _, ok := res.(egress.Refused); !ok && err == nil {
			t.Errorf("%s: %#v, %v; want a refusal", what, res, err)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.TCP.Connect(cancelled, addr("127.0.0.1"), srv.port); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled rate wait: %v, want context.Canceled", err)
	}
	passive := refTarget(t, clk, egress.Options{}, srv.port)
	passive.SetPolicy(&egress.Policy{Scope: fixture.Scope(t, "example.com").Resolutions(refResolutions).Build(),
		Passive: true, Ports: []int{srv.port}})
	if res, _ := passive.Clients(true, nil).HTTP.Get(ctx, egress.Root("www.example.com", "http", srv.port)); !isRefused(res) {
		t.Errorf("passive: %#v, want a refusal", res)
	}
	if n := len(srv.requests()); n != 0 {
		t.Fatalf("refused requests reached the server %d times", n)
	}

	get(t, ctx, eg, egress.Root("www.example.com", "http", srv.port))
	r := recorded(t, "refusals, then one permitted request", rec, 1)[0]
	if r.Type != "http" || r.Port != srv.port || r.Outcome != "" {
		t.Errorf("the one request recorded is %+v, want the permitted GET", r)
	}
}

// Once the relay has said it has no IPv6, an IPv6 target is not sent to and nothing is recorded
// for it; nor once the relay is unusable.
func TestRequestLogRelayLatchesRecordNothing(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	w, _ := refRelayWorld(t, clk, worldConfig{}, nil)
	w.script("[2001:db8::10]:22", egresstest.Action{Rep: egresstest.RepAddrNotSupported})

	ctx, rec := egress.WithRelayRecorder(context.Background())
	_, _ = w.tcp().Connect(ctx, addr("2001:db8::10"), 22)
	recorded(t, "the CONNECT the relay answered 0x08", rec, 1)

	ctx, rec = egress.WithRelayRecorder(context.Background())
	if _, err := w.tcp().Connect(ctx, addr("2001:db8::10"), 22); !errors.Is(err, egress.ErrRelayNoIPv6) {
		t.Fatalf("a latched IPv6 port check: %v, want the IPv6 latch's error", err)
	}
	if _, err := w.http().Get(ctx, egress.Root("v6.example.com", "http", 80)); err == nil {
		t.Errorf("a latched IPv6 HTTP request did not fail")
	}
	recorded(t, "after the IPv6 latch", rec, 0)

	w.relay.SetHandshake(egresstest.HandshakeNoAcceptable)
	_, _ = w.tcp().Connect(context.Background(), addr("192.0.2.10"), 22) // the relay goes down
	before := w.relay.Accepts()
	ctx, rec = egress.WithRelayRecorder(context.Background())
	_, _ = w.tcp().Connect(ctx, addr("192.0.2.10"), 22)
	_, _ = w.http().Get(ctx, egress.Root("www.example.com", "http", 80))
	_, _ = w.dnsc().Query(ctx, "www.example.com", egress.TypeA)
	_, _ = w.thirdParty("api.source.test").Do(ctx, sourceGet("api.source.test", "/"))
	if n := w.relay.Accepts() - before; n != 0 {
		t.Fatalf("the relay was contacted %d times after it went down", n)
	}
	recorded(t, "after the relay went down", rec, 0)
}

// Lookups through this machine's resolver (the local resolver client) are not requests nyx
// records; a query nyx sends to its own resolver with the same context is.
func TestRequestLogLocalResolverIsNotRecorded(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	local := egresstest.NewDNS(t)
	local.A("nas.corp.example", "192.0.2.10")
	local.PTR("192.0.2.10", "nas.corp.example")
	public := newTapDNS(t)
	eg := refTarget(t, clk, egress.Options{LocalResolverAddr: local.Addr, ResolverAddrs: []string{public.addr},
		DNSTimeout: time.Second})
	ctx, rec := egress.WithRelayRecorder(context.Background())

	if got, err := eg.Local().Addrs(ctx, "nas.corp.example"); err != nil || len(got) != 1 {
		t.Fatalf("local lookup: %v, %v", got, err)
	}
	if _, err := eg.Local().PTR(ctx, addr("192.0.2.10")); err != nil {
		t.Fatalf("local PTR: %v", err)
	}
	if _, err := eg.Clients(false, nil).DNS.Query(ctx, "www.example.com", egress.TypeA); err != nil {
		t.Fatalf("query: %v", err)
	}
	r := recorded(t, "local lookups, then a query", rec, 1)[0]
	if r.Type != "dns" || r.Port != portOf(t, public.addr) {
		t.Errorf("recorded %+v, want only the query to nyx's resolver", r)
	}
}

// Calls with a context that has no recorder work as ever and panic nowhere, and record nothing
// in a recorder another context carries.
func TestRequestLogWithoutRecorder(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	srv := newSeenServer(t, false, nil)
	src := newSeenServer(t, false, nil)
	d := newTapDNS(t)
	eg := refTarget(t, clk, egress.Options{ResolverAddrs: []string{d.addr}, DNSTimeout: time.Second,
		SourceBaseURLs: map[string]string{"api.source.test": src.srv.URL}}, srv.port)
	c := eg.Clients(true, []string{"api.source.test"})
	calls := func(ctx context.Context) {
		t.Helper()
		if res, err := c.HTTP.Get(ctx, egress.Root("www.example.com", "http", srv.port)); !isResponse(res) || err != nil {
			t.Errorf("GET: %#v, %v", res, err)
		}
		if res, err := c.TCP.Connect(ctx, addr("127.0.0.1"), srv.port); !isOpen(res) || err != nil {
			t.Errorf("port check: %#v, %v", res, err)
		}
		if _, err := c.DNS.Query(ctx, "www.example.com", egress.TypeA); err != nil {
			t.Errorf("query: %v", err)
		}
		if _, err := c.ThirdParty.Do(ctx, sourceGet("api.source.test", "/q")); err != nil {
			t.Errorf("third party: %v", err)
		}
	}
	_, rec := egress.WithRelayRecorder(context.Background())
	calls(context.Background())
	recorded(t, "calls without a recorder", rec, 0)

	ctx, rec := egress.WithRelayRecorder(context.Background())
	calls(ctx)
	got := recorded(t, "the same calls with a recorder", rec, 4)
	for _, typ := range []string{"http", "tcp", "dns", "source"} {
		if n := len(ofType(got, typ)); n != 1 {
			t.Errorf("%d %s requests recorded, want 1: %+v", n, typ, got)
		}
	}
}

// --- DNS ---

// A UDP query records the resolver's address and port, the udp transport, the name and record
// type, the direct route and the socket the resolver saw, with no opened_at. A reply of any
// rcode is a reply, with no outcome.
func TestRequestLogUDPQuery(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	d := newTapDNS(t)
	eg := refTarget(t, clk, egress.Options{ResolverAddrs: []string{d.addr}, DNSTimeout: time.Second})
	ctx, rec := egress.WithRelayRecorder(context.Background())

	if _, err := eg.Clients(false, nil).DNS.Query(ctx, "www.example.com", egress.TypeA); err != nil {
		t.Fatal(err)
	}
	r := recorded(t, "one query", rec, 1)[0]
	wantShape(t, "one query", r, egress.RequestRecord{Type: "dns", Address: "127.0.0.1", Port: portOf(t, d.addr),
		Transport: "udp", Name: "www.example.com", RecordType: "A", Route: "direct"})
	clk.checkTimes(t, "one query", r, no)
	if from := d.clients("udp"); len(from) != 1 || r.Local != from[0] {
		t.Errorf("local %q, but the resolver saw queries from %v", r.Local, from)
	}

	nx := egresstest.NewDNS(t)
	nx.Rcode("nx.example.com", mdns.RcodeNameError)
	eg = refTarget(t, clk, egress.Options{ResolverAddrs: []string{nx.Addr}, DNSTimeout: time.Second})
	ctx, rec = egress.WithRelayRecorder(context.Background())
	if res, err := eg.Clients(false, nil).DNS.Query(ctx, "nx.example.com", egress.TypeAAAA); err != nil || res.RCode != egress.RCodeNXDomain {
		t.Fatalf("NXDOMAIN: %+v, %v", res, err)
	}
	r = recorded(t, "NXDOMAIN", rec, 1)[0]
	wantShape(t, "NXDOMAIN", r, egress.RequestRecord{Type: "dns", Address: "127.0.0.1", Port: portOf(t, nx.Addr),
		Transport: "udp", Name: "nx.example.com", RecordType: "AAAA", Route: "direct"})
}

// A truncated UDP answer is followed by the same query over TCP, and both are requests; the TCP
// one has an opened_at.
func TestRequestLogUDPTruncationFallsBackToTCP(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	d := egresstest.NewDNS(t)
	d.A("big.example.com", "192.0.2.1")
	d.TruncateUDP("big.example.com")
	eg := refTarget(t, clk, egress.Options{ResolverAddrs: []string{d.Addr}, DNSTimeout: time.Second})
	ctx, rec := egress.WithRelayRecorder(context.Background())

	if res, err := eg.Clients(false, nil).DNS.Query(ctx, "big.example.com", egress.TypeA); err != nil || len(res.Answers) != 1 {
		t.Fatalf("query: %+v, %v", res, err)
	}
	got := recorded(t, "truncated, then TCP", rec, 2)
	for i, tr := range []string{"udp", "tcp"} {
		wantShape(t, tr, got[i], egress.RequestRecord{Type: "dns", Address: "127.0.0.1", Port: portOf(t, d.Addr),
			Transport: tr, Name: "big.example.com", RecordType: "A", Route: "direct"})
		if !isLoopbackHostPort(got[i].Local) {
			t.Errorf("%s: local %q, want nyx's loopback socket", tr, got[i].Local)
		}
	}
	clk.checkTimes(t, "udp", got[0], no)
	clk.checkTimes(t, "tcp", got[1], yes)
	if got[1].SentAt.Before(got[0].SentAt) {
		t.Errorf("the TCP query's sent_at %v is before the UDP one's %v", got[1].SentAt, got[0].SentAt)
	}
	distinctIDs(t, "truncated, then TCP", got...)
}

// Each resolver a query tries is a request: one that never answered has no-answer, and the one
// that answered none. The rotation starts at a different resolver for each query, so one of two
// queries tries both and the other only the one that answers.
func TestRequestLogResolverRotation(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	lost, ok := egresstest.NewDNS(t), egresstest.NewDNS(t)
	lost.Drop("www.example.com")
	ok.A("www.example.com", "192.0.2.10")
	eg := refTarget(t, clk, egress.Options{ResolverAddrs: []string{lost.Addr, ok.Addr}, DNSTimeout: 200 * time.Millisecond})
	dnsc := eg.Clients(false, nil).DNS

	var both, one []egress.RequestRecord
	for i := range 2 {
		ctx, rec := egress.WithRelayRecorder(context.Background())
		if _, err := dnsc.Query(ctx, "www.example.com", egress.TypeA); err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
		if got := rec.Requests(); len(got) == 2 {
			both = got
		} else {
			one = got
		}
	}
	answered := egress.RequestRecord{Type: "dns", Address: "127.0.0.1", Port: portOf(t, ok.Addr),
		Transport: "udp", Name: "www.example.com", RecordType: "A", Route: "direct"}
	if len(both) != 2 || len(one) != 1 {
		t.Fatalf("the two queries recorded %d and %d requests, want 2 and 1", len(both), len(one))
	}
	wantShape(t, "the resolver that never answered", both[0], egress.RequestRecord{Type: "dns", Address: "127.0.0.1",
		Port: portOf(t, lost.Addr), Transport: "udp", Name: "www.example.com", RecordType: "A", Route: "direct", Outcome: "no-answer"})
	clk.checkTimes(t, "the resolver that never answered", both[0], no)
	wantShape(t, "the next resolver", both[1], answered)
	wantShape(t, "the query that started at the answering resolver", one[0], answered)
	distinctIDs(t, "rotation", append(both, one...)...)
}

// A query on a pooled TCP connection records that connection's local address and open time,
// whichever job opened it.
func TestRequestLogPooledTCPQueryReuse(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	d := newTapDNS(t)
	eg := refTarget(t, clk, egress.Options{ResolverAddrs: []string{d.addr}, DNSTCPOnly: true, DNSTimeout: time.Second})
	dnsc := eg.Clients(false, nil).DNS

	var got []egress.RequestRecord
	for _, name := range []string{"a.example.com", "b.example.com"} {
		ctx, rec := egress.WithRelayRecorder(context.Background())
		if _, err := dnsc.Query(ctx, name, egress.TypeA); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		r := recorded(t, name, rec, 1)[0]
		wantShape(t, name, r, egress.RequestRecord{Type: "dns", Address: "127.0.0.1", Port: portOf(t, d.addr),
			Transport: "tcp", Name: name, RecordType: "A", Route: "direct"})
		clk.checkTimes(t, name, r, yes)
		got = append(got, r)
	}
	from := d.clients("tcp")
	if len(from) != 2 || from[0] != from[1] {
		t.Fatalf("the resolver saw queries from %v; want both on one connection", from)
	}
	for i, r := range got {
		if r.Local != from[0] {
			t.Errorf("query %d: local %q, but the resolver saw %q", i, r.Local, from[0])
		}
	}
	if !got[1].OpenedAt.Equal(got[0].OpenedAt) {
		t.Errorf("the reused connection's opened_at %v differs from when it opened, %v", got[1].OpenedAt, got[0].OpenedAt)
	}
	if !got[0].SentAt.Before(got[1].SentAt) {
		t.Errorf("the second query's sent_at %v is not after the first's %v", got[1].SentAt, got[0].SentAt)
	}
	distinctIDs(t, "pooled queries", got...)
}

// A pooled connection the resolver closed while idle fails the query, which is retried on a new
// connection: both are requests, the first on the old connection with an outcome, the second on
// the new one with none.
func TestRequestLogPooledTCPRetryOnNewConnection(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	d := egresstest.NewDNS(t)
	d.A("www.example.com", "192.0.2.10")
	eg := refTarget(t, clk, egress.Options{ResolverAddrs: []string{d.Addr}, DNSTCPOnly: true, DNSTimeout: time.Second})
	dnsc := eg.Clients(false, nil).DNS

	ctx, rec := egress.WithRelayRecorder(context.Background())
	if _, err := dnsc.Query(ctx, "www.example.com", egress.TypeA); err != nil {
		t.Fatalf("first query: %v", err)
	}
	d.CloseTCP()
	ctx2, rec2 := egress.WithRelayRecorder(context.Background())
	if res, err := dnsc.Query(ctx2, "www.example.com", egress.TypeA); err != nil || len(res.Answers) != 1 {
		t.Fatalf("query after the resolver closed the connection: %+v, %v", res, err)
	}
	if n := d.TCPConns(); n != 2 {
		t.Fatalf("the resolver accepted %d connections, want 2", n)
	}
	old := recorded(t, "the first query", rec, 1)[0]
	got := recorded(t, "the retried query", rec2, 2)
	want := egress.RequestRecord{Type: "dns", Address: "127.0.0.1", Port: portOf(t, d.Addr),
		Transport: "tcp", Name: "www.example.com", RecordType: "A", Route: "direct"}
	if o := got[0].Outcome; o != "no-answer" && o != "failed" {
		t.Errorf("the query on the closed connection: outcome %q, want no-answer or failed", o)
	}
	stale := got[0]
	stale.Outcome = ""
	wantShape(t, "the query on the closed connection", stale, want)
	wantShape(t, "the query on a new connection", got[1], want)
	if got[0].Local != old.Local || !got[0].OpenedAt.Equal(old.OpenedAt) {
		t.Errorf("the query on the closed connection: local %q opened %v, want the pooled connection's %q opened %v",
			got[0].Local, got[0].OpenedAt, old.Local, old.OpenedAt)
	}
	if got[1].Local == old.Local || !got[1].OpenedAt.After(old.OpenedAt) {
		t.Errorf("the retried query: local %q opened %v, want a new connection (the old was %q opened %v)",
			got[1].Local, got[1].OpenedAt, old.Local, old.OpenedAt)
	}
	clk.checkTimes(t, "the retried query", got[1], yes)
	distinctIDs(t, "the first query and the retry", old, got[0], got[1])
}

// Through the relay, a DNS query goes over TCP with the relay route and nyx's socket to the relay.
func TestRequestLogQueryThroughRelay(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	w, tap := refRelayWorld(t, clk, worldConfig{}, nil)
	w.dns[0].A("www.example.com", "192.0.2.10")
	ctx, rec := egress.WithRelayRecorder(context.Background())

	if _, err := w.dnsc().Query(ctx, "www.example.com", egress.TypeA); err != nil {
		t.Fatal(err)
	}
	r := recorded(t, "through the relay", rec, 1)[0]
	wantShape(t, "through the relay", r, egress.RequestRecord{Type: "dns", Address: "127.0.0.1", Port: portOf(t, w.resolvers[0].addr),
		Transport: "tcp", Name: "www.example.com", RecordType: "A", Route: "relay"})
	clk.checkTimes(t, "through the relay", r, yes)
	tap.fromRelaySocket(t, "through the relay", r.Local)
}

// A TCP query to a resolver that refuses the connection is refused.
func TestRequestLogRefusedTCPQuery(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	closed := closedAddr(t)
	eg := refTarget(t, clk, egress.Options{ResolverAddrs: []string{closed}, DNSTCPOnly: true, DNSTimeout: time.Second})
	ctx, rec := egress.WithRelayRecorder(context.Background())

	if _, err := eg.Clients(false, nil).DNS.Query(ctx, "www.example.com", egress.TypeA); err == nil {
		t.Fatal("a query to a closed port succeeded")
	}
	r := recorded(t, "refused", rec, 1)[0]
	wantShape(t, "refused", r, egress.RequestRecord{Type: "dns", Address: "127.0.0.1", Port: portOf(t, closed),
		Transport: "tcp", Name: "www.example.com", RecordType: "A", Route: "direct", Outcome: "refused"})
	clk.checkTimes(t, "refused", r, no)
}

// No recorded request holds the relay's credentials or a source's key: a request through the
// relay says only that it took the relay route, and its local address is nyx's own socket.
func TestRequestLogHoldsNoRelayCredentialsOrKeys(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	w, tap := refRelayWorld(t, clk, worldConfig{user: relayUser, pass: relayPass},
		func(o *egress.Options) { o.Keys = routingKeys })
	w.relay.RequireAuth(relayUser, relayPass)
	w.target("192.0.2.10:22", loopback(serveTCP(t, sshBanner)))
	w.target("192.0.2.10:80", newWebServer(t, false).addr)
	w.dns[0].A("www.example.com", "192.0.2.10")
	newSourceServer(t, w, "api.shodan.io", false)
	ctx, rec := egress.WithRelayRecorder(context.Background())

	if res, err := w.tcp().Connect(ctx, addr("192.0.2.10"), 22); !isOpen(res) || err != nil {
		t.Fatalf("port check: %#v, %v", res, err)
	}
	if res, err := w.http().Get(ctx, egress.Root("www.example.com", "http", 80)); !isResponse(res) || err != nil {
		t.Fatalf("GET: %#v, %v", res, err)
	}
	if _, err := w.dnsc().Query(ctx, "www.example.com", egress.TypeA); err != nil {
		t.Fatalf("query: %v", err)
	}
	if _, err := w.thirdParty("api.shodan.io").Do(ctx, egress.ThirdPartyRequest{Method: http.MethodGet,
		URL: "https://api.shodan.io/shodan/host/192.0.2.1?minify=true", KeySource: "shodan"}); err != nil {
		t.Fatalf("third party: %v", err)
	}
	got := recorded(t, "four requests through the relay", rec, 4)
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{relayUser, relayPass} {
		if strings.Contains(string(b), secret) {
			t.Errorf("a relay credential is in the recorded requests: %s", b)
		}
	}
	noKeys(t, "through the relay", routingKeys, got)
	for _, r := range got {
		if r.Route != "relay" {
			t.Errorf("a %s request has route %q, want relay", r.Type, r.Route)
		}
		tap.fromRelaySocket(t, r.Type, r.Local)
	}
	if src := ofType(got, "source"); len(src) == 1 && src[0].URL != "https://api.shodan.io/shodan/host/192.0.2.1?key=****&minify=true" {
		t.Errorf("the source request's URL is %q, want its key masked in the order sent", src[0].URL)
	}
}

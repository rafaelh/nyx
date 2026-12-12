package egress_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/pflag"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// ridHeader is the request-ID header the tests configure.
const ridHeader = "X-Nyx-Request"

// ridCounter is an Options.NewRequestID that gives rid-1, rid-2 and so on.
type ridCounter struct{ n atomic.Int64 }

func (c *ridCounter) next() string { return "rid-" + strconv.FormatInt(c.n.Add(1), 10) }

// headerValues is every value of the header named name, matched ignoring case, in h.
func headerValues(h http.Header, name string) []string {
	var out []string
	for k, vs := range h {
		if strings.EqualFold(k, name) {
			out = append(out, vs...)
		}
	}
	return out
}

// wireIDs is the one request-ID value each request s received carried, failing the test for a
// request with none or more than one.
func wireIDs(t *testing.T, what string, s *seenServer) []string {
	t.Helper()
	var out []string
	for i, r := range s.requests() {
		vs := headerValues(r.header, ridHeader)
		if len(vs) != 1 || vs[0] == "" {
			t.Errorf("%s: request %d (%s) carried %s %q, want one value", what, i, r.uri, ridHeader, vs)
			continue
		}
		out = append(out, vs[0])
	}
	return out
}

func distinct(vs []string) bool {
	s := slices.Clone(vs)
	slices.Sort(s)
	return len(slices.Compact(s)) == len(vs)
}

// Every target HTTP request, each redirect hop and a HEAD alike, carries the configured header
// with a value no other request shares, made by Options.NewRequestID, and its record holds that
// value.
func TestRequestIDHeaderOnEveryTargetRequest(t *testing.T) {
	t.Parallel()
	clk, ids := &refClock{}, &ridCounter{}
	srv := newSeenServer(t, false, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/landing", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("landed"))
	})
	eg := refTarget(t, clk, egress.Options{RequestIDHeader: ridHeader, NewRequestID: ids.next}, srv.port)
	ctx, rec := egress.WithRelayRecorder(context.Background())

	first, ok := get(t, ctx, eg, egress.Root("www.example.com", "http", srv.port)).(egress.Response)
	if !ok {
		t.Fatal("the first hop got no response")
	}
	next, err := egress.Redirect(first)
	if err != nil {
		t.Fatal(err)
	}
	get(t, ctx, eg, next)
	if _, err := eg.Clients(true, nil).HTTP.Head(ctx, egress.Root("www.example.com", "http", srv.port)); err != nil {
		t.Fatal(err)
	}

	wire := wireIDs(t, "three requests", srv)
	if len(wire) != 3 || !distinct(wire) {
		t.Fatalf("the target saw request IDs %q, want three distinct values", wire)
	}
	for _, v := range wire {
		if !strings.HasPrefix(v, "rid-") {
			t.Errorf("the target saw request ID %q, which Options.NewRequestID did not make", v)
		}
	}
	got := recorded(t, "three requests", rec, 3)
	for i, r := range got {
		if r.RequestID != wire[i] {
			t.Errorf("request %d: recorded request ID %q, but the target saw %q", i, r.RequestID, wire[i])
		}
	}
}

// When a target request tries two addresses, the request the target receives carries a value no
// other recorded request has, and its record holds it.
func TestRequestIDHeaderEachAddressTried(t *testing.T) {
	t.Parallel()
	clk, ids := &refClock{}, &ridCounter{}
	srv := newSeenServer(t, false, nil)
	p := srv.port
	eg := refTarget(t, clk, egress.Options{RequestIDHeader: ridHeader, NewRequestID: ids.next, DialMap: map[string]string{
		hostPort("192.0.2.11", p): closedAddr(t),
		hostPort("192.0.2.12", p): hostPort("127.0.0.1", p),
	}}, p)
	ctx, rec := egress.WithRelayRecorder(context.Background())

	get(t, ctx, eg, egress.Root("two.example.com", "http", p))
	wire := wireIDs(t, "two addresses", srv)
	got := recorded(t, "two addresses", rec, 2)
	if len(wire) != 1 || got[1].RequestID != wire[0] {
		t.Errorf("the answering address: recorded request ID %q, but the target saw %q", got[1].RequestID, wire)
	}
	var recordedIDs []string
	for _, r := range got {
		if r.RequestID != "" {
			recordedIDs = append(recordedIDs, r.RequestID)
		}
	}
	if !distinct(recordedIDs) {
		t.Errorf("two recorded requests share a request ID: %q", recordedIDs)
	}
}

// Without Options.NewRequestID, each value is 128 random bits as 32 hex digits, and no two
// requests share one.
func TestRequestIDHeaderDefaultValues(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	srv := newSeenServer(t, false, nil)
	eg := refTarget(t, clk, egress.Options{RequestIDHeader: ridHeader}, srv.port)
	ctx, rec := egress.WithRelayRecorder(context.Background())

	for range 3 {
		get(t, ctx, eg, egress.Root("www.example.com", "http", srv.port))
	}
	wire := wireIDs(t, "three requests", srv)
	hex32 := regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	for _, v := range wire {
		if !hex32.MatchString(v) {
			t.Errorf("request ID %q is not 32 hex digits", v)
		}
	}
	if len(wire) != 3 || !distinct(wire) {
		t.Errorf("the target saw request IDs %q, want three distinct values", wire)
	}
	got := recorded(t, "three requests", rec, 3)
	for i, r := range got {
		if i < len(wire) && r.RequestID != wire[i] {
			t.Errorf("request %d: recorded request ID %q, but the target saw %q", i, r.RequestID, wire[i])
		}
	}
}

// Through the relay, a target request carries the header too.
func TestRequestIDHeaderThroughRelay(t *testing.T) {
	t.Parallel()
	clk, ids := &refClock{}, &ridCounter{}
	w, _ := refRelayWorld(t, clk, worldConfig{}, func(o *egress.Options) { o.RequestIDHeader, o.NewRequestID = ridHeader, ids.next })
	srv := newSeenServer(t, false, nil)
	w.target("192.0.2.10:80", loopback(srv.port))
	ctx, rec := egress.WithRelayRecorder(context.Background())

	if res, err := w.http().Get(ctx, egress.Root("www.example.com", "http", 80)); !isResponse(res) || err != nil {
		t.Fatalf("GET through the relay: %#v, %v", res, err)
	}
	wire := wireIDs(t, "through the relay", srv)
	r := recorded(t, "through the relay", rec, 1)[0]
	if len(wire) != 1 || r.RequestID != wire[0] {
		t.Errorf("recorded request ID %q, but the target saw %q", r.RequestID, wire)
	}
}

// With the header configured, third-party requests (direct or through a broker), DNS queries and
// port checks carry no request ID and record none, while a target HTTP request made with them
// does.
func TestRequestIDHeaderOnlyOnTargetHTTP(t *testing.T) {
	t.Parallel()
	clk, ids := &refClock{}, &ridCounter{}
	target := newSeenServer(t, false, nil)
	src := newSeenServer(t, false, nil)
	d := newTapDNS(t)
	portBytes := make(chan int, 1)
	port := serveTCP(t, func(c net.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := io.Copy(io.Discard, c)
		portBytes <- int(n)
	})
	eg := refTarget(t, clk, egress.Options{RequestIDHeader: ridHeader, NewRequestID: ids.next,
		ResolverAddrs: []string{d.addr}, DNSTimeout: time.Second,
		SourceBaseURLs: map[string]string{sourceHost: src.srv.URL}}, target.port, port)
	c := eg.Clients(true, []string{sourceHost})
	ctx, rec := egress.WithRelayRecorder(context.Background())

	sourceCall(t, ctx, eg, sourceHost, sourceGet(sourceHost, "/q"))
	if _, err := c.DNS.Query(ctx, "www.example.com", egress.TypeA); err != nil {
		t.Fatalf("query: %v", err)
	}
	if res, err := c.TCP.Connect(ctx, addr("127.0.0.1"), port); !isOpen(res) || err != nil {
		t.Fatalf("port check: %#v, %v", res, err)
	}
	get(t, ctx, eg, egress.Root("www.example.com", "http", target.port))

	if vs := headerValues(src.only(t, "source").header, ridHeader); len(vs) != 0 {
		t.Errorf("a third-party request carried %s %q", ridHeader, vs)
	}
	select {
	case n := <-portBytes:
		if n != 0 {
			t.Errorf("a port check sent %d bytes, want none", n)
		}
	case <-time.After(3 * time.Second):
		t.Error("the port check's connection was never closed")
	}
	wire := wireIDs(t, "target", target)
	got := recorded(t, "source, DNS, port check and target", rec, 4)
	for _, r := range got {
		switch r.Type {
		case "http":
			if len(wire) != 1 || r.RequestID != wire[0] {
				t.Errorf("the target request: recorded request ID %q, but the target saw %q", r.RequestID, wire)
			}
		default:
			if r.RequestID != "" {
				t.Errorf("a %s request recorded request ID %q, want none", r.Type, r.RequestID)
			}
		}
	}

	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	be := routingEgress(t, egress.Options{RequestIDHeader: ridHeader, NewRequestID: ids.next, Now: clk.now},
		map[string]string{"api.shodan.io": b.BaseURL("localhost")}, b.CA.Cert)
	ctx, rec = egress.WithRelayRecorder(context.Background())
	sourceCall(t, ctx, be, "api.shodan.io", sourceGet("api.shodan.io", "/q"))
	if vs := headerValues(routingOnly(t, "broker", b).Header, ridHeader); len(vs) != 0 {
		t.Errorf("a request to a broker carried %s %q", ridHeader, vs)
	}
	if r := recorded(t, "broker", rec, 1)[0]; r.RequestID != "" {
		t.Errorf("a request to a broker recorded request ID %q, want none", r.RequestID)
	}
}

// alwaysSent are the headers every target request carries without the setting: the three nyx
// sets and the Connection: close of a connection that is not kept.
var alwaysSent = []string{"Accept", "Accept-Language", "Connection", "User-Agent"}

// Unset, which is the default, no extra header is sent and no request ID is recorded.
func TestRequestIDHeaderUnsetSendsNothing(t *testing.T) {
	t.Parallel()
	clk, ids := &refClock{}, &ridCounter{}
	srv := newSeenServer(t, false, nil)
	eg := refTarget(t, clk, egress.Options{NewRequestID: ids.next}, srv.port)
	ctx, rec := egress.WithRelayRecorder(context.Background())

	get(t, ctx, eg, egress.Root("www.example.com", "http", srv.port))
	got := srv.only(t, "unset")
	for name, vs := range got.header {
		if !slices.Contains(alwaysSent, http.CanonicalHeaderKey(name)) {
			t.Errorf("the target received the header %s %q, which nyx does not send unless configured", name, vs)
		}
		for _, v := range vs {
			if strings.HasPrefix(v, "rid-") {
				t.Errorf("the target received a request ID in %s: %q", name, v)
			}
		}
	}
	if r := recorded(t, "unset", rec, 1)[0]; r.RequestID != "" {
		t.Errorf("recorded request ID %q with the setting unset", r.RequestID)
	}
}

// requestIDHeaderRefused reports whether config refuses name as http.request_id_header, given in
// the config file, with a problem naming the setting and the value.
func requestIDHeaderRefused(t *testing.T, name string) bool {
	t.Helper()
	fs := pflag.NewFlagSet("t", pflag.ContinueOnError)
	config.RegisterFlags(fs)
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "http:\n  request_id_header: '" + strings.ReplaceAll(name, "'", "''") + "'\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := config.Load(fs, path, nil)
	var probs clierr.Problems
	if !errors.As(err, &probs) {
		return false
	}
	return slices.ContainsFunc(probs, func(p clierr.Problem) bool {
		return p.Name == "http.request_id_header" && p.Value == name
	})
}

// Every header a target HTTP request carries, and the Host it names, is refused as the request-ID
// header in any case, so the list config refuses can't fall behind the headers egress sets.
func TestRequestIDHeaderRefusesEveryHeaderTargetRequestsCarry(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	srv := newSeenServer(t, false, nil)
	eg := refTarget(t, clk, egress.Options{}, srv.port)
	get(t, context.Background(), eg, egress.Root("www.example.com", "http", srv.port))
	names := []string{"Host"}
	for name := range srv.only(t, "a target request").header {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		for _, n := range []string{name, strings.ToLower(name), strings.ToUpper(name)} {
			if !requestIDHeaderRefused(t, n) {
				t.Errorf("a target request carries %s, but %q is not refused as http.request_id_header", name, n)
			}
		}
	}
}

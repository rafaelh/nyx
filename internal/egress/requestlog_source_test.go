package egress_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// refSource is an Egress for third-party requests with the clock clk and o's settings, whose
// policy is thirdPartyEgress's.
func refSource(t *testing.T, clk *refClock, o egress.Options, base map[string]string) *egress.Egress {
	t.Helper()
	o.Now = clk.now
	o.RateDNS = max(o.RateDNS, 1000)
	if o.HTTPTimeout == 0 {
		o.HTTPTimeout = 3 * time.Second
	}
	if o.ConnectTimeout == 0 {
		o.ConnectTimeout = time.Second
	}
	return thirdPartyEgress(t, base, o)
}

func sourceCall(t *testing.T, ctx context.Context, eg *egress.Egress, host string, r egress.ThirdPartyRequest) {
	t.Helper()
	resp, err := eg.Clients(false, []string{host}).ThirdParty.Do(ctx, r)
	if err != nil {
		t.Fatalf("third-party request to %s: %v", host, err)
	}
	if resp.Status != http.StatusOK {
		t.Fatalf("third-party request to %s: status %d", host, resp.Status)
	}
}

// pathQuery is the path and query of a recorded URL.
func pathQuery(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Errorf("recorded URL %q does not parse: %v", raw, err)
		return ""
	}
	return u.RequestURI()
}

// Without a relay or nyx's own resolvers, a source request is recorded with the direct route and
// the local socket the source saw. The source's hostname is looked up through this machine's
// resolver, so no DNS query is recorded.
func TestRequestLogSourceDirect(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	src := newSeenServer(t, false, nil)
	eg := refSource(t, clk, egress.Options{}, map[string]string{sourceHost: "http://localhost:" + strconv.Itoa(src.port)})
	ctx, rec := egress.WithRelayRecorder(context.Background())

	sourceCall(t, ctx, eg, sourceHost, sourceGet(sourceHost, "/q?x=1"))
	r := recorded(t, "one source request", rec, 1)[0]
	if r.Type != "source" || r.Route != "direct" || r.Outcome != "" || r.RequestID != "" || r.BrokerURL != "" ||
		r.Transport != "" || r.Name != "" || r.RecordType != "" || r.Address != "" {
		t.Errorf("recorded %+v, want a direct source request with no outcome, broker, DNS fields or request ID", r)
	}
	if got := pathQuery(t, r.URL); got != "/q?x=1" {
		t.Errorf("recorded URL %q, want the request's path and query /q?x=1", r.URL)
	}
	clk.checkTimes(t, "source", r, yes)
	if r.OpenedAt.After(r.SentAt) {
		t.Errorf("opened_at %v is after sent_at %v", r.OpenedAt, r.SentAt)
	}
	if s := src.only(t, "direct"); r.Local != s.remote {
		t.Errorf("local %q, but the source saw the request come from %q", r.Local, s.remote)
	}
}

// brokerFor is a localhost fake broker that records the address each request came from.
func brokerFor(t *testing.T) (*egresstest.Broker, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var from []string
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{Handler: func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		from = append(from, r.RemoteAddr)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}})
	return b, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(from)
	}
}

// noKeys fails if any configured key, in any form a URL might carry it, is in the JSON of rs.
func noKeys(t *testing.T, what string, keys map[string]config.Secret, rs []egress.RequestRecord) {
	t.Helper()
	b, err := json.Marshal(rs)
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range keys {
		for _, form := range []string{k.Reveal(), url.QueryEscape(k.Reveal())} {
			if strings.Contains(string(b), form) {
				t.Errorf("%s: the %s key is in the recorded requests: %s", what, name, b)
			}
		}
	}
}

// Through a broker, a source request records the source's hostname, port and URL as nyx asked for
// them, the URL the broker received and the broker route. A key that goes in the query is
// recorded as **** in the place and order it was sent; a key in a header or the body is in no
// recorded field.
func TestRequestLogSourceThroughBroker(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	b, from := brokerFor(t)
	o := egress.Options{Keys: routingKeys, Now: clk.now}
	brokers := map[string]string{}
	for _, h := range []string{"api.shodan.io", "www.virustotal.com", "subdomains.whoisxmlapi.com"} {
		brokers[h] = b.BaseURL("localhost")
	}
	eg := routingEgress(t, o, brokers, b.CA.Cert)
	ctx, rec := egress.WithRelayRecorder(context.Background())

	sourceCall(t, ctx, eg, "api.shodan.io", egress.ThirdPartyRequest{Method: http.MethodGet,
		URL: "https://api.shodan.io/shodan/host/192.0.2.1?minify=true&history=false", KeySource: "shodan"})
	got := recorded(t, "the shodan request", rec, 1)
	r := got[0]
	const query = "history=false&key=****&minify=true"
	const sent = "/shodan/host/192.0.2.1?" + query
	wantShape(t, "shodan through the broker", r, egress.RequestRecord{Type: "source", Host: "api.shodan.io", Port: 443,
		URL: "https://api.shodan.io" + sent, Route: "broker", BrokerURL: "https://localhost:" + b.Port + sent})
	clk.checkTimes(t, "shodan through the broker", r, yes)
	if f := from(); len(f) != 1 || r.Local != f[0] {
		t.Errorf("local %q, but the broker saw requests from %v", r.Local, f)
	}
	br := routingOnly(t, "shodan", b)
	if masked := strings.ReplaceAll(br.RawQuery, routingKeys["shodan"].Reveal(), "****"); masked != query {
		t.Errorf("the broker received the query %q; the recorded one, %q, is not it with the key masked", br.RawQuery, sent)
	}

	sourceCall(t, ctx, eg, "www.virustotal.com", egress.ThirdPartyRequest{Method: http.MethodGet,
		URL: "https://www.virustotal.com/api/v3/domains/example.org", KeySource: "virustotal"})
	sourceCall(t, ctx, eg, "subdomains.whoisxmlapi.com", egress.ThirdPartyRequest{Method: http.MethodPost,
		URL: "https://subdomains.whoisxmlapi.com/api/v1", ContentType: "application/json",
		Body: []byte(`{"domains":{"include":["example.org"]}}`), KeySource: "whoisxml"})
	got = recorded(t, "three keyed requests", rec, 3)
	wantShape(t, "virustotal through the broker", got[1], egress.RequestRecord{Type: "source", Host: "www.virustotal.com", Port: 443,
		URL: "https://www.virustotal.com/api/v3/domains/example.org", Route: "broker",
		BrokerURL: "https://localhost:" + b.Port + "/api/v3/domains/example.org"})
	wantShape(t, "whoisxml through the broker", got[2], egress.RequestRecord{Type: "source", Host: "subdomains.whoisxmlapi.com", Port: 443,
		URL: "https://subdomains.whoisxmlapi.com/api/v1", Route: "broker", BrokerURL: "https://localhost:" + b.Port + "/api/v1"})
	noKeys(t, "keyed requests through a broker", routingKeys, got)
}

// An https broker reached through the relay has the relay-broker route, and nyx's socket to the
// relay as its local address.
func TestRequestLogSourceThroughBrokerAndRelay(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	relay := egresstest.NewSOCKS5(t)
	tap := newRelayTap(t)
	tap.to(relay.Addr)
	sess := egress.NewRelay(config.Relay{Addr: netip.MustParseAddrPort(tap.addr)}, nil)
	t.Cleanup(sess.Close)
	eg := routingEgress(t, egress.Options{Relay: sess, Keys: routingKeys, Now: clk.now},
		map[string]string{"api.shodan.io": b.BaseURL("localhost")}, b.CA.Cert)
	ctx, rec := egress.WithRelayRecorder(context.Background())

	sourceCall(t, ctx, eg, "api.shodan.io", egress.ThirdPartyRequest{Method: http.MethodGet,
		URL: "https://api.shodan.io/shodan/host/192.0.2.1", KeySource: "shodan"})
	r := recorded(t, "through the broker and the relay", rec, 1)[0]
	const sent = "/shodan/host/192.0.2.1?key=****"
	wantShape(t, "through the broker and the relay", r, egress.RequestRecord{Type: "source", Host: "api.shodan.io", Port: 443,
		URL: "https://api.shodan.io" + sent, Route: "relay-broker", BrokerURL: "https://localhost:" + b.Port + sent})
	clk.checkTimes(t, "through the broker and the relay", r, yes)
	tap.fromRelaySocket(t, "through the broker and the relay", r.Local)
	noKeys(t, "through the broker and the relay", routingKeys, []egress.RequestRecord{r})
}

// Two jobs' source requests on one pooled HTTP/2 connection through the relay each record that
// connection's local address and open time, and the relay route. The relay resolves the source's
// hostname, so no DNS query is recorded.
func TestRequestLogSourceReusedHTTP2ConnectionThroughRelay(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	w, tap := refRelayWorld(t, clk, worldConfig{}, nil)
	src := newSourceServer(t, w, "api.source.test", true)

	var got []egress.RequestRecord
	for _, path := range []string{"/q1", "/q2"} {
		ctx, rec := egress.WithRelayRecorder(context.Background())
		if _, err := w.thirdParty("api.source.test").Do(ctx, sourceGet("api.source.test", path)); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		r := recorded(t, path, rec, 1)[0]
		wantShape(t, path, r, egress.RequestRecord{Type: "source", Host: "api.source.test", Port: 443,
			URL: "https://api.source.test" + path, Route: "relay"})
		clk.checkTimes(t, path, r, yes)
		tap.fromRelaySocket(t, path, r.Local)
		got = append(got, r)
	}
	if p := src.requests(); len(p) != 2 || p[0] != 2 || p[1] != 2 {
		t.Fatalf("the source saw HTTP major versions %v, want [2 2]", p)
	}
	if n := len(tap.seen()); n != 1 {
		t.Fatalf("nyx opened %d connections to the relay, want the one HTTP/2 connection", n)
	}
	if got[1].Local != got[0].Local || !got[1].OpenedAt.Equal(got[0].OpenedAt) {
		t.Errorf("the second request: local %q opened %v; want the connection's, %q opened %v",
			got[1].Local, got[1].OpenedAt, got[0].Local, got[0].OpenedAt)
	}
	if !got[0].SentAt.Before(got[1].SentAt) {
		t.Errorf("the second request's sent_at %v is not after the first's %v", got[1].SentAt, got[0].SentAt)
	}
	distinctIDs(t, "two requests on one connection", got...)
}

// With nyx's own resolvers, a source request's references include the A and AAAA queries made to
// open its connection. Another job's request that reuses the connection gets the same queries,
// with the same IDs, and the connection's local address and open time.
func TestRequestLogSourceLookupsGoWithTheConnection(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	src := newSeenServer(t, false, nil) // keeps connections alive
	d := egresstest.NewDNS(t)
	d.A(sourceHost, "127.0.0.1")
	eg := resolvingEgress(t, d, egress.Options{ConfiguredResolvers: true, Now: clk.now},
		"http://"+sourceHost+":"+strconv.Itoa(src.port))

	jobs := make([][]egress.RequestRecord, 2)
	for i := range jobs {
		ctx, rec := egress.WithRelayRecorder(context.Background())
		sourceCall(t, ctx, eg, sourceHost, sourceGet(sourceHost, "/q"))
		jobs[i] = rec.Requests()
	}
	seen := src.requests()
	if len(seen) != 2 || seen[0].remote != seen[1].remote {
		t.Fatalf("the source saw %+v; want two requests on one connection", seen)
	}
	if a, aaaa := d.Count(sourceHost, "A"), d.Count(sourceHost, "AAAA"); a != 1 || aaaa != 1 {
		t.Fatalf("the resolver was asked A %d and AAAA %d times, want once each", a, aaaa)
	}
	dnsIDs := make([][]string, 2)
	for i, rs := range jobs {
		what := "job " + strconv.Itoa(i+1)
		srcs := ofType(rs, "source")
		if len(srcs) != 1 {
			t.Fatalf("%s: %d source requests recorded, want 1: %+v", what, len(srcs), rs)
		}
		if srcs[0].Local != seen[0].remote || srcs[0].Route != "direct" {
			t.Errorf("%s: local %q route %q; want the connection's %q, direct", what, srcs[0].Local, srcs[0].Route, seen[0].remote)
		}
		var types []string
		for _, r := range ofType(rs, "dns") {
			wantShape(t, what+" "+r.RecordType, r, egress.RequestRecord{Type: "dns", Address: "127.0.0.1", Port: portOf(t, d.Addr),
				Transport: "udp", Name: sourceHost, RecordType: r.RecordType, Route: "direct"})
			if !slices.Contains(dnsIDs[i], r.ID) {
				dnsIDs[i] = append(dnsIDs[i], r.ID)
			}
			types = append(types, r.RecordType)
		}
		if !slices.Contains(types, "A") || !slices.Contains(types, "AAAA") {
			t.Errorf("%s: the DNS queries recorded are %v, want the A and AAAA queries for %s", what, types, sourceHost)
		}
	}
	slices.Sort(dnsIDs[0])
	slices.Sort(dnsIDs[1])
	if len(dnsIDs[0]) != 2 || !slices.Equal(dnsIDs[0], dnsIDs[1]) {
		t.Errorf("the DNS queries' IDs are %v and %v; want the same two for both jobs", dnsIDs[0], dnsIDs[1])
	}
	s0, s1 := ofType(jobs[0], "source"), ofType(jobs[1], "source")
	if len(s0) == 1 && len(s1) == 1 && !s1[0].OpenedAt.Equal(s0[0].OpenedAt) {
		t.Errorf("the reused connection's opened_at %v differs from when it opened, %v", s1[0].OpenedAt, s0[0].OpenedAt)
	}
}

// Each address a source's hostname gives that nyx tries is a request: here the IPv4 address
// refuses and the IPv6 one answers.
func TestRequestLogSourceEachAddressTried(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	_, l6 := listenBothFamilies(t, true)
	v6 := serveOn(t, l6)
	d := egresstest.NewDNS(t)
	d.A(sourceHost, "127.0.0.1", "::1")
	eg := resolvingEgress(t, d, egress.Options{ConfiguredResolvers: true, Now: clk.now},
		"http://"+sourceHost+":"+strconv.Itoa(v6.port()))
	ctx, rec := egress.WithRelayRecorder(context.Background())

	sourceCall(t, ctx, eg, sourceHost, sourceGet(sourceHost, "/q"))
	srcs := ofType(rec.Requests(), "source")
	if len(srcs) != 2 {
		t.Fatalf("%d source requests recorded, want 2 (the refused address and the answering one): %+v", len(srcs), rec.Requests())
	}
	if srcs[0].Outcome != "refused" || srcs[1].Outcome != "" {
		t.Errorf("outcomes %q and %q, want refused then none", srcs[0].Outcome, srcs[1].Outcome)
	}
	clk.checkTimes(t, "the refused address", srcs[0], no)
	clk.checkTimes(t, "the answering address", srcs[1], yes)
	if srcs[1].SentAt.Before(srcs[0].SentAt) {
		t.Errorf("the answering address's sent_at %v is before the refused one's %v", srcs[1].SentAt, srcs[0].SentAt)
	}
}

// keepAliveServer is a loopback HTTP/1.1 server that answers "ok" and keeps each connection open,
// except that it closes its first connection, without a reply, once it has read the second
// request on it. It records the client address of each connection, in the order accepted.
func keepAliveServer(t *testing.T) (string, func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var from []string
	var conns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		closeConns(conns)
	})
	serve := func(c net.Conn, first bool) {
		defer c.Close()
		br := bufio.NewReader(c)
		for n := 0; ; n++ {
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, req.Body)
			if first && n == 1 {
				return // the second request on the first connection gets no reply
			}
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok")
		}
	}
	go func() {
		for i := 0; ; i++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			from = append(from, c.RemoteAddr().String())
			conns = append(conns, c)
			mu.Unlock()
			go serve(c, i == 0)
		}
	}()
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(from)
	}
}

// A request the transport retries on a new connection, after the pooled one closed without a
// reply, is two requests: the first on the pooled connection with no-answer, the second on the
// new one.
func TestRequestLogSourceTransportRetry(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	srv, from := keepAliveServer(t)
	eg := refSource(t, clk, egress.Options{}, map[string]string{sourceHost: "http://" + srv})

	ctx, rec := egress.WithRelayRecorder(context.Background())
	sourceCall(t, ctx, eg, sourceHost, sourceGet(sourceHost, "/a"))
	ctx2, rec2 := egress.WithRelayRecorder(context.Background())
	sourceCall(t, ctx2, eg, sourceHost, sourceGet(sourceHost, "/b"))
	conns := from()
	if len(conns) != 2 {
		t.Fatalf("the server accepted %d connections, want 2 (the pooled one and the retry's)", len(conns))
	}
	first := recorded(t, "the first request", rec, 1)[0]
	got := recorded(t, "the retried request", rec2, 2)
	for i, r := range got {
		if r.Type != "source" || pathQuery(t, r.URL) != "/b" {
			t.Errorf("attempt %d: recorded %+v, want the source request for /b", i, r)
		}
	}
	if got[0].Outcome != "no-answer" || got[0].Local != conns[0] || !got[0].OpenedAt.Equal(first.OpenedAt) {
		t.Errorf("the attempt on the pooled connection: outcome %q local %q opened %v; want no-answer on %q opened %v",
			got[0].Outcome, got[0].Local, got[0].OpenedAt, conns[0], first.OpenedAt)
	}
	if got[1].Outcome != "" || got[1].Local != conns[1] {
		t.Errorf("the retry: outcome %q local %q; want none, on the new connection %q", got[1].Outcome, got[1].Local, conns[1])
	}
	clk.checkTimes(t, "the retry", got[1], yes)
	distinctIDs(t, "the first request and the retry", first, got[0], got[1])
}

// A source that refuses the connection gives refused, and one that never answers gives no-answer.
func TestRequestLogSourceOutcomes(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	silent := serveTCP(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	for _, c := range []struct {
		what, base, outcome string
		opened              *bool
	}{
		{"refused", "http://" + closedAddr(t), "refused", no},
		{"no answer", "http://" + loopback(silent), "no-answer", yes},
	} {
		eg := refSource(t, clk, egress.Options{HTTPTimeout: 300 * time.Millisecond}, map[string]string{sourceHost: c.base})
		ctx, rec := egress.WithRelayRecorder(context.Background())
		if _, err := eg.Clients(false, []string{sourceHost}).ThirdParty.Do(ctx, sourceGet(sourceHost, "/q")); err == nil {
			t.Errorf("%s: the request succeeded", c.what)
		}
		r := recorded(t, c.what, rec, 1)[0]
		if r.Type != "source" || r.Route != "direct" || r.Outcome != c.outcome {
			t.Errorf("%s: recorded %+v, want a direct source request with outcome %s", c.what, r, c.outcome)
		}
		clk.checkTimes(t, c.what, r, c.opened)
	}
}

package recon_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// An active run's findings each name the requests behind their evidence: the target's HTTP
// requests with the redirect hop and the addresses that refused, the port checks with the closed
// port's refusal, the resolver queries and the source request, each with the fields that
// identify it as the platform's services would log it and in the order they were sent.
func TestReferences_ActiveExport(t *testing.T) {
	t.Parallel()
	w := newRefsWorld(t)
	w.mustRun()
	found := refsFindings(t, refsExport(t, w.h, "--kind", "finding", "--current"))

	for k, l := range found {
		refs := refsOf(t, l)
		if len(refs) == 0 {
			t.Errorf("finding %s has no references", k)
		}
		if _, has := l["unreferenced"]; has {
			t.Errorf("finding %s is marked unreferenced (%v) though all its evidence was gathered now", k, l["unreferenced"])
		}
		refsCheckOrder(t, k, refs)
		for _, r := range refs {
			refsCheckCommon(t, k, r)
		}
	}

	posture := refsOf(t, refsFinding(t, found, "https://"+refsHost, "directory-listing"))
	refsCheckWeb(t, w, posture)
	confirmed := refsOf(t, refsFinding(t, found, fmt.Sprintf("%s:%d", refsAddr, refsOpenPort), "risky-port"))
	refsCheckPorts(t, w, confirmed)
	reported := refsOf(t, refsFinding(t, found, fmt.Sprintf("%s:%d", refsAddr, refsReported), "risky-port"))
	refsCheckSource(t, w, reported)
}

// refsCheckCommon checks what every reference has: only known fields, a type, a route, the times
// in milliseconds with Z, and no ID of nyx's own.
func refsCheckCommon(t *testing.T, what string, r refsRef) {
	t.Helper()
	for k := range r {
		if !slices.Contains(refsFields, k) {
			t.Errorf("%s: reference %s has the field %q", what, r, k)
		}
	}
	if !slices.Contains([]string{"http", "tcp", "dns", "source"}, r.str("type")) {
		t.Errorf("%s: reference %s has no known type", what, r)
	}
	if r.str("route") == "" {
		t.Errorf("%s: reference %s has no route", what, r)
	}
	if !refsTime.MatchString(r.str("sent_at")) {
		t.Errorf("%s: reference %s: sent_at %q is not UTC with milliseconds", what, r, r.str("sent_at"))
	}
	if r.has("opened_at") && !refsTime.MatchString(r.str("opened_at")) {
		t.Errorf("%s: reference %s: opened_at %q is not UTC with milliseconds", what, r, r.str("opened_at"))
	}
	// A port check is sent when its connect starts; anything else is sent on a connection already
	// open.
	if r.str("type") != "tcp" && r.has("opened_at") && r.str("opened_at") > r.str("sent_at") {
		t.Errorf("%s: reference %s was sent before its connection was opened", what, r)
	}
	if r.has("request_id") {
		t.Errorf("%s: reference %s has a request ID though no request-ID header is set", what, r)
	}
}

// refsCheckDirect checks a reference sent directly from one of nyx's sockets, which remotes
// names when it is not nil.
func refsCheckDirect(t *testing.T, r refsRef, remotes map[string]bool) {
	t.Helper()
	if r.str("route") != "direct" {
		t.Errorf("reference %s: route %q, want direct", r, r.str("route"))
	}
	if r.has("broker_url") {
		t.Errorf("reference %s went to no broker but has a broker_url", r)
	}
	if r.has("outcome") {
		return // a refused connection has no socket the destination saw
	}
	local := r.str("local")
	if !strings.HasPrefix(local, "127.0.0.1:") {
		t.Errorf("reference %s: local %q is not nyx's loopback socket", r, local)
	}
	if remotes != nil && !remotes[local] {
		t.Errorf("reference %s: local %q is not a socket the destination saw (%v)", r, local, remotes)
	}
}

// refsCheckWeb checks the directory-listing finding's references: the redirect's two hops and
// down.a.com's two refused addresses, all of refsweb's attempt.
func refsCheckWeb(t *testing.T, w *refsWorld, refs []refsRef) {
	t.Helper()
	https := refsSites(w.web, w.secure)
	want := map[string]refsRef{
		"http://" + refsHost + "/":       {"address": refsAddr, "port": float64(80)},
		"https://" + refsHost + "/login": {"address": refsAddr, "port": float64(443), "server_name": refsHost},
	}
	for _, a := range refsDownAddrs {
		want["http://"+refsDownHost+"/ "+a] = refsRef{"address": a, "port": float64(80), "outcome": "refused"}
	}
	got := map[string]refsRef{}
	for _, r := range refsOfType(refs, "http") {
		k := r.str("url")
		if r.str("outcome") != "" {
			k += " " + r.str("address")
		}
		got[k] = r
	}
	for k, fields := range want {
		r, ok := got[k]
		if !ok {
			t.Errorf("the directory-listing finding has no http reference for %s: %v", k, refs)
			continue
		}
		for f, v := range fields {
			if r[f] != v {
				t.Errorf("reference %s: %s = %v, want %v", r, f, r[f], v)
			}
		}
		if !fields.has("server_name") && r.has("server_name") {
			t.Errorf("reference %s is not HTTPS but has a server_name", r)
		}
		if fields.has("outcome") == r.has("opened_at") {
			t.Errorf("reference %s: opened_at is given only for a connection that opened", r)
		}
		for _, f := range []string{"host", "transport", "name", "record_type"} {
			if r.has(f) {
				t.Errorf("http reference %s has %s", r, f)
			}
		}
		refsCheckDirect(t, r, https)
	}
	if n := len(refsOfType(refs, "http")); n != len(want) {
		t.Errorf("the directory-listing finding has %d http references, want %d: %v", n, len(want), refs)
	}
}

// refsSites are the client addresses every site heard.
func refsSites(sites ...*refsSite) map[string]bool {
	out := map[string]bool{}
	for _, s := range sites {
		for a := range s.remotes() {
			out[a] = true
		}
	}
	return out
}

// refsCheckPorts checks the confirmed risky port's references: refsports' resolver queries and
// its two port checks, the closed one refused.
func refsCheckPorts(t *testing.T, w *refsWorld, refs []refsRef) {
	t.Helper()
	resolver, port := refsHostPort(t, w.dns.Addr)
	var names []string
	for _, r := range refsOfType(refs, "dns") {
		names = append(names, r.name()+" "+r.str("record_type"))
		if r.str("address") != resolver || r.port() != port {
			t.Errorf("dns reference %s: address %s port %d, want the resolver %s", r, r.str("address"), r.port(), w.dns.Addr)
		}
		if r.str("transport") != "udp" {
			t.Errorf("dns reference %s: transport %q, want udp", r, r.str("transport"))
		}
		if r.has("opened_at") {
			t.Errorf("dns reference %s over UDP has an opened_at", r)
		}
		for _, f := range []string{"url", "server_name", "host", "outcome"} {
			if r.has(f) {
				t.Errorf("dns reference %s has %s", r, f)
			}
		}
		refsCheckDirect(t, r, nil)
	}
	slices.Sort(names)
	if want := []string{refsDownHost + " A", refsHost + " A"}; !slices.Equal(names, want) {
		t.Errorf("the risky-port finding's queries are %q, want %q", names, want)
	}

	tcp := map[int]refsRef{}
	for _, r := range refsOfType(refs, "tcp") {
		tcp[r.port()] = r
		if r.str("address") != refsAddr {
			t.Errorf("tcp reference %s: address %q, want %s", r, r.str("address"), refsAddr)
		}
		for _, f := range []string{"url", "server_name", "host", "transport", "name", "record_type"} {
			if r.has(f) {
				t.Errorf("tcp reference %s has %s", r, f)
			}
		}
		refsCheckDirect(t, r, w.open.remotes())
	}
	if open, ok := tcp[refsOpenPort]; !ok || open.has("outcome") || !open.has("opened_at") {
		t.Errorf("the open port's check is not referenced as an opened connection: %v", refs)
	}
	if closed, ok := tcp[refsClosedPort]; !ok || closed.str("outcome") != "refused" || closed.has("opened_at") {
		t.Errorf("the closed port's check is not referenced as refused with no opened_at: %v", refs)
	}
	if len(tcp) != 2 {
		t.Errorf("the risky-port finding has tcp references for ports %v, want %d and %d", slices.Sorted(maps.Keys(tcp)), refsOpenPort, refsClosedPort)
	}
	if n := len(refsOfType(refs, "http")); n != 0 {
		t.Errorf("the risky-port finding names %d http requests of another attempt", n)
	}
}

// refsCheckSource checks the reported port's references: refssrc's one request to the source.
func refsCheckSource(t *testing.T, w *refsWorld, refs []refsRef) {
	t.Helper()
	src := refsOfType(refs, "source")
	if len(src) != 1 || len(refs) != 1 {
		t.Fatalf("the reported port's finding has references %v, want refssrc's one source request", refs)
	}
	r := src[0]
	if r.str("host") == "" || r.port() == 0 || !strings.Contains(r.str("url"), refsSrcPath) {
		t.Errorf("source reference %s: want the host, port and URL asked for (%s)", r, refsSrcPath)
	}
	if !r.has("opened_at") || r.has("outcome") {
		t.Errorf("source reference %s: want an opened connection and no outcome", r)
	}
	for _, f := range []string{"address", "server_name", "transport", "name", "record_type"} {
		if r.has(f) {
			t.Errorf("source reference %s has %s", r, f)
		}
	}
	refsCheckDirect(t, r, w.source.remotes())
}

// refsHostPort splits a loopback host:port.
func refsHostPort(t *testing.T, hostport string) (string, int) {
	t.Helper()
	host, port, ok := strings.Cut(hostport, ":")
	var n int
	if _, err := fmt.Sscan(port, &n); !ok || err != nil {
		t.Fatalf("bad address %q", hostport)
	}
	return host, n
}

// Lines of every kind other than finding are exactly as export wrote them before references, and
// a finding line adds references after its other fields.
func TestReferences_OtherLinesUnchanged(t *testing.T) {
	t.Parallel()
	w := newRefsWorld(t)
	w.mustRun()
	e := refsExport(t, w.h)
	var findings, others int
	for raw := range strings.SplitSeq(strings.TrimSpace(e.Stdout), "\n") {
		if strings.HasPrefix(raw, `{"kind":"input"`) || strings.HasPrefix(raw, `{"kind":"exclusion"`) {
			if strings.Contains(raw, `"references"`) || strings.Contains(raw, `"unreferenced"`) {
				t.Errorf("an input line has references: %s", raw)
			}
			continue
		}
		old := refsOldEncoding(t, raw)
		if !strings.HasPrefix(raw, `{"kind":"finding",`) {
			others++
			if raw != old {
				t.Errorf("a line differs from its encoding without references:\n got %s\nwant %s", raw, old)
			}
			continue
		}
		findings++
		if !strings.HasPrefix(raw, strings.TrimSuffix(old, "}")+`,"references":[`) {
			t.Errorf("a finding line does not keep its fields and then add references:\n got %s\nwant %s,\"references\":[…", raw, strings.TrimSuffix(old, "}"))
		}
	}
	if findings == 0 || others == 0 {
		t.Fatalf("the export has %d finding lines and %d others, want some of each", findings, others)
	}
}

// A passive run's findings still each name a request, and none is a request to the target.
func TestReferences_PassiveRun(t *testing.T) {
	t.Parallel()
	w := newRefsWorld(t)
	w.mustRun("--passive")
	found := refsFindings(t, refsExport(t, w.h, "--kind", "finding", "--current"))
	for k, l := range found {
		refs := refsOf(t, l)
		if len(refs) == 0 {
			t.Errorf("finding %s has no references", k)
		}
		if _, has := l["unreferenced"]; has {
			t.Errorf("finding %s is marked unreferenced (%v)", k, l["unreferenced"])
		}
		for _, r := range refs {
			if typ := r.str("type"); typ == "http" || typ == "tcp" {
				t.Errorf("finding %s of a passive run names a target request %s", k, r)
			}
		}
	}
	if n := len(w.web.requests()) + len(w.secure.requests()) + w.open.conns(); n != 0 {
		t.Fatalf("precondition: the passive run contacted the target %d times", n)
	}
}

// Exporting the same state twice gives the same bytes, and references sent at the same moment
// (here the fixed clock gives every request one time) are in destination order.
func TestReferences_ExportIsStable(t *testing.T) {
	t.Parallel()
	w := newRefsWorldWith(t, refsSource{Host: refsSrcHost, Path: refsSrcPath}, false)
	w.mustRun()
	first := refsExport(t, w.h)
	second := refsExport(t, w.h)
	if first.Stdout != second.Stdout {
		t.Errorf("two exports of the same state differ:\n%s\n---\n%s", first.Stdout, second.Stdout)
	}
	found := refsFindings(t, first)
	for k, l := range found {
		refs := refsOf(t, l)
		if len(refs) < 2 && k != fmt.Sprintf("%s:%d|risky-port", refsAddr, refsReported) {
			t.Errorf("finding %s has %d references, want several to order", k, len(refs))
		}
		for i := 1; i < len(refs); i++ {
			if refsCompareDest(refs[i-1], refs[i]) > 0 {
				t.Errorf("finding %s: %s is listed before %s, out of destination order", k, refs[i-1], refs[i])
			}
		}
	}
}

// A second identical run replaces each finding's references with its own requests: the same
// requests, sent later, and none of the first run's.
func TestReferences_SecondRunReplacesTheRequests(t *testing.T) {
	t.Parallel()
	w := newRefsWorld(t)
	w.mustRun()
	before := refsFindings(t, refsExport(t, w.h, "--kind", "finding", "--current"))
	firstEnd := w.clock.latest().UTC().Truncate(time.Millisecond).Format("2006-01-02T15:04:05.000Z")

	w.mustRun()
	after := refsFindings(t, refsExport(t, w.h, "--kind", "finding", "--current"))
	if got, want := slices.Sorted(maps.Keys(after)), slices.Sorted(maps.Keys(before)); !slices.Equal(got, want) {
		t.Fatalf("the second run's findings are %v, want the first run's %v", got, want)
	}
	for k, l := range after {
		refs, old := refsOf(t, l), refsOf(t, before[k])
		var shapes, oldShapes []string
		for _, r := range refs {
			shapes = append(shapes, refsShape(r))
			if r.str("sent_at") <= firstEnd {
				t.Errorf("finding %s still names %s, sent by the first run (which ended at %s)", k, r, firstEnd)
			}
		}
		for _, r := range old {
			oldShapes = append(oldShapes, refsShape(r))
		}
		slices.Sort(shapes)
		slices.Sort(oldShapes)
		if len(shapes) == 0 || !slices.Equal(shapes, oldShapes) {
			t.Errorf("finding %s: the second run names\n%q\nwant the same requests as the first\n%q", k, shapes, oldShapes)
		}
		refsCheckOrder(t, k, refs)
	}
}

// Through the relay, every reference says so and names nyx's socket to the relay as its local
// address.
func TestReferences_RelayRoute(t *testing.T) {
	t.Parallel()
	w := newRefsWorld(t)
	_, tap := w.useRelay()
	w.mustRun()
	refs := refsAll(t, refsFindings(t, refsExport(t, w.h, "--kind", "finding", "--current")))
	types := map[string]bool{}
	peers := tap.remotes()
	for _, r := range refs {
		types[r.str("type")] = true
		if r.str("route") != "relay" {
			t.Errorf("reference %s: route %q, want relay", r, r.str("route"))
		}
		if !r.has("outcome") && !r.has("local") {
			t.Errorf("reference %s has no local address", r)
		}
		if r.has("local") && !peers[r.str("local")] {
			t.Errorf("reference %s: local %q is not one of nyx's sockets to the relay %v", r, r.str("local"), peers)
		}
		if r.has("broker_url") {
			t.Errorf("reference %s went to no broker but has a broker_url", r)
		}
	}
	for _, typ := range []string{"http", "tcp", "dns", "source"} {
		if !types[typ] {
			t.Errorf("no %s reference through the relay: %v", typ, refs)
		}
	}
}

// A source mapped to a broker is referenced as the broker route, with the URL the broker received
// and nyx's socket to the broker.
func TestReferences_BrokerRoute(t *testing.T) {
	t.Parallel()
	w := newRefsWorld(t)
	b, peers := w.useBroker()
	w.mustRun()
	if got := w.source.requests(); len(got) != 0 {
		t.Fatalf("precondition: the mapped source was asked directly: %v", got)
	}
	got := b.Requests()
	if len(got) != 1 {
		t.Fatalf("precondition: the broker received %d requests, want 1", len(got))
	}
	found := refsFindings(t, refsExport(t, w.h, "--kind", "finding", "--current"))
	refs := refsOf(t, refsFinding(t, found, fmt.Sprintf("%s:%d", refsAddr, refsReported), "risky-port"))
	src := refsOfType(refs, "source")
	if len(src) != 1 {
		t.Fatalf("the reported port's finding has source references %v, want one", src)
	}
	r := src[0]
	want := refsRef{
		"route":      "broker",
		"host":       refsSrcHost,
		"port":       float64(443),
		"url":        "https://" + refsSrcHost + refsSrcPath,
		"broker_url": "https://" + got[0].Host + got[0].Path + "?" + got[0].RawQuery,
	}
	for f, v := range want {
		if r[f] != v {
			t.Errorf("reference %s: %s = %v, want %v", r, f, r[f], v)
		}
	}
	if !peers()[r.str("local")] {
		t.Errorf("reference %s: local %q is not one of nyx's sockets to the broker %v", r, r.str("local"), peers())
	}
}

// With dns.resolvers set, nyx looks up a source's hostname itself, and the source's reference
// comes with the A and AAAA queries that found it.
func TestReferences_SourceLookupsThroughConfiguredResolvers(t *testing.T) {
	t.Parallel()
	const srcName = "src.refs.test"
	w := newRefsWorld(t)
	w.h.Egress.SourceBaseURLs[refsSrcHost] = egresstest.HostURL(t, w.source.URL, srcName)
	w.dns.A(srcName, "127.0.0.1")
	w.h.Set("dns.resolvers", []string{w.dns.Addr})
	w.mustRun()
	if w.dns.Count(srcName, "A") == 0 || len(w.source.requests()) == 0 {
		t.Fatal("precondition: the source's hostname was not looked up through the configured resolver")
	}
	found := refsFindings(t, refsExport(t, w.h, "--kind", "finding", "--current"))
	refs := refsOf(t, refsFinding(t, found, fmt.Sprintf("%s:%d", refsAddr, refsReported), "risky-port"))
	if len(refsOfType(refs, "source")) != 1 {
		t.Errorf("the reported port's finding has no source reference: %v", refs)
	}
	resolver, port := refsHostPort(t, w.dns.Addr)
	var queries []string
	for _, r := range refsOfType(refs, "dns") {
		if r.name() != srcName {
			continue
		}
		queries = append(queries, r.str("record_type"))
		if r.str("address") != resolver || r.port() != port {
			t.Errorf("dns reference %s did not go to the configured resolver %s", r, w.dns.Addr)
		}
	}
	slices.Sort(queries)
	if !slices.Equal(queries, []string{"A", "AAAA"}) {
		t.Errorf("the source's lookups referenced are %q, want A and AAAA: %v", queries, refs)
	}
}

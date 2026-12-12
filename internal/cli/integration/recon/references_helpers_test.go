package recon_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// The references tests run recon against a small fake internet on loopback: a resolver, a target
// that redirects once, an open and a closed port, a name whose addresses all refuse, and a
// third-party source. Fake procedures make the requests through egress as real ones do, and
// store the evidence the findings are derived from:
//   - refssrc asks the source which ports it saw on refsAddr, and stores www.a.com, down.a.com
//     and a reported_port for each (23, which nyx never checks, and refsOpenPort);
//   - refsports asks the resolver for www.a.com and down.a.com, then checks refsOpenPort and
//     refsClosedPort on refsAddr, storing what the resolver answered and the open port;
//   - refsweb, once www.a.com has an address, asks for http://www.a.com/, follows its redirect
//     to https://www.a.com/login, asks for http://down.a.com/ (every address refuses) and any
//     extra URL a test names, and stores a web_posture record for https://www.a.com.
//
// So a run derives a directory-listing finding from refsweb's evidence, a confirmed risky-port
// finding from refsports' (and perhaps refssrc's), and an unconfirmed risky-port finding on
// port 23 from refssrc's alone.
const (
	refsRoot       = "a.com"
	refsHost       = "www.a.com"
	refsDownHost   = "down.a.com"
	refsAddr       = "203.0.113.5"
	refsOpenPort   = 3389
	refsClosedPort = 3390
	refsReported   = 23 // reported by the source and never checked by nyx
	refsSrcHost    = "api.refs.test"
	refsSrcPath    = "/v1/ports?ip=" + refsAddr
)

// refsDownAddrs are down.a.com's addresses, both refusing port 80.
var refsDownAddrs = []string{"203.0.113.7", "203.0.113.8"}

// refsFields are every field a reference may have.
var refsFields = []string{"type", "address", "host", "port", "url", "server_name", "transport", "name", "record_type",
	"route", "broker_url", "local", "opened_at", "sent_at", "outcome", "request_id"}

// refsTime is a reference time: UTC, RFC 3339, exactly three digits of milliseconds.
var refsTime = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$`)

// refsClock is a clock that moves on by step at every call, so each request a run records has a
// time of its own. The step is not a whole number of milliseconds, so an exported time shows
// whether it was cut to milliseconds.
type refsClock struct {
	start time.Time
	step  time.Duration
	n     atomic.Int64
}

func newRefsClock(start time.Time) *refsClock {
	return &refsClock{start: start, step: 1234567 * time.Nanosecond}
}

func (c *refsClock) now() time.Time { return c.start.Add(time.Duration(c.n.Add(1)) * c.step) }

// latest is the last time the clock gave.
func (c *refsClock) latest() time.Time { return c.start.Add(time.Duration(c.n.Load()) * c.step) }

// refsSeen is one request a fake heard.
type refsSeen struct {
	Method, URI, Remote string
	Header              http.Header
}

// refsSite is an HTTP fake that notes every request it answers.
type refsSite struct {
	URL, Addr string

	mu   sync.Mutex
	reqs []refsSeen
}

func newRefsSite(t *testing.T, tlsOn bool, h http.HandlerFunc) *refsSite {
	t.Helper()
	s := &refsSite{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.note(r)
		h(w, r)
	}))
	if tlsOn {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	s.URL, s.Addr = srv.URL, srv.Listener.Addr().String()
	return s
}

func (s *refsSite) note(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqs = append(s.reqs, refsSeen{Method: r.Method, URI: r.URL.RequestURI(), Remote: r.RemoteAddr, Header: r.Header.Clone()})
}

func (s *refsSite) requests() []refsSeen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.reqs)
}

// remotes are the client addresses of every request the site heard.
func (s *refsSite) remotes() map[string]bool {
	out := map[string]bool{}
	for _, r := range s.requests() {
		out[r.Remote] = true
	}
	return out
}

// refsPort is a TCP listener that notes each connection's client address and what it sent, and
// hangs up after a moment: an open port with no banner.
type refsPort struct {
	Addr string

	mu    sync.Mutex
	peers []string
	got   bytes.Buffer
}

func newRefsPort(t *testing.T) *refsPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	p := &refsPort{Addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			p.peers = append(p.peers, c.RemoteAddr().String())
			p.mu.Unlock()
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				b, _ := io.ReadAll(c)
				p.mu.Lock()
				p.got.Write(b)
				p.mu.Unlock()
			}()
		}
	}()
	return p
}

func (p *refsPort) remotes() map[string]bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]bool{}
	for _, a := range p.peers {
		out[a] = true
	}
	return out
}

func (p *refsPort) received() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.got.String()
}

func (p *refsPort) conns() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.peers)
}

// refsTap is a loopback TCP forwarder to upstream that notes the client address of every
// connection it accepts: put in front of a relay, it tells which of nyx's sockets reached it.
type refsTap struct {
	Addr string

	mu    sync.Mutex
	peers []string
}

func newRefsTap(t *testing.T, upstream string) *refsTap {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tap := &refsTap{Addr: ln.Addr().String()}
	var live sync.Map
	t.Cleanup(func() {
		ln.Close()
		live.Range(func(k, _ any) bool { k.(net.Conn).Close(); return true })
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tap.mu.Lock()
			tap.peers = append(tap.peers, c.RemoteAddr().String())
			tap.mu.Unlock()
			up, err := net.Dial("tcp", upstream)
			if err != nil {
				c.Close()
				continue
			}
			live.Store(c, true)
			live.Store(up, true)
			go func() { _, _ = io.Copy(up, c); up.Close() }()
			go func() { _, _ = io.Copy(c, up); c.Close() }()
		}
	}()
	return tap
}

func (tap *refsTap) remotes() map[string]bool {
	tap.mu.Lock()
	defer tap.mu.Unlock()
	out := map[string]bool{}
	for _, a := range tap.peers {
		out[a] = true
	}
	return out
}

// refsSourceAnswer answers as the source does whatever the path: the ports it saw on refsAddr.
func refsSourceAnswer(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"ports":[%d,%d]}`, refsReported, refsOpenPort)
}

// refsSource is the third-party source refssrc asks: its host, the path and query it asks for,
// and the source whose key it attaches ("" for none).
type refsSource struct {
	Host, Path, KeySource string
}

// refsWorld is the fake internet and the harness that runs recon in it.
type refsWorld struct {
	t     *testing.T
	h     *clitest.Harness
	dns   *egresstest.DNS
	clock *refsClock // nil when the harness's fixed clock is used
	src   refsSource

	web, secure *refsSite // http and https on refsAddr
	source      *refsSite // the source, reached through the test hook
	open        *refsPort // refsOpenPort on refsAddr
	closed      string    // a loopback address that refuses connections

	// extraURLs are target URLs refsweb also asks for. namesBody, when set, is served at
	// http://www.a.com/names, and refsweb asks the resolver for each line of it.
	extraURLs []string
	namesBody string
}

// newRefsWorld is the world with the default source and a clock that moves on at every call.
func newRefsWorld(t *testing.T) *refsWorld {
	t.Helper()
	return newRefsWorldWith(t, refsSource{Host: refsSrcHost, Path: refsSrcPath}, true)
}

// newRefsWorldWith is the world with the given source, and with a moving clock when ticking is
// set (the harness's fixed clock otherwise).
func newRefsWorldWith(t *testing.T, src refsSource, ticking bool) *refsWorld {
	t.Helper()
	w := &refsWorld{t: t, src: src}
	w.h = clitest.New(t, w.sourceProcedure(), w.portsProcedure(), w.webProcedure())
	if ticking {
		w.clock = newRefsClock(w.h.Now)
		w.h.Egress.Now = w.clock.now
	}
	w.dns = egresstest.NewDNS(t)
	w.dns.A(refsRoot, refsAddr)
	w.dns.A(refsHost, refsAddr)
	w.dns.A(refsDownHost, refsDownAddrs...)
	w.h.Egress.ResolverAddrs = []string{w.dns.Addr}

	w.web = newRefsSite(t, false, func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(rw, r, "https://"+refsHost+"/login", http.StatusFound)
		case "/names":
			_, _ = io.WriteString(rw, w.namesBody)
		default:
			_, _ = io.WriteString(rw, "<title>page</title>")
		}
	})
	w.secure = newRefsSite(t, true, func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(rw, "<title>Index of /</title>")
	})
	w.source = newRefsSite(t, false, refsSourceAnswer)
	w.open = newRefsPort(t)
	w.closed = "127.0.0.1:" + reconBrokerClosedPort(t)

	w.h.Egress.SourceBaseURLs = map[string]string{src.Host: w.source.URL}
	w.h.Egress.DialMap = map[string]string{
		refsAddr + ":80":  w.web.Addr,
		refsAddr + ":443": w.secure.Addr,
		fmt.Sprintf("%s:%d", refsAddr, refsOpenPort):   w.open.Addr,
		fmt.Sprintf("%s:%d", refsAddr, refsClosedPort): w.closed,
	}
	for _, a := range refsDownAddrs {
		w.h.Egress.DialMap[a+":80"] = w.closed
	}
	return w
}

// sourceProcedure is refssrc.
func (w *refsWorld) sourceProcedure() *testkit.Procedure {
	return &testkit.Procedure{ProcedureName: "refssrc", Kind: run.ThirdParty, Src: []string{w.src.Host},
		JobsFn: func(run.View) []run.Job { return []run.Job{{Key: "ports"}} },
		RunFn: func(ctx context.Context, _ run.Job, e egress.Clients) ([]run.Observation, error) {
			res, err := e.ThirdParty.Do(ctx, egress.ThirdPartyRequest{Method: http.MethodGet,
				URL: "https://" + w.src.Host + w.src.Path, KeySource: w.src.KeySource})
			if err != nil {
				return nil, err
			}
			if res.Status != http.StatusOK {
				return nil, fmt.Errorf("HTTP %d", res.Status)
			}
			var body struct {
				Ports []int `json:"ports"`
			}
			if err := json.Unmarshal(res.Body, &body); err != nil {
				return nil, err
			}
			out := []run.Observation{testkit.Obs("hostname", refsHost), testkit.Obs("hostname", refsDownHost)}
			for _, p := range body.Ports {
				out = append(out, testkit.Obs("reported_port", fmt.Sprintf("%s:%d", refsAddr, p),
					"ip", refsAddr, "port", p, "banner", ""))
			}
			return out, nil
		}}
}

// portsProcedure is refsports.
func (w *refsWorld) portsProcedure() *testkit.Procedure {
	return &testkit.Procedure{ProcedureName: "refsports", Kind: run.Target,
		JobsFn: func(run.View) []run.Job { return []run.Job{{Key: "ports"}} },
		RunFn: func(ctx context.Context, _ run.Job, e egress.Clients) ([]run.Observation, error) {
			var out []run.Observation
			for _, name := range []string{refsHost, refsDownHost} {
				res, err := e.DNS.Query(ctx, name, dns.TypeA)
				if err != nil {
					return nil, err
				}
				for _, a := range res.Addrs() {
					out = append(out, testkit.ResolutionObs(name, "A", a.String()))
				}
			}
			for _, port := range []int{refsOpenPort, refsClosedPort} {
				res, err := e.TCP.Connect(ctx, netip.MustParseAddr(refsAddr), port)
				if err != nil {
					return nil, err
				}
				if _, ok := res.(egress.Open); ok {
					out = append(out, testkit.Obs("open_port", fmt.Sprintf("%s:%d", refsAddr, port),
						"ip", refsAddr, "port", port, "banner", ""))
				}
			}
			return out, nil
		}}
}

// webProcedure is refsweb.
func (w *refsWorld) webProcedure() *testkit.Procedure {
	return &testkit.Procedure{ProcedureName: "refsweb", Kind: run.Target,
		JobsFn: func(v run.View) []run.Job {
			if len(v.Scope().DialAddrs(refsHost)) == 0 {
				return nil
			}
			return []run.Job{{Key: "web"}}
		},
		RunFn: func(ctx context.Context, _ run.Job, e egress.Clients) ([]run.Observation, error) {
			if err := w.fetchPages(ctx, e); err != nil {
				return nil, err
			}
			if err := w.resolveNames(ctx, e); err != nil {
				return nil, err
			}
			return []run.Observation{testkit.Obs("web_posture", "https://"+refsHost, "host", refsHost, "directory_listing", true)}, nil
		}}
}

// fetchPages asks for http://www.a.com/, follows its redirect, asks for http://down.a.com/ and
// then for each extra URL.
func (w *refsWorld) fetchPages(ctx context.Context, e egress.Clients) error {
	first, err := e.HTTP.Get(ctx, egress.Root(refsHost, "http", 80))
	if err != nil {
		return err
	}
	resp, ok := first.(egress.Response)
	if !ok {
		return fmt.Errorf("http://%s/ gave %#v", refsHost, first)
	}
	next, err := egress.Redirect(resp)
	if err != nil {
		return err
	}
	reqs := []egress.Request{next, egress.Root(refsDownHost, "http", 80)}
	for _, u := range w.extraURLs {
		reqs = append(reqs, egress.URL(u))
	}
	for _, r := range reqs {
		if _, err := e.HTTP.Get(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

// resolveNames asks the resolver for each name the target lists at /names, when it serves one.
func (w *refsWorld) resolveNames(ctx context.Context, e egress.Clients) error {
	if w.namesBody == "" {
		return nil
	}
	got, err := e.HTTP.Get(ctx, egress.URL("http://"+refsHost+"/names"))
	if err != nil {
		return err
	}
	page, ok := got.(egress.Response)
	if !ok {
		return fmt.Errorf("/names gave %#v", got)
	}
	for name := range strings.SplitSeq(strings.TrimSpace(string(page.Body)), "\n") {
		if _, err := e.DNS.Query(ctx, name, dns.TypeA); err != nil {
			return err
		}
	}
	return nil
}

// args are the arguments of a run of a.com in the world, with extra after them.
func (w *refsWorld) args(extra ...string) []string {
	return append([]string{refsRoot, "--cidr", "203.0.113.0/24", "--ports", fmt.Sprintf("%d,%d", refsOpenPort, refsClosedPort),
		"--rate-per-host", "1000", "--rate-per-source", "1000", "--rate-dns", "100000", "--json"}, extra...)
}

// mustRun runs recon in the world and requires it to succeed.
func (w *refsWorld) mustRun(extra ...string) {
	w.t.Helper()
	if code := w.h.Recon(w.args(extra...)...); code != 0 {
		w.t.Fatalf("recon: exit %d\nstdout %s\nstderr %s", code, w.h.Stdout.String(), w.h.Stderr.String())
	}
}

// useBroker sends the source's requests to a broker named in sources.base_urls, which notes the
// client address of each, and makes the test hook's fake a canary. It returns the broker and its
// client addresses.
func (w *refsWorld) useBroker() (*egresstest.Broker, func() map[string]bool) {
	w.t.Helper()
	var mu sync.Mutex
	peers := map[string]bool{}
	b := egresstest.NewBroker(w.t, egresstest.BrokerOptions{Handler: func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		peers[r.RemoteAddr] = true
		mu.Unlock()
		refsSourceAnswer(rw, r)
	}})
	reconBrokerMap(w.h, b.CAFile, w.src.Host, b.BaseURL("localhost"))
	return b, func() map[string]bool {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]bool{}
		for k := range peers {
			out[k] = true
		}
		return out
	}
}

// useRelay carries the run through a fake SOCKS5 relay, behind a tap that notes nyx's sockets to
// it. The relay routes every target destination where DialMap would have sent it.
func (w *refsWorld) useRelay() (*egresstest.SOCKS5, *refsTap) {
	w.t.Helper()
	relay := egresstest.NewSOCKS5(w.t)
	for dest, to := range w.h.Egress.DialMap {
		relay.Route(dest, to)
	}
	tap := newRefsTap(w.t, relay.Addr)
	w.h.Relay(tap.Addr)
	return relay, tap
}

// refsExport runs nyx recon export with args for a.com and requires it to succeed.
func refsExport(t *testing.T, h *clitest.Harness, args ...string) clitest.Exported {
	t.Helper()
	e := clitest.Export(h, append([]string{"-e", refsRoot}, args...)...)
	if e.Code != 0 {
		t.Fatalf("export: exit %d\n%s", e.Code, e.Stderr)
	}
	return e
}

// refsFindings are the current findings of an export, by their target and type ("target|type").
// It fails the test when there are none.
func refsFindings(t *testing.T, e clitest.Exported) map[string]clitest.ExLine {
	t.Helper()
	out := map[string]clitest.ExLine{}
	for _, l := range e.Lines(t) {
		if l.StringValue("kind") == "finding" && l["current"] == true {
			a := l.Attrs()
			out[fmt.Sprint(a["target"])+"|"+fmt.Sprint(a["type"])] = l
		}
	}
	if len(out) == 0 {
		t.Fatalf("the export has no current finding:\n%s", e.Stdout)
	}
	return out
}

// refsFinding is the one current finding with target and type.
func refsFinding(t *testing.T, found map[string]clitest.ExLine, target, typ string) clitest.ExLine {
	t.Helper()
	l, ok := found[target+"|"+typ]
	if !ok {
		t.Fatalf("no current %s finding on %s; findings: %v", typ, target, slices.Sorted(maps.Keys(found)))
	}
	return l
}

// refsRef is one reference as exported.
type refsRef map[string]any

func (r refsRef) str(k string) string { s, _ := r[k].(string); return s }

func (r refsRef) port() int { f, _ := r["port"].(float64); return int(f) }

// has reports whether the reference has field k at all.
func (r refsRef) has(k string) bool { _, ok := r[k]; return ok }

// name is the DNS name queried, without a trailing dot.
func (r refsRef) name() string { return strings.TrimSuffix(r.str("name"), ".") }

func (r refsRef) String() string {
	b, _ := json.Marshal(map[string]any(r))
	return string(b)
}

// refsOf is the line's references, failing the test when the line has no list of them.
func refsOf(t *testing.T, l clitest.ExLine) []refsRef {
	t.Helper()
	list, ok := l["references"].([]any)
	if !ok {
		t.Fatalf("%s %s has no references list: %v", l.StringValue("kind"), l.StringValue("key"), l["references"])
	}
	out := make([]refsRef, 0, len(list))
	for _, v := range list {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("%s %s has a reference that is not an object: %v", l.StringValue("kind"), l.StringValue("key"), v)
		}
		out = append(out, refsRef(m))
	}
	return out
}

// refsAll are the references of every finding, each distinct reference once.
func refsAll(t *testing.T, found map[string]clitest.ExLine) []refsRef {
	t.Helper()
	seen := map[string]bool{}
	var out []refsRef
	for _, k := range slices.Sorted(maps.Keys(found)) {
		for _, r := range refsOf(t, found[k]) {
			if s := r.String(); !seen[s] {
				seen[s] = true
				out = append(out, r)
			}
		}
	}
	return out
}

// refsWhere are the references that satisfy keep.
func refsWhere(refs []refsRef, keep func(refsRef) bool) []refsRef {
	var out []refsRef
	for _, r := range refs {
		if keep(r) {
			out = append(out, r)
		}
	}
	return out
}

// refsOfType are the references of type typ.
func refsOfType(refs []refsRef, typ string) []refsRef {
	return refsWhere(refs, func(r refsRef) bool { return r.str("type") == typ })
}

// refsCompareDest orders two references by destination: type, address or host, port, then URL
// or name.
func refsCompareDest(a, b refsRef) int {
	return cmp.Or(
		strings.Compare(a.str("type"), b.str("type")),
		strings.Compare(a.str("address")+a.str("host"), b.str("address")+b.str("host")),
		cmp.Compare(a.port(), b.port()),
		strings.Compare(a.str("url")+a.str("name"), b.str("url")+b.str("name")),
	)
}

// refsCheckOrder checks that a line's references are ordered by sent_at, then by destination.
func refsCheckOrder(t *testing.T, what string, refs []refsRef) {
	t.Helper()
	for i := 1; i < len(refs); i++ {
		a, b := refs[i-1], refs[i]
		switch c := strings.Compare(a.str("sent_at"), b.str("sent_at")); {
		case c > 0:
			t.Errorf("%s: %s is listed before %s, which was sent earlier", what, a, b)
		case c == 0 && refsCompareDest(a, b) > 0:
			t.Errorf("%s: %s and %s were sent at the same time but are not in destination order", what, a, b)
		}
	}
}

// refsShape is a reference without its times, its local socket and its request ID: what an
// identical request in another run has in common with it.
func refsShape(r refsRef) string {
	m := map[string]any{}
	for k, v := range r {
		switch k {
		case "opened_at", "sent_at", "local", "request_id":
		default:
			m[k] = v
		}
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// refsOldLine is a record line as export wrote it before references: its fields, in order.
type refsOldLine struct {
	Kind       string         `json:"kind"`
	Key        string         `json:"key"`
	Attrs      map[string]any `json:"attrs"`
	Current    bool           `json:"current"`
	FirstSeen  string         `json:"first_seen"`
	LastSeen   string         `json:"last_seen"`
	Procedures []string       `json:"procedures"`
	Analysis   string         `json:"analysis,omitempty"`
	Scope      string         `json:"scope,omitempty"`
	Shown      *bool          `json:"shown,omitempty"`
}

// refsOldEncoding is raw, one exported record line, encoded with the fields export wrote before
// references alone, as export encodes a line, without its line end.
func refsOldEncoding(t *testing.T, raw string) string {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber() // keep numbers as written
	var l refsOldLine
	if err := dec.Decode(&l); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(l); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// refsBad are the forms a control or bidirectional character takes in an export, raw or escaped.
var refsBad = []string{"\x1b", `\u001b`, "\x07", `\u0007`, "\x00", `\u0000`, "\u202e", `\u202e`}

package cli_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	mdns "github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/recon/procedures/github"
)

// The dns.* settings as nyx recon and nyx recon export see them, through the harness. The
// harness's default resolver is a canary (UDP and TCP): with dns.resolvers set it must hear
// nothing.

// dnsReconArgs are a passive run's arguments with rates high enough for tests, extra first.
func dnsReconArgs(jsonMode bool, extra ...string) []string {
	args := append([]string{"--passive", "--rate-dns", "100000", "--rate-per-source", "1000"}, extra...)
	if jsonMode {
		args = append(args, "--json")
	}
	return args
}

// dnsReconCanarySilent fails the test if the harness's default resolver canary heard anything.
func dnsReconCanarySilent(t *testing.T, h *harness) {
	t.Helper()
	if u, c := h.udpHits.Load(), h.dnsTCPHits.Load(); u != 0 || c != 0 {
		t.Errorf("the default resolver received %d datagrams and %d TCP connections, want none", u, c)
	}
}

// --- B1: the configured resolvers answer a run ---

// With dns.resolvers set, a run's lookups go to the configured resolver, and the default
// resolver hears nothing. A single address is accepted where a list is expected.
func TestDNSRecon_ConfiguredResolversAnswerARun(t *testing.T) { // mutation target
	t.Parallel()
	for _, form := range []string{"list", "string"} {
		t.Run(form, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, dnsReconProcs(t, "resolve")...)
			fake := egresstest.NewDNS(t)
			fake.A("example.com", "203.0.113.250")
			if form == "list" {
				h.set("dns.resolvers", []string{fake.Addr})
			} else {
				h.set("dns.resolvers", fake.Addr)
			}
			if code := h.exec(dnsReconArgs(true, "example.com")...); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.stderr.String())
			}
			if !slices.Contains(h.completed(eng, "resolve"), "example.com") {
				t.Error("the lookup of example.com was not completed")
			}
			if fake.Count("example.com", "A") == 0 {
				t.Error("the configured resolver was never asked for example.com")
			}
			dnsReconCanarySilent(t, h)
		})
	}
}

// --- B3: a recon source named by hostname is resolved through nyx's resolver ---

// dnsReconCrt is a run of the crtsh procedure whose source, crt.sh, is a loopback fake reached
// by the hostname crt.test, which only the fake DNS answers.
type dnsReconCrt struct {
	h   *harness
	dns *egresstest.DNS

	mu   sync.Mutex
	hits int
}

func newDNSReconCrt(t *testing.T) *dnsReconCrt {
	t.Helper()
	c := &dnsReconCrt{h: newHarness(t, dnsReconProcs(t, "crtsh")...), dns: egresstest.NewDNS(t)}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		c.hits++
		c.mu.Unlock()
		_, _ = rw.Write([]byte(`[{"common_name":"","name_value":"www.example.com"}]`))
	}))
	t.Cleanup(srv.Close)
	c.h.eopts.SourceBaseURLs = map[string]string{"crt.sh": dnsReconHostURL(t, srv.URL, "crt.test")}
	return c
}

// requests is how many requests the crt.sh fake received.
func (c *dnsReconCrt) requests() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits
}

// hostnames are the names the engagement holds hostname observations for.
func (c *dnsReconCrt) hostnames() []string {
	return queryStrings(c.h.t, c.h.openDB(eng), "SELECT DISTINCT key FROM observations WHERE kind='hostname'")
}

// A recon source named by hostname is resolved through the configured resolvers when
// dns.resolvers is set, and through the default resolvers over TCP alone when only
// dns.tcp_only is set.
func TestDNSRecon_SourceHostnameIsResolvedThroughNyx(t *testing.T) { // mutation target
	t.Parallel()
	t.Run("dns.resolvers", func(t *testing.T) {
		t.Parallel()
		c := newDNSReconCrt(t)
		c.dns.A("crt.test", "127.0.0.1")
		c.h.set("dns.resolvers", []string{c.dns.Addr})
		if code := c.h.exec(dnsReconArgs(true, "example.com")...); code != 0 {
			t.Fatalf("exit %d\n%s", code, c.h.stderr.String())
		}
		if c.dns.Count("crt.test", "A") == 0 {
			t.Error("the configured resolver was never asked for crt.test")
		}
		if c.requests() == 0 {
			t.Error("the crt.sh fake received no request")
		}
		if got := c.hostnames(); !slices.Contains(got, "www.example.com") {
			t.Errorf("hostnames = %v, want www.example.com from crt.sh", got)
		}
		dnsReconCanarySilent(t, c.h)
	})
	t.Run("dns.tcp_only", func(t *testing.T) {
		t.Parallel()
		c := newDNSReconCrt(t)
		c.dns.A("crt.test", "127.0.0.1")
		tcpOnly := newDNSReconResolver(t, c.dns.Addr) // answers over TCP only
		c.h.eopts.ResolverAddrs = []string{tcpOnly.Addr}
		c.h.set("dns.tcp_only", true)
		if code := c.h.exec(dnsReconArgs(true, "example.com")...); code != 0 {
			t.Fatalf("exit %d\n%s", code, c.h.stderr.String())
		}
		if c.dns.Count("crt.test", "A") == 0 || tcpOnly.tcp.Load() == 0 {
			t.Error("crt.test was never asked of the default resolver over TCP")
		}
		if n := tcpOnly.udp.Load(); n != 0 {
			t.Errorf("the default resolver received %d datagrams under dns.tcp_only", n)
		}
		if c.requests() == 0 {
			t.Error("the crt.sh fake received no request")
		}
		if got := c.hostnames(); !slices.Contains(got, "www.example.com") {
			t.Errorf("hostnames = %v, want www.example.com from crt.sh", got)
		}
	})
}

// A source hostname the configured resolvers don't resolve fails the job as an unreachable
// source does: the run exits 7 and the next run, once the name resolves, does the job.
func TestDNSRecon_SourceHostnameLookupFailureIsTransient(t *testing.T) {
	t.Parallel()
	c := newDNSReconCrt(t)
	c.dns.Rcode("crt.test", mdns.RcodeServerFailure)
	c.h.set("dns.resolvers", []string{c.dns.Addr})
	c.h.partial(c.h.exec(dnsReconArgs(true, "example.com")...), true)
	if failed, _ := c.h.summaryEvent()["failed"].(map[string]any); failed["crtsh"] == nil {
		t.Errorf("failed jobs = %v, want crtsh's", failed)
	}
	if got := c.h.completed(eng, "crtsh"); len(got) != 0 {
		t.Errorf("completed crtsh jobs = %v, want none", got)
	}
	if c.dns.Count("crt.test", "A") == 0 {
		t.Error("the configured resolver was never asked for crt.test")
	}
	if n := c.requests(); n != 0 {
		t.Errorf("the crt.sh fake received %d requests, though its name did not resolve", n)
	}

	c.dns.ClearRcode("crt.test")
	c.dns.A("crt.test", "127.0.0.1")
	if code := c.h.exec(dnsReconArgs(true, "example.com")...); code != 0 {
		t.Fatalf("the next run: exit %d\n%s", code, c.h.stderr.String())
	}
	if len(c.h.completed(eng, "crtsh")) == 0 || c.requests() == 0 {
		t.Error("the next run did not do the crtsh job")
	}
	dnsReconCanarySilent(t, c.h)
}

// Without the settings, a source hostname is not resolved through nyx's resolver.
func TestDNSRecon_SourceHostnameWithoutTheSettings(t *testing.T) { // mutation target
	t.Parallel()
	c := newDNSReconCrt(t)
	c.dns.A("crt.test", "127.0.0.1")
	c.h.eopts.ResolverAddrs = []string{c.dns.Addr}
	c.h.exec(dnsReconArgs(true, "example.com")...)
	if n := c.dns.Count("crt.test", "A") + c.dns.Count("crt.test", "AAAA"); n != 0 {
		t.Errorf("nyx's resolver was asked %d times for crt.test with no dns settings", n)
	}
}

// --- B6: an invalid dns.* setting stops recon and recon export ---

// dnsReconInvalid are invalid dns settings: the key set, its value, and the key the problem
// names.
var dnsReconInvalid = []struct {
	name string
	key  string
	val  any
	want string
}{
	{"hostname resolver", "dns.resolvers", "resolver.example.com", "dns.resolvers"},
	{"duplicate resolvers", "dns.resolvers", []string{"10.0.0.2", "10.0.0.2:53"}, "dns.resolvers"},
	{"several in one string", "dns.resolvers", "10.0.0.2,10.0.0.3", "dns.resolvers"},
	{"tcp_only not a boolean", "dns.tcp_only", "yes", "dns.tcp_only"},
	{"local_resolver a list", "dns.local_resolver", []string{"10.0.0.2"}, "dns.local_resolver"},
	{"unknown dns child", "dns.bogus", 1, "dns.bogus"},
	{"dns not a mapping", "dns", "10.0.0.2", "dns"},
}

// An invalid dns.* value or an unknown key under dns stops recon with INVALID_INPUT naming the
// key, before anything is sent.
func TestDNSRecon_InvalidSettingExits2(t *testing.T) {
	t.Parallel()
	for _, c := range dnsReconInvalid {
		for _, jsonMode := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s json=%v", c.name, jsonMode), func(t *testing.T) {
				t.Parallel()
				h := newHarness(t, dnsReconProcs(t, "resolve")...)
				fake := egresstest.NewDNS(t)
				fake.A("example.com", "203.0.113.250")
				h.eopts.ResolverAddrs = []string{fake.Addr}
				h.set(c.key, c.val)
				f := h.failed(h.exec(dnsReconArgs(jsonMode, "example.com")...), 2, jsonMode)
				if f.code != "INVALID_INPUT" || !strings.Contains(f.msg, c.want) {
					t.Errorf("error = %s %q, want INVALID_INPUT naming %s", f.code, f.msg, c.want)
				}
				if jsonMode && !f.hasInput(c.want) {
					t.Errorf("input = %v, want it to name %s", f.input, c.want)
				}
				if fake.Total() != 0 || h.network() != 0 {
					t.Error("the call made network contact after a validation error")
				}
			})
		}
	}
}

// recon export reads the same config file and rejects the same settings.
func TestDNSRecon_ExportRejectsAnInvalidSetting(t *testing.T) {
	t.Parallel()
	for _, c := range dnsReconInvalid {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, finder("fine", obs("hostname", "www.a.com")))
			if code := h.exec("--json", "a.com"); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.stderr.String())
			}
			h.set(c.key, c.val)
			f := h.failed(h.exportExec("-e", "a.com", "--json"), 2, true)
			if f.code != "INVALID_INPUT" || !strings.Contains(f.msg, c.want) || !f.hasInput(c.want) {
				t.Errorf("error = %s %q (input %v), want INVALID_INPUT naming %s", f.code, f.msg, f.input, c.want)
			}
		})
	}
}

// --- B7: the configured resolvers through the relay ---

// dnsReconRelayed sets n configured resolvers on rd's relay: counting canaries on loopback,
// which the relay routes to the fake DNS, so a lookup reaches the fake only through the relay.
func dnsReconRelayed(t *testing.T, rd *reconRelayDNS, n int) ([]string, []*dnsReconResolver) {
	t.Helper()
	var addrs []string
	var canaries []*dnsReconResolver
	for range n {
		c := newDNSReconResolver(t, "")
		canaries = append(canaries, c)
		addrs = append(addrs, c.Addr)
		rd.relay.Route(c.Addr, rd.dns.Addr)
	}
	rd.h.set("dns.resolvers", addrs)
	return addrs, canaries
}

// Under the relay, DNS goes through it to the configured resolvers and to no other, and
// dns.tcp_only changes nothing.
func TestDNSRecon_RelayCarriesOnlyTheConfiguredResolvers(t *testing.T) {
	t.Parallel()
	for _, tcpOnly := range []bool{false, true} {
		t.Run(fmt.Sprint("tcp_only=", tcpOnly), func(t *testing.T) {
			t.Parallel()
			rd := newReconRelayDNS(t, 1)
			configured, canaries := dnsReconRelayed(t, rd, 2)
			if tcpOnly {
				rd.h.set("dns.tcp_only", true)
			}
			if code := rd.run(true); code != 0 {
				t.Fatalf("exit %d\n%s", code, rd.h.stderr.String())
			}
			if !rd.resolved() {
				t.Error("example.com was not resolved")
			}
			dests := rd.relay.Dests()
			if len(dests) == 0 {
				t.Fatal("the relay carried no connection")
			}
			for _, d := range dests {
				if !slices.Contains(configured, d) {
					t.Errorf("the relay was asked for %s, which is not a configured resolver %v", d, configured)
				}
			}
			for _, c := range canaries {
				if n := c.hits(); n != 0 {
					t.Errorf("the configured resolver %s was contacted %d times around the relay", c.Addr, n)
				}
			}
			if rd.aroundRelay() != 0 {
				t.Error("a lookup went around the relay, or to the default resolvers")
			}
		})
	}
}

// When the relay refuses connections to every configured resolver, the run stops as for an
// unusable relay, naming the configured resolvers and not the default ones.
func TestDNSRecon_RelayRefusingTheConfiguredResolversStopsTheRun(t *testing.T) {
	t.Parallel()
	rd := newReconRelayDNS(t, 1)
	configured, _ := dnsReconRelayed(t, rd, 2)
	for _, r := range configured {
		rd.relay.Script(r, egresstest.Action{Rep: egresstest.RepNotAllowed})
	}
	f := rd.h.partial(rd.run(false), false)
	for _, want := range append([]string{"refuses connections to the resolvers", rd.relay.Addr}, configured...) {
		if !strings.Contains(f.msg, want) {
			t.Errorf("error = %q, want it to name %q", f.msg, want)
		}
	}
	if strings.Contains(f.msg, rd.resolvers[0]) {
		t.Errorf("error = %q names the default resolver %s", f.msg, rd.resolvers[0])
	}
	if !f.transient {
		t.Error("the error is not transient")
	}
	if rd.resolved() {
		t.Error("the lookup of example.com was recorded as complete")
	}
	if slices.Contains(rd.relay.Dests(), rd.resolvers[0]) {
		t.Error("the relay was asked for the default resolver")
	}
	if got := unresolvedKeys(rd.h); len(got) != 0 {
		t.Errorf("negative answers were recorded for %v", got)
	}
}

// --- B9: empty settings change nothing ---

// dnsReconTypes are the query types the B9 comparison counts.
var dnsReconTypes = []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "SRV", "PTR"}

// dnsReconTraffic is one run's resolver traffic and output.
type dnsReconTraffic struct {
	code      int
	queries   map[string]int // "name|TYPE" -> count, at the run's resolver
	tcpConns  int
	canary    int32
	summary   event
	files     map[string]string // output file -> contents
	completed []string
}

// dnsReconRun runs a passive recon of example.com through a fresh world and returns its traffic
// and output. block, when not nil, is written as the config file's dns block.
func dnsReconRun(t *testing.T, block map[string]any) dnsReconTraffic {
	t.Helper()
	h := newHarness(t, dnsReconProcs(t, "resolve", "dnsrecords", "rdns", "dnsroot")...)
	fake := egresstest.NewDNS(t)
	fake.A("example.com", "203.0.113.250")
	fake.A("www.example.com", "203.0.113.251")
	fake.MX("example.com", 10, "mail.example.com")
	fake.NS("example.com", "ns1.example.net")
	fake.TXT("example.com", "v=spf1 -all")
	fake.PTR("203.0.113.250", "host.example.net")
	h.eopts.ResolverAddrs = []string{fake.Addr}
	if block != nil {
		h.set("dns", block)
	}
	tr := dnsReconTraffic{code: h.exec(dnsReconArgs(true, "example.com")...), queries: map[string]int{}}
	for _, ty := range dnsReconTypes {
		for _, n := range fake.Queried(ty) {
			tr.queries[n+"|"+ty] = fake.Count(n, ty)
		}
	}
	tr.tcpConns = fake.TCPConns()
	tr.canary = h.udpHits.Load() + h.dnsTCPHits.Load()
	if tr.code == 0 || tr.code == 7 {
		tr.summary = h.summaryEvent()
		tr.files = map[string]string{}
		entries, _ := os.ReadDir(h.eng(eng))
		for _, e := range entries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(h.eng(eng), e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			tr.files[e.Name()] = string(b)
		}
		tr.completed = queryStrings(t, h.openDB(eng), "SELECT procedure || ' ' || key FROM jobs")
	}
	return tr
}

// With dns.tcp_only false and dns.resolvers and dns.local_resolver empty, a run sends the same
// DNS, to the same resolver, and writes the same output as a run with no dns block.
func TestDNSRecon_EmptySettingsChangeNothing(t *testing.T) { // mutation target
	t.Parallel()
	for name, block := range map[string]map[string]any{
		"empty strings": {"tcp_only": false, "resolvers": "", "local_resolver": ""},
		"empty list":    {"tcp_only": false, "resolvers": []string{}, "local_resolver": ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want := dnsReconRun(t, nil)
			if want.code != 0 || len(want.queries) == 0 {
				t.Fatalf("the run without a dns block: exit %d, %d names asked", want.code, len(want.queries))
			}
			got := dnsReconRun(t, block)
			if got.code != want.code {
				t.Fatalf("exit %d, want %d as without the block", got.code, want.code)
			}
			if !reflect.DeepEqual(got.queries, want.queries) {
				t.Errorf("queries = %v\nwant %v", got.queries, want.queries)
			}
			if got.tcpConns != want.tcpConns || got.canary != want.canary {
				t.Errorf("TCP connections %d and canary hits %d, want %d and %d", got.tcpConns, got.canary, want.tcpConns, want.canary)
			}
			if !reflect.DeepEqual(got.summary, want.summary) {
				t.Errorf("summary = %v\nwant %v", got.summary, want.summary)
			}
			if !reflect.DeepEqual(got.files, want.files) {
				t.Errorf("output files differ from a run without the block:\n%v\nwant\n%v", got.files, want.files)
			}
			if !slices.Equal(got.completed, want.completed) {
				t.Errorf("completed jobs = %v, want %v", got.completed, want.completed)
			}
		})
	}
}

// --- B11: a changed dns.* setting redoes no completed job ---

// After a run with one configured resolver, a run with another sends it no query for the jobs
// the first completed, and retries the job the first failed against it.
func TestDNSRecon_ChangedResolversRedoNoCompletedJob(t *testing.T) {
	t.Parallel()
	h := newHarness(t, dnsReconProcs(t, "resolve")...)
	first, second := egresstest.NewDNS(t), egresstest.NewDNS(t)
	for _, d := range []*egresstest.DNS{first, second} {
		d.A("example.com", "203.0.113.250")
		d.A("example.org", "203.0.113.251")
	}
	first.Drop("example.org") // the first resolver never answers for it, so its job fails
	h.set("dns.resolvers", []string{first.Addr})
	args := dnsReconArgs(true, "--debug", "-e", eng, "example.com", "example.org")
	h.partialFailed(h.exec(args...), "resolve", 1)
	if got := h.completed(eng, "resolve"); !slices.Equal(got, []string{"example.com"}) {
		t.Fatalf("completed resolve jobs = %v, want example.com", got)
	}
	if fails := h.failedJobs("resolve"); len(fails) != 1 || fails[0].key != "example.org" {
		t.Errorf("failed resolve jobs = %+v, want example.org", fails)
	}
	stored, firstQueries := reconStoredJobs(h, eng), first.Total()

	h.set("dns.resolvers", []string{second.Addr})
	if code := h.exec(dnsReconArgs(true, "-e", eng, "example.com", "example.org")...); code != 0 {
		t.Fatalf("the second run: exit %d\n%s", code, h.stderr.String())
	}
	if n := second.Count("example.com", "A") + second.Count("example.com", "AAAA"); n != 0 {
		t.Errorf("the second resolver was asked %d times for example.com, whose job was complete", n)
	}
	if second.Count("example.org", "A") == 0 {
		t.Error("the failed job for example.org was not retried against the second resolver")
	}
	if n := first.Total(); n != firstQueries {
		t.Errorf("the first resolver received %d more queries after it was replaced", n-firstQueries)
	}
	if got := h.completed(eng, "resolve"); !slices.Equal(got, []string{"example.com", "example.org"}) {
		t.Errorf("completed resolve jobs = %v, want both", got)
	}
	if n := reconJobsCompleted(h); n != 1 || reconStoredJobs(h, eng) != stored+1 {
		t.Errorf("the second run completed %d jobs (%d stored, %d before), want the one retried", n, reconStoredJobs(h, eng), stored)
	}
	dnsReconCanarySilent(t, h)
}

// --- B12: recon runs gh as before ---

// With dns.* set, a run with a blank keys.github asks gh once and uses its token, as it does
// without the settings.
func TestDNSRecon_GHIsRunAsBefore(t *testing.T) {
	t.Parallel()
	h := newHarness(t, github.New())
	gh := h.useGH(ghSignedIn(fakeGHToken))
	var mu sync.Mutex
	var auths []string
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		ghAccepting(fakeGHToken)(rw, r)
	}))
	t.Cleanup(srv.Close)
	h.eopts.SourceBaseURLs = map[string]string{"api.github.com": srv.URL}
	fake := egresstest.NewDNS(t)
	h.set("dns.resolvers", []string{fake.Addr})
	h.set("dns.tcp_only", true)
	if code := h.exec(dnsReconArgs(true, "example.com")...); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.stderr.String())
	}
	if n := gh.count(); n != 1 {
		t.Errorf("gh was asked %d times, want 1", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(auths) == 0 || slices.ContainsFunc(auths, func(a string) bool { return a != "Bearer "+fakeGHToken }) {
		t.Errorf("Authorization headers = %v, want gh's token on every search", auths)
	}
}

// --- B13: every configured resolver refusing ---

// When every configured resolver answers REFUSED, the resolve job fails, records no negative
// answer, makes the run exit 7, and is done by the next run once the name is answered.
func TestDNSRecon_RefusedByEveryConfiguredResolverIsTransient(t *testing.T) {
	t.Parallel()
	h := newHarness(t, dnsReconProcs(t, "resolve")...)
	a, b := egresstest.NewDNS(t), egresstest.NewDNS(t)
	for _, d := range []*egresstest.DNS{a, b} {
		d.A("example.com", "203.0.113.250")
		d.Rcode("example.com", mdns.RcodeRefused)
	}
	h.set("dns.resolvers", []string{a.Addr, b.Addr})
	h.partialFailed(h.exec(dnsReconArgs(true, "--debug", "example.com")...), "resolve", 1)
	if fails := h.failedJobs("resolve"); len(fails) != 1 || fails[0].key != "example.com" {
		t.Errorf("failed resolve jobs = %+v, want example.com", fails)
	}
	if slices.Contains(h.completed(eng, "resolve"), "example.com") {
		t.Error("the refused lookup of example.com was recorded as complete")
	}
	if got := unresolvedKeys(h); len(got) != 0 {
		t.Errorf("negative answers were recorded for %v", got)
	}
	if a.Count("example.com", "A") == 0 || b.Count("example.com", "A") == 0 {
		t.Errorf("example.com was asked %d and %d times of the two resolvers, want both asked",
			a.Count("example.com", "A"), b.Count("example.com", "A"))
	}
	stored := reconStoredJobs(h, eng)

	a.ClearRcode("example.com")
	b.ClearRcode("example.com")
	if code := h.exec(dnsReconArgs(true, "example.com")...); code != 0 {
		t.Fatalf("the next run: exit %d\n%s", code, h.stderr.String())
	}
	if !slices.Contains(h.completed(eng, "resolve"), "example.com") {
		t.Error("the next run did not resolve example.com")
	}
	if n := reconJobsCompleted(h); n != 1 || reconStoredJobs(h, eng) != stored+1 {
		t.Errorf("the next run completed %d jobs (%d stored, %d before), want the one retried", n, reconStoredJobs(h, eng), stored)
	}
	dnsReconCanarySilent(t, h)
}

// With the default resolvers, a REFUSED answer is handled as today: the job completes.
func TestDNSRecon_RefusedByTheDefaultResolversIsAsToday(t *testing.T) { // mutation target
	t.Parallel()
	h := newHarness(t, dnsReconProcs(t, "resolve")...)
	a, b := egresstest.NewDNS(t), egresstest.NewDNS(t)
	for _, d := range []*egresstest.DNS{a, b} {
		d.Rcode("example.com", mdns.RcodeRefused)
	}
	h.eopts.ResolverAddrs = []string{a.Addr, b.Addr}
	if code := h.exec(dnsReconArgs(true, "example.com")...); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.stderr.String())
	}
	if !slices.Contains(h.completed(eng, "resolve"), "example.com") {
		t.Error("the lookup of example.com, refused by the default resolvers, was not completed")
	}
}

// A mail host's address lookup that every configured resolver refuses is best-effort: the email
// job completes without the addresses.
func TestDNSRecon_RefusedMailHostLeavesTheEmailJobComplete(t *testing.T) {
	t.Parallel()
	const mx = "mx1.mailhost.test" // out of scope and no known provider, so its addresses are looked up
	h := newHarness(t, dnsReconProcs(t, "email")...)
	a, b := egresstest.NewDNS(t), egresstest.NewDNS(t)
	for _, d := range []*egresstest.DNS{a, b} {
		m := healthy()
		m.mx = []string{"10 " + mx}
		m.apply(d, "example.com")
		d.A("example.com", "203.0.113.250")
		d.A(mx, "198.51.100.25")
		d.Rcode(mx, mdns.RcodeRefused)
	}
	h.set("dns.resolvers", []string{a.Addr, b.Addr})
	if code := h.exec(dnsReconArgs(true, "--debug", "example.com")...); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.stderr.String())
	}
	if n := a.Count(mx, "A") + b.Count(mx, "A"); n == 0 {
		t.Fatalf("the mail host %s was never looked up", mx)
	}
	if got := h.completed(eng, "email"); len(got) != 1 {
		t.Errorf("completed email jobs = %v, want the one for example.com", got)
	}
	if fails := h.failedJobs("email"); len(fails) != 0 {
		t.Errorf("failed email jobs = %+v, want none", fails)
	}
	dnsReconCanarySilent(t, h)
}

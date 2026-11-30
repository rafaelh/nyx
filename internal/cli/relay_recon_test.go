package cli_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/recon/procedures/github"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// The relay tests run recon with a fake SOCKS5 relay (egresstest.SOCKS5) carrying the run's
// traffic to loopback fakes. Under a relay egress ignores DialMap, so the relay's own routes
// stand in for it, and DialMap and the resolver address point at reconCanaries: anything that
// reaches a canary went around the relay.

// Credentials distinctive enough that finding them in any output is a leak.
const (
	reconRelayUser = "nyxRelayUser-Q7zkT"
	reconRelayPass = "nyxRelayPass-W3xv9Lm"
)

// reconCanaries count connections and datagrams that went around the relay.
type reconCanaries struct {
	tcpHits, udpHits atomic.Int32
}

// hits is every connection and datagram the canaries received.
func (c *reconCanaries) hits() int { return int(c.tcpHits.Load() + c.udpHits.Load()) }

// tcp is a loopback listener that counts and closes every connection.
func (c *reconCanaries) tcp(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			c.tcpHits.Add(1)
			conn.Close()
		}
	}()
	return ln.Addr().String()
}

// udp is a loopback UDP socket, with no TCP listener on its port, that counts every datagram.
// Used as a resolver address, a direct DNS query reaches it and a query through the relay is
// routed past it.
func (c *reconCanaries) udp(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			c.udpHits.Add(1)
		}
	}()
	return pc.LocalAddr().String()
}

// reconRelayWorld is the port world (real procedures, ports included) behind a fake relay.
type reconRelayWorld struct {
	*pworld
	cn        *reconCanaries
	direct    string            // the TCP canary DialMap points at while a relay is set
	resolvers []string          // UDP reconCanaries, routed by each relay to the fake DNS
	routes    map[string]string // target destination -> its loopback server, as the world mapped it
	relays    []*egresstest.SOCKS5
	relay     *egresstest.SOCKS5 // the first relay, which most tests use
	sweepList []int              // the --ports list of each run
	// directMode runs with DialMap and the resolver as the world set them, for runs with no
	// relay that must reach the fakes.
	directMode bool
}

func newReconRelayWorld(t *testing.T) *reconRelayWorld {
	t.Helper()
	p := newPorts(t)
	rw := &reconRelayWorld{pworld: p, cn: &reconCanaries{}, routes: map[string]string{}, sweepList: []int{8080}}
	rw.direct = rw.cn.tcp(t)
	rw.resolvers = []string{rw.cn.udp(t)}
	rw.relay = rw.newRelay()
	return rw
}

// newRelay starts another fake relay, which gets the world's routes before every run.
func (rw *reconRelayWorld) newRelay() *egresstest.SOCKS5 {
	s := egresstest.NewSOCKS5(rw.t)
	rw.relays = append(rw.relays, s)
	return s
}

// setRelay names s as egress.socks5 in the config file, with any credentials.
func (rw *reconRelayWorld) setRelay(s *egresstest.SOCKS5, userPass ...string) {
	rw.t.Helper()
	rw.h.relay(s.Addr, userPass...)
}

// prepare maps every address and port the run could try, as the web world does, then moves the
// world's target routes onto the relays (or back into DialMap in direct mode).
func (rw *reconRelayWorld) prepare() {
	for _, port := range rw.sweepList {
		rw.ports[port] = true
	}
	rw.fill()
	for k, v := range rw.h.eopts.DialMap {
		if v != rw.direct {
			rw.routes[k] = v
		}
	}
	if rw.directMode {
		maps.Copy(rw.h.eopts.DialMap, rw.routes)
		rw.h.eopts.ResolverAddrs = []string{rw.dns.Addr}
		return
	}
	for k := range rw.routes {
		rw.h.eopts.DialMap[k] = rw.direct
	}
	rw.h.eopts.ResolverAddrs = slices.Clone(rw.resolvers)
	for _, s := range rw.relays {
		for k, v := range rw.routes {
			s.Route(k, v)
		}
		for _, r := range rw.resolvers {
			s.Route(r, rw.dns.Addr)
		}
	}
}

// args are an authorised, active run's arguments for example.com.
func (rw *reconRelayWorld) args(jsonMode bool, extra ...string) []string {
	var list []string
	for _, p := range rw.sweepList {
		list = append(list, strconv.Itoa(p))
	}
	args := []string{"--authorised", "--rate-per-host", "1000", "--rate-per-source", "1000", "--rate-dns", "100000",
		"--no-permutations", "--ports", strings.Join(list, ",")}
	if jsonMode {
		args = append(args, "--json")
	}
	return append(append(args, extra...), "example.com")
}

// run runs recon for example.com.
func (rw *reconRelayWorld) run(jsonMode bool, extra ...string) int {
	rw.t.Helper()
	rw.prepare()
	return rw.h.exec(rw.args(jsonMode, extra...)...)
}

// mustRun is run, requiring exit 0.
func (rw *reconRelayWorld) mustRun(jsonMode bool, extra ...string) {
	rw.t.Helper()
	if code := rw.run(jsonMode, extra...); code != 0 {
		rw.t.Fatalf("exit %d\nstdout %s\nstderr %s", code, rw.h.stdout.String(), rw.h.stderr.String())
	}
}

// aroundRelay is how many connections and datagrams reached a canary.
func (rw *reconRelayWorld) aroundRelay() int { return rw.cn.hits() + int(rw.h.network()) }

// sourceAddr is the loopback address the source fake for host listens on.
func (rw *reconRelayWorld) sourceAddr(host string) string {
	u, err := url.Parse(rw.h.eopts.SourceBaseURLs[host])
	if err != nil {
		rw.t.Fatal(err)
	}
	return u.Host
}

// sourceAddrs are the addresses of every source fake.
func (rw *reconRelayWorld) sourceAddrs() map[string]bool {
	out := map[string]bool{}
	for host := range rw.src {
		out[rw.sourceAddr(host)] = true
	}
	return out
}

// wantSourcesRelayed fails for each source fake that received a request with no CONNECT to it
// on any relay.
func (rw *reconRelayWorld) wantSourcesRelayed() {
	rw.t.Helper()
	var dests []string
	for _, s := range rw.relays {
		dests = append(dests, s.Dests()...)
	}
	asked := 0
	for host, src := range rw.src {
		if len(src.requestLog()) == 0 {
			continue
		}
		asked++
		if !slices.Contains(dests, rw.sourceAddr(host)) {
			rw.t.Errorf("the source %s received requests, but no relay was asked to connect to it", host)
		}
	}
	if asked == 0 {
		rw.t.Error("no source received a request; the run did no third-party work")
	}
}

// reconTargetDests are the CONNECT destinations s received that are target addresses (the
// documentation ranges every target address of these tests is in).
func reconTargetDests(s *egresstest.SOCKS5) []string {
	var out []string
	for _, c := range s.Connects() {
		a, err := netip.ParseAddr(c.Host)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(egresstest.DocumentationRanges, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) }) {
			out = append(out, c.Dest())
		}
	}
	return out
}

// reconMeta is the meta object of the recon --json envelope on stdout, as raw JSON values.
func reconMeta(h *harness) map[string]any {
	h.t.Helper()
	var top struct {
		Meta map[string]any `json:"meta"`
	}
	if err := json.Unmarshal(h.stdout.Bytes(), &top); err != nil || top.Meta == nil {
		h.t.Fatalf("stdout is not the recon envelope: %v\n%s", err, h.stdout.String())
	}
	return top.Meta
}

// reconJobsCompleted is the envelope's meta.jobs_completed.
func reconJobsCompleted(h *harness) int {
	h.t.Helper()
	n, ok := reconMeta(h)["jobs_completed"].(float64)
	if !ok {
		h.t.Fatalf("meta.jobs_completed is missing: %s", h.stdout.String())
	}
	return int(n)
}

// reconStoredJobs is how many jobs the engagement's state database records as completed.
func reconStoredJobs(h *harness, name string) int {
	return len(queryStrings(h.t, h.openDB(name), "SELECT procedure || ' ' || key FROM jobs"))
}

// reconLeaks names each place among stdout, stderr and the recorded events that holds one of the
// relay credentials.
func reconLeaks(h *harness) []string {
	var out []string
	for _, secret := range []string{reconRelayUser, reconRelayPass} {
		for where, text := range map[string]string{"stdout": h.stdout.String(), "stderr": h.stderr.String(), "events": h.eventText()} {
			if strings.Contains(text, secret) {
				out = append(out, fmt.Sprintf("%s holds %q", where, secret))
			}
		}
	}
	slices.Sort(out)
	return out
}

// reconRelayDNS is the smallest real run behind a relay: the resolve procedure, a fake DNS that
// answers for example.com, and resolver addresses that only the relay can reach the DNS through.
type reconRelayDNS struct {
	t         *testing.T
	h         *harness
	dns       *egresstest.DNS
	cn        *reconCanaries
	resolvers []string
	relays    []*egresstest.SOCKS5
	relay     *egresstest.SOCKS5
}

// newReconRelayDNS builds the run with n resolver addresses.
func newReconRelayDNS(t *testing.T, n int) *reconRelayDNS {
	t.Helper()
	var resolve run.Procedure
	for _, p := range defaultProcedureList() {
		if p.Name() == "resolve" {
			resolve = p
		}
	}
	if resolve == nil {
		t.Fatal("the resolve procedure is not in the default registry")
	}
	rd := &reconRelayDNS{t: t, h: newHarness(t, resolve), dns: egresstest.NewDNS(t), cn: &reconCanaries{}}
	rd.dns.A("example.com", "203.0.113.250")
	for range n {
		rd.resolvers = append(rd.resolvers, rd.cn.udp(t))
	}
	rd.relay = rd.newRelay()
	rd.h.relay(rd.relay.Addr)
	return rd
}

func (rd *reconRelayDNS) newRelay() *egresstest.SOCKS5 {
	s := egresstest.NewSOCKS5(rd.t)
	rd.relays = append(rd.relays, s)
	return s
}

// run runs recon for example.com, with extra arguments first.
func (rd *reconRelayDNS) run(jsonMode bool, extra ...string) int {
	rd.t.Helper()
	rd.h.eopts.ResolverAddrs = slices.Clone(rd.resolvers)
	for _, s := range rd.relays {
		for _, r := range rd.resolvers {
			s.Route(r, rd.dns.Addr)
		}
	}
	args := []string{"--rate-dns", "100000"}
	if jsonMode {
		args = append(args, "--json")
	}
	return rd.h.exec(append(append(args, extra...), "example.com")...)
}

// resolved reports whether the resolve job for example.com is recorded as completed.
func (rd *reconRelayDNS) resolved() bool {
	return slices.Contains(rd.h.completed(eng, "resolve"), "example.com")
}

// aroundRelay is how many datagrams reached a resolver canary or the harness's reconCanaries.
func (rd *reconRelayDNS) aroundRelay() int { return rd.cn.hits() + int(rd.h.network()) }

// --- The setting and the flag ---

// An invalid egress.socks5 in the config file stops recon before anything is sent.
func TestRelayRecon_InvalidFileValueExits2(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ value, hint string }{
		{"proxy.example.com:1080", ""},
		{"socks5://127.0.0.1:1080", "drop the socks5:// prefix"},
	} {
		for _, jsonMode := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s json=%v", c.value, jsonMode), func(t *testing.T) {
				t.Parallel()
				rd := newReconRelayDNS(t, 1)
				rd.h.set("egress.socks5", c.value)
				f := rd.h.failed(rd.run(jsonMode), 2, jsonMode)
				if f.code != "INVALID_INPUT" || !strings.Contains(f.msg, "egress.socks5") {
					t.Errorf("error = %s %q, want INVALID_INPUT naming egress.socks5", f.code, f.msg)
				}
				if jsonMode && !slices.Equal(f.inputOf("egress.socks5"), []string{c.value}) {
					t.Errorf("input = %v, want egress.socks5: [%s]", f.input, c.value)
				}
				if c.hint != "" && !strings.Contains(f.hint, c.hint) {
					t.Errorf("hint = %q, want it to say %q", f.hint, c.hint)
				}
				if rd.relay.Accepts() != 0 || rd.aroundRelay() != 0 || rd.dns.Total() != 0 {
					t.Error("the call made network contact after a validation error")
				}
			})
		}
	}
}

// recon export reads the same config file, and rejects the same values.
func TestRelayRecon_ExportRejectsAnInvalidFileValue(t *testing.T) {
	t.Parallel()
	h := newHarness(t, finder("fine", obs("hostname", "www.a.com")))
	if code := h.exec("--json", "a.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.stderr.String())
	}
	h.set("egress.socks5", "proxy.example.com:1080")
	f := h.failed(h.exportExec("-e", "a.com"), 2, false)
	if f.code != "INVALID_INPUT" || !strings.Contains(f.msg, "egress.socks5") {
		t.Errorf("error = %s %q, want INVALID_INPUT naming egress.socks5", f.code, f.msg)
	}
}

// --socks5 is checked by the same rules as the setting, and its problems are named socks5.
func TestRelayRecon_InvalidFlagExits2(t *testing.T) {
	t.Parallel()
	rd := newReconRelayDNS(t, 1)
	rd.h.relay("")
	f := rd.h.failed(rd.run(true, "--socks5", "proxy.example.com:1080"), 2, true)
	if f.code != "INVALID_INPUT" || !slices.Equal(f.inputOf("socks5"), []string{"proxy.example.com:1080"}) {
		t.Errorf("error = %s %q (input %v), want INVALID_INPUT with socks5: [proxy.example.com:1080]", f.code, f.msg, f.input)
	}
	if rd.relay.Accepts() != 0 || rd.aroundRelay() != 0 {
		t.Error("the call made network contact after a validation error")
	}
}

// A relay run reaches its targets, the resolver and the sources only through the relay.
func TestRelayRecon_EveryConnectionGoesThroughTheRelay(t *testing.T) {
	t.Parallel()
	rw := newReconRelayWorld(t)
	rw.names("app.example.com")
	rw.host("app.example.com", "203.0.113.7")
	rw.owner("203.0.113.7", 64500, "ACME-NET")
	rw.serve("203.0.113.7", 8080, hello)
	rw.plain("203.0.113.250", 80, page("<title>Root</title>"))
	rw.setRelay(rw.relay)
	rw.mustRun(true, "--crawl-pages", "0")

	if got := rw.openPortKeys(); !slices.Contains(got, "203.0.113.7:8080") {
		t.Errorf("open ports = %v, want 203.0.113.7:8080 found through the relay", got)
	}
	rw.wantServices("http://example.com")
	dests := rw.relay.Dests()
	for _, want := range []string{rw.resolvers[0], "203.0.113.7:8080", "203.0.113.250:80"} {
		if !slices.Contains(dests, want) {
			t.Errorf("the relay was never asked to connect to %s; it saw %v", want, dests)
		}
	}
	rw.wantSourcesRelayed()
	if n := rw.aroundRelay(); n != 0 {
		t.Errorf("%d connections or datagrams went around the relay", n)
	}
}

// Without a relay, a run never contacts the fake relay that exists, and still reaches the fakes.
func TestRelayRecon_NoRelayNeverContactsOne(t *testing.T) {
	t.Parallel()
	rw := newReconRelayWorld(t)
	rw.directMode = true
	rw.names("app.example.com")
	rw.host("app.example.com", "203.0.113.7")
	rw.owner("203.0.113.7", 64500, "ACME-NET")
	rw.serve("203.0.113.7", 8080, hello)
	rw.plain("203.0.113.250", 80, page("<title>Root</title>"))
	rw.mustRun(true, "--crawl-pages", "0")
	if n := rw.relay.Accepts(); n != 0 {
		t.Errorf("the relay accepted %d connections from a run with no relay set", n)
	}
	if got := rw.openPortKeys(); !slices.Contains(got, "203.0.113.7:8080") {
		t.Errorf("open ports = %v, want 203.0.113.7:8080", got)
	}
	rw.wantServices("http://example.com")
	if m := reconMeta(rw.h); m["relay"] != nil {
		t.Errorf("meta.relay = %v, want null with no relay", m["relay"])
	}
}

// --socks5 replaces the file's relay for the run.
func TestRelayRecon_FlagOverridesTheFile(t *testing.T) {
	t.Parallel()
	rd := newReconRelayDNS(t, 1)
	fileRelay := rd.newRelay()
	rd.h.relay(fileRelay.Addr)
	if code := rd.run(true, "--socks5", rd.relay.Addr); code != 0 {
		t.Fatalf("exit %d\n%s", code, rd.h.stderr.String())
	}
	if n := fileRelay.Accepts(); n != 0 {
		t.Errorf("the file's relay accepted %d connections; --socks5 names another", n)
	}
	if !slices.Contains(rd.relay.Dests(), rd.resolvers[0]) || !rd.resolved() {
		t.Errorf("the flag's relay carried %v, want the lookup of example.com through it", rd.relay.Dests())
	}
	if rd.aroundRelay() != 0 {
		t.Error("a lookup went around the relay")
	}
}

// The file's credentials go with a flag relay at the file's address, localhost being 127.0.0.1.
func TestRelayRecon_CredentialsGoToTheFilesRelay(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ file, flag string }{
		{"127.0.0.1:%d", "localhost:%d"},
		{"localhost:%d", "127.0.0.1:%d"},
	} {
		t.Run(c.file+" "+c.flag, func(t *testing.T) {
			t.Parallel()
			rd := newReconRelayDNS(t, 1)
			rd.relay.RequireAuth(reconRelayUser, reconRelayPass)
			port := rd.relay.Port()
			rd.h.relay(fmt.Sprintf(c.file, port), reconRelayUser, reconRelayPass)
			if code := rd.run(true, "--socks5", fmt.Sprintf(c.flag, port)); code != 0 {
				t.Fatalf("exit %d\n%s", code, rd.h.stderr.String())
			}
			sessions := rd.relay.Sessions()
			if len(sessions) == 0 {
				t.Fatal("the relay saw no session")
			}
			for _, s := range sessions {
				if s.User != reconRelayUser || s.Pass != reconRelayPass {
					t.Errorf("a session authenticated as %q/%q, want the file's credentials", s.User, s.Pass)
				}
			}
			if !rd.resolved() {
				t.Error("example.com was not resolved through the authenticated relay")
			}
		})
	}
}

// A flag relay at another port or address gets no credentials. When it demands them, the relay
// is unusable.
func TestRelayRecon_NoCredentialsForAnotherRelay(t *testing.T) {
	t.Parallel()
	for _, file := range []string{"127.0.0.1:%d+1", "127.0.0.2:%d"} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()
			rd := newReconRelayDNS(t, 1)
			rd.relay.RequireAuth(reconRelayUser, reconRelayPass)
			port := rd.relay.Port()
			fileAddr := fmt.Sprintf("127.0.0.2:%d", port)
			if strings.HasSuffix(file, "+1") {
				fileAddr = fmt.Sprintf("127.0.0.1:%d", port%65535+1)
			}
			rd.h.relay(fileAddr, reconRelayUser, reconRelayPass)
			code := rd.run(true, "--socks5", rd.relay.Addr)
			for _, s := range rd.relay.Sessions() {
				if s.User != "" || s.Pass != "" {
					t.Errorf("the flag's relay received credentials %q/%q; only %s may", s.User, s.Pass, fileAddr)
				}
			}
			f := rd.h.partial(code, true)
			wantReconUnusable(t, f, rd.relay.Addr)
			if rd.resolved() {
				t.Error("example.com was resolved, though the relay demanded credentials nyx had none for")
			}
		})
	}
}

// wantReconUnusable checks a PARTIAL error is the unusable relay's.
func wantReconUnusable(t *testing.T, f failure, relay string) {
	t.Helper()
	prefix := "the SOCKS5 relay " + relay + " is unusable: "
	if !strings.HasPrefix(f.msg, prefix) || !strings.HasSuffix(f.msg, "; the remaining work is kept for the next run") {
		t.Errorf("error = %q, want %q<why>; the remaining work is kept for the next run", f.msg, prefix)
	}
	if !f.transient {
		t.Error("an unusable relay's error is not transient")
	}
}

// Neither credential appears in any output: not when the relay rejects them at --debug, and not
// when the password is invalid.
func TestRelayRecon_CredentialsNeverAppear(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range []bool{true, false} {
		t.Run(fmt.Sprint("rejected json=", jsonMode), func(t *testing.T) {
			t.Parallel()
			rd := newReconRelayDNS(t, 1)
			rd.relay.RequireAuth(reconRelayUser, "a-different-password")
			rd.h.relay(rd.relay.Addr, reconRelayUser, reconRelayPass)
			code := rd.run(jsonMode, "--debug")
			if code != 1 {
				t.Errorf("exit %d, want 1 (AUTH_FAILED)", code)
			}
			if l := reconLeaks(rd.h); len(l) > 0 {
				t.Errorf("a credential leaked: %v", l)
			}
			if !slices.ContainsFunc(rd.relay.Sessions(), func(s egresstest.Session) bool { return s.User == reconRelayUser }) {
				t.Error("the relay never received the credentials, so the run never reached authentication")
			}
		})
		t.Run(fmt.Sprint("empty password json=", jsonMode), func(t *testing.T) {
			t.Parallel()
			rd := newReconRelayDNS(t, 1)
			rd.h.relay(rd.relay.Addr, reconRelayUser, "")
			f := rd.h.failed(rd.run(jsonMode, "--debug"), 2, jsonMode)
			if f.code != "INVALID_INPUT" || !strings.Contains(f.msg, "egress.socks5_password") {
				t.Errorf("error = %s %q, want INVALID_INPUT naming egress.socks5_password", f.code, f.msg)
			}
			if jsonMode && !f.hasInput("egress.socks5_password") {
				t.Errorf("input = %v, want it to name egress.socks5_password", f.input)
			}
			if l := reconLeaks(rd.h); len(l) > 0 {
				t.Errorf("a credential leaked: %v", l)
			}
			if rd.relay.Accepts() != 0 {
				t.Error("the relay was contacted after a validation error")
			}
		})
	}
}

// --- gh ---

const reconGHRelayWarning = "github: the gh sign-in isn't used because a SOCKS5 relay is set; set keys.github to use a key"

// With a relay and a blank keys.github, gh is not run, the run warns once and github has no key.
func TestRelayRecon_GHIsNotRunUnderARelay(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range []bool{true, false} {
		t.Run(fmt.Sprint("json=", jsonMode), func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, github.New())
			gh := h.useGH(ghSignedIn(fakeGHToken))
			relay := egresstest.NewSOCKS5(t)
			h.relay(relay.Addr)
			args := []string{"--passive", "example.com"}
			if jsonMode {
				args = append(args, "--json")
			}
			if code := h.exec(args...); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.stderr.String())
			}
			if n := gh.count(); n != 0 {
				t.Errorf("gh was run %d times with a relay set, want 0", n)
			}
			if strings.Contains(h.stderr.String(), ghWaitLine) {
				t.Error("the run said it was asking gh")
			}
			if n := len(h.messages("warning", reconGHRelayWarning)); n != 1 {
				t.Errorf("%d warnings %q, want 1", n, reconGHRelayWarning)
			}
			wantGHRelayOutput(t, h, jsonMode)
			if strings.Contains(h.stdout.String()+h.stderr.String()+h.eventText(), fakeGHToken) {
				t.Error("gh's token appears, so gh was asked")
			}
		})
	}
}

// wantGHRelayOutput checks the gh relay warning is given once, and github is not configured, in
// the run's output.
func wantGHRelayOutput(t *testing.T, h *harness, jsonMode bool) {
	t.Helper()
	if !jsonMode {
		if n := len(slices.DeleteFunc(h.logMsgs("WARN"), func(m string) bool { return m != reconGHRelayWarning })); n != 1 {
			t.Errorf("%d WARN lines %q, want 1:\n%s", n, reconGHRelayWarning, h.stderr.String())
		}
		if slices.IndexFunc(h.logMsgs("INFO"), ghNotConfigured.MatchString) < 0 {
			t.Errorf("no `github not-configured (no key)` line:\n%s", h.stderr.String())
		}
		return
	}
	warnings, _ := reconMeta(h)["warnings"].([]any)
	if n := slices.Index(warnings, any(reconGHRelayWarning)); n < 0 || slices.Contains(warnings[n+1:], any(reconGHRelayWarning)) {
		t.Errorf("meta.warnings = %v, want %q once", warnings, reconGHRelayWarning)
	}
	if !strings.Contains(h.stdout.String(), `{"procedure":"github","reason":"no key"}`) {
		t.Errorf("not_configured does not list github (no key): %s", h.stdout.String())
	}
}

// keys.github in the file is used as normal, through the relay.
func TestRelayRecon_GitHubKeyGoesThroughTheRelay(t *testing.T) {
	t.Parallel()
	rw := newReconRelayWorld(t)
	gh := rw.h.useGH(ghSignedIn(fakeGHToken))
	rw.h.setKey("github", githubKey)
	rw.handle("api.github.com", ghAccepting(githubKey))
	rw.setRelay(rw.relay)
	rw.mustRun(true, "--passive")
	auths := ghAuthorizations(rw.world)
	if len(auths) == 0 || slices.ContainsFunc(auths, func(a string) bool { return a != "Bearer "+githubKey }) {
		t.Errorf("Authorization headers = %v, want the key on every search", auths)
	}
	if !slices.Contains(rw.relay.Dests(), rw.sourceAddr("api.github.com")) {
		t.Errorf("the relay was never asked to connect to the GitHub source; it saw %v", rw.relay.Dests())
	}
	if n := gh.count(); n != 0 {
		t.Errorf("gh was run %d times", n)
	}
	if rw.aroundRelay() != 0 {
		t.Error("a connection went around the relay")
	}
}

// --- How the relay is shown ---

// The run names the relay by its normalised address in the header, the summary and meta.relay,
// and never shows the credentials.
func TestRelayRecon_RelayIsNamed(t *testing.T) {
	t.Parallel()
	rd := newReconRelayDNS(t, 1)
	rd.relay.RequireAuth(reconRelayUser, reconRelayPass)
	addr := rd.relay.Addr
	rd.h.relay(fmt.Sprintf("localhost:%d", rd.relay.Port()), reconRelayUser, reconRelayPass)

	if code := rd.run(false); code != 0 {
		t.Fatalf("exit %d\n%s", code, rd.h.stderr.String())
	}
	start := startIndex(rd.h)
	if start < 0 || !strings.Contains(rd.h.logLines()[start].msg, "via SOCKS5 relay "+addr) {
		t.Errorf("the header line does not say \"via SOCKS5 relay %s\":\n%s", addr, rd.h.stderr.String())
	}
	if !slices.ContainsFunc(strings.Split(rd.h.stdout.String(), "\n"), func(l string) bool {
		return strings.Contains(l, addr) && strings.Contains(strings.ToLower(l), "relay")
	}) {
		t.Errorf("the summary has no line naming the relay %s:\n%s", addr, rd.h.stdout.String())
	}
	if l := reconLeaks(rd.h); len(l) > 0 {
		t.Errorf("a credential leaked: %v", l)
	}

	if code := rd.run(true); code != 0 {
		t.Fatalf("exit %d\n%s", code, rd.h.stderr.String())
	}
	if got := reconMeta(rd.h)["relay"]; got != addr {
		t.Errorf("meta.relay = %v, want %q", got, addr)
	}
	if starts := ofType(rd.h.events(), "run_start"); len(starts) != 1 || starts[0].str("relay") != addr {
		t.Errorf("run_start events = %v, want one with relay %q", starts, addr)
	}
	if l := reconLeaks(rd.h); len(l) > 0 {
		t.Errorf("a credential leaked: %v", l)
	}
}

// Without a relay, meta.relay is present and null, and the header names none.
func TestRelayRecon_NoRelayIsNull(t *testing.T) {
	t.Parallel()
	h := newHarness(t, finder("fine", obs("hostname", "www.a.com")))
	if code := h.exec("--json", "a.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.stderr.String())
	}
	m := reconMeta(h)
	if v, ok := m["relay"]; !ok || v != nil {
		t.Errorf("meta.relay = %v (present %v), want null", v, ok)
	}
	if code := h.exec("a.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.stderr.String())
	}
	if strings.Contains(h.stderr.String(), "SOCKS5") || strings.Contains(h.stdout.String(), "SOCKS5") {
		t.Errorf("a run with no relay mentions one:\n%s\n%s", h.stderr.String(), h.stdout.String())
	}
}

// --- Completed work and passive runs ---

// Target jobs completed without a relay stay completed when a relay is set, changed or cleared.
func TestRelayRecon_CompletedTargetJobsAreNotRedone(t *testing.T) {
	t.Parallel()
	rw := newReconRelayWorld(t)
	rw.directMode = true
	rw.names("app.example.com")
	rw.host("app.example.com", "203.0.113.7")
	rw.owner("203.0.113.7", 64500, "ACME-NET")
	port := rw.serve("203.0.113.7", 8080, hello)
	site := rw.plain("203.0.113.250", 80, page("<title>Root</title>"))
	rw.mustRun(true, "--crawl-pages", "0")
	ports, probes := rw.checked(), rw.completedKeys("httpprobe")
	conns, hits := port.conns.Load(), site.hits()
	if len(ports) == 0 || len(probes) == 0 || conns == 0 || hits == 0 {
		t.Fatalf("the first run did no target work: ports %v, probes %v", ports, probes)
	}

	other := rw.newRelay()
	for _, step := range []struct {
		name  string
		relay *egresstest.SOCKS5 // nil clears the relay
	}{{"relay set", rw.relay}, {"relay changed", other}, {"relay cleared", nil}} {
		rw.directMode = false
		if step.relay != nil {
			rw.setRelay(step.relay)
		} else {
			rw.h.relay("")
		}
		rw.mustRun(true, "--crawl-pages", "0")
		if step.relay != nil {
			if got := reconTargetDests(step.relay); len(got) != 0 {
				t.Errorf("%s: the relay was asked to connect to targets %v; their jobs were complete", step.name, got)
			}
		}
		if got := rw.checked(); !slices.Equal(got, ports) {
			t.Errorf("%s: completed port jobs = %v, want %v unchanged", step.name, got, ports)
		}
		if got := rw.completedKeys("httpprobe"); !slices.Equal(got, probes) {
			t.Errorf("%s: completed probe jobs = %v, want %v unchanged", step.name, got, probes)
		}
		if port.conns.Load() != conns || site.hits() != hits {
			t.Errorf("%s: a target was contacted again", step.name)
		}
		if rw.cn.tcpHits.Load() != 0 {
			t.Errorf("%s: a target canary was reached, so a completed target job was redone", step.name)
		}
	}
}

// A passive run sends the relay only DNS and third-party connections.
func TestRelayRecon_PassiveRunSendsNoTargetConnection(t *testing.T) {
	t.Parallel()
	rw := newReconRelayWorld(t)
	rw.names("app.example.com")
	rw.host("app.example.com", "203.0.113.7")
	rw.serve("203.0.113.7", 8080, hello)
	rw.plain("203.0.113.250", 80, page("<title>Root</title>"))
	rw.setRelay(rw.relay)
	rw.mustRun(true, "--passive")
	sources := rw.sourceAddrs()
	dns, third := 0, 0
	for _, d := range rw.relay.Dests() {
		switch {
		case slices.Contains(rw.resolvers, d):
			dns++
		case sources[d]:
			third++
		default:
			t.Errorf("a passive run asked the relay to connect to %s, neither a resolver nor a source", d)
		}
	}
	if dns == 0 || third == 0 {
		t.Errorf("the relay carried %d DNS and %d third-party connections, want some of each", dns, third)
	}
	if rw.aroundRelay() != 0 {
		t.Error("a connection went around the relay")
	}
}

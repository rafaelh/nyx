package lookup_test

import (
	"maps"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/relayfixture"
	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/lookup/cve"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// nyx ip and nyx cve with sources.base_urls and sources.ca_file in the config file. Each broker is
// a fake on loopback that answers as the source's fake does, so a request that went through a
// broker gives the answer it would have had directly. The test hook still routes every source to
// its fake, so a request the settings fail to remap reaches that fake, not the broker.

// lookupBrokerSettings writes sources.base_urls, and sources.ca_file when caFile is not "", to
// h's default config file.
func lookupBrokerSettings(h *clitest.Harness, caFile string, baseURLs map[string]string) {
	h.T.Helper()
	m := map[string]any{}
	for k, v := range baseURLs {
		m[k] = v
	}
	h.Set("sources.base_urls", m)
	if caFile != "" {
		h.Set("sources.ca_file", caFile)
	}
}

// lookupBrokerFor starts a broker whose certificate ca signs for localhost, answering as handler
// does.
func lookupBrokerFor(t *testing.T, ca *egresstest.CA, handler http.HandlerFunc) *egresstest.Broker {
	t.Helper()
	return egresstest.NewBroker(t, egresstest.BrokerOptions{CA: ca, Handler: handler})
}

// lookupBrokerPaths are the method and path (with any query) of each request the broker received.
func lookupBrokerPaths(b *egresstest.Broker) []string {
	var out []string
	for _, r := range b.Requests() {
		p := r.Method + " " + r.Path
		if r.RawQuery != "" {
			p += "?" + r.RawQuery
		}
		out = append(out, p)
	}
	return out
}

// lookupBrokerAddr is the address the relay is sent for a broker at localhost.
func lookupBrokerAddr(b *egresstest.Broker) string { return "127.0.0.1:" + b.Port }

// lookupBrokerRefusing is a base URL whose port refuses every connection, and the host:port an
// error about it names. Port 1 is used, as closedPort does, so no other test's listener can take it.
const lookupBrokerRefusing, lookupBrokerRefusingAddr = "https://127.0.0.1:1", "127.0.0.1:1"

// lookupBrokerNamesRefusing matches the refusing broker's host:port and nothing longer.
var lookupBrokerNamesRefusing = regexp.MustCompile(`127\.0\.0\.1:1\b`)

// lookupBrokerIPSources are the fakes of the world by the source host they stand for.
func lookupBrokerIPSources(w *ipWorld) map[string]*ipSource {
	out := map[string]*ipSource{ipHostInternetDB: w.idb, ipHostRIPEstat: w.geo, ipHostHackerTarget: w.ht, clitest.HostIANA: w.iana}
	for _, host := range clitest.RDAPRegistries {
		out[host] = w.rdap[host]
	}
	return out
}

// lookupBrokerInvalidCase is an invalid sources setting, beside a valid mapping of InternetDB to a
// broker, and the problem name it must be reported under.
type lookupBrokerInvalidCase struct {
	name, key string
	set       func(t *testing.T, h *clitest.Harness, b *egresstest.Broker)
}

// lookupBrokerValid maps InternetDB to b, and each of extra's hosts to its base URL.
func lookupBrokerValid(h *clitest.Harness, b *egresstest.Broker, extra map[string]string) {
	h.T.Helper()
	m := map[string]string{ipHostInternetDB: b.BaseURL("localhost")}
	maps.Copy(m, extra)
	lookupBrokerSettings(h, b.CAFile, m)
}

// lookupBrokerInvalid are the invalid sources settings the commands are run with.
var lookupBrokerInvalid = []lookupBrokerInvalidCase{
	{"http to a host that is not loopback", "sources.base_urls", func(_ *testing.T, h *clitest.Harness, b *egresstest.Broker) {
		lookupBrokerValid(h, b, map[string]string{cve.Host: "http://broker.example.com"})
	}},
	{"a base URL with a path", "sources.base_urls", func(_ *testing.T, h *clitest.Harness, b *egresstest.Broker) {
		lookupBrokerValid(h, b, map[string]string{cve.Host: b.BaseURL("localhost") + "/nvd"})
	}},
	{"a key no source declares", "sources.base_urls", func(_ *testing.T, h *clitest.Harness, b *egresstest.Broker) {
		lookupBrokerValid(h, b, map[string]string{"api.nosuch.example.com": b.BaseURL("localhost")})
	}},
	{"an unknown key under sources", "sources.bogus", func(_ *testing.T, h *clitest.Harness, b *egresstest.Broker) {
		lookupBrokerValid(h, b, nil)
		h.Set("sources.bogus", "1")
	}},
	{"a CA file that is missing", "sources.ca_file", func(t *testing.T, h *clitest.Harness, b *egresstest.Broker) {
		lookupBrokerValid(h, b, nil)
		h.Set("sources.ca_file", filepath.Join(t.TempDir(), "missing.pem"))
	}},
}

// ---- nyx ip ----

// A mapped source's request goes to the broker, once, and the sources that are not mapped are
// asked directly in the same run.
func TestBrokerIP_AMappedSourceGoesToTheBrokerAndTheOthersDirect(t *testing.T) {
	t.Parallel()
	const addr = "8.8.4.4"
	w := newIPWorld(t)
	facts := w.seed(addr)
	w.sealProbes([]string{addr})
	b := lookupBrokerFor(t, nil, w.idb.serve)
	lookupBrokerSettings(w.h, b.CAFile, map[string]string{ipHostInternetDB: b.BaseURL("localhost")})

	rec := w.record(addr)
	facts.check(t, rec)
	if got := lookupBrokerPaths(b); !slices.Equal(got, []string{"GET /" + addr}) {
		t.Errorf("the broker received %q, want the one InternetDB request", got)
	}
	if n := w.idb.count(); n != 1 {
		t.Errorf("InternetDB's fake answered %d requests, want only the one the broker passed on", n)
	}
	for _, s := range []*ipSource{w.geo, w.ht, w.iana, w.rdap[clitest.HostARIN]} {
		if s.count() == 0 {
			t.Errorf("%s, which is not mapped, was not asked directly", s.host)
		}
	}
	if c := w.contacted(); len(c) != 0 {
		t.Errorf("connections were made to %v", c)
	}
}

// An RDAP referral is matched by its own host: one to a mapped registry goes to the broker, and
// one from a mapped registry to a registry that is not mapped goes directly.
func TestBrokerIP_AnRDAPReferralIsMatchedByItsOwnHost(t *testing.T) {
	t.Parallel()
	const addr = "8.8.4.4"
	for _, c := range []struct {
		name, mapped, direct string
		path                 string // what the broker receives
	}{
		{"to a mapped registry", clitest.HostAPNIC, clitest.HostARIN, "GET /ip/" + addr},
		{"from a mapped registry", clitest.HostARIN, clitest.HostAPNIC, "GET /registry/ip/" + addr},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newIPWorld(t)
			w.refer(clitest.HostARIN, clitest.HostAPNIC, addr)
			w.netblock(clitest.HostAPNIC, "8.8.4.0", "8.8.4.255", "NET-AP", "Apnic Org")
			b := lookupBrokerFor(t, nil, w.rdap[c.mapped].serve)
			lookupBrokerSettings(w.h, b.CAFile, map[string]string{c.mapped: b.BaseURL("localhost")})

			rec := w.record(addr, "--fields", "rdap_netblock,rdap_org,rdap_registry")
			if rec.str("rdap_org") != "Apnic Org" || rec.str("rdap_registry") != "apnic" || len(rec.failures()) != 0 {
				t.Errorf("record %s", rec.raw)
			}
			if got := lookupBrokerPaths(b); !slices.Equal(got, []string{c.path}) {
				t.Errorf("the broker for %s received %q, want %q", c.mapped, got, c.path)
			}
			if n := w.rdap[c.mapped].count(); n != 1 {
				t.Errorf("%s's fake answered %d requests, want only the one the broker passed on", c.mapped, n)
			}
			if n := w.rdap[c.direct].count(); n != 1 {
				t.Errorf("%s, which is not mapped, was asked directly %d times, want 1", c.direct, n)
			}
		})
	}
}

// An invalid sources setting stops nyx ip before it sends anything: exit 2, INVALID_INPUT naming
// the key, and neither the broker nor any fake or canary is reached.
func TestBrokerIP_AnInvalidSourcesSettingSendsNothing(t *testing.T) {
	t.Parallel()
	for _, c := range lookupBrokerInvalid {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newIPWorld(t)
			w.seed("8.8.4.4")
			w.sealProbes([]string{"8.8.4.4"})
			b := lookupBrokerFor(t, nil, w.idb.serve)
			c.set(t, w.h, b)
			f := w.h.Failed(w.runJSON("8.8.4.4"), 2, true)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, c.key) || !f.HasInput(c.key) {
				t.Errorf("error %+v, want INVALID_INPUT naming %s", f, c.key)
			}
			w.untouched()
			if got := lookupBrokerPaths(b); len(got) != 0 {
				t.Errorf("the broker received %q", got)
			}
		})
	}
}

// nyx ip reads only the network settings from the file: an invalid value of another setting
// doesn't stop it, and the broker is still used.
func TestBrokerIP_AnInvalidUnrelatedSettingDoesNotStopIt(t *testing.T) {
	t.Parallel()
	const addr = "8.8.4.4"
	w := newIPWorld(t)
	facts := w.seed(addr)
	w.sealProbes([]string{addr})
	b := lookupBrokerFor(t, nil, w.idb.serve)
	lookupBrokerSettings(w.h, b.CAFile, map[string]string{ipHostInternetDB: b.BaseURL("localhost")})
	w.h.Set("rate.dns", "fast")
	w.h.Set("concurrency", "abc")

	facts.check(t, w.record(addr))
	if got := lookupBrokerPaths(b); !slices.Equal(got, []string{"GET /" + addr}) {
		t.Errorf("the broker received %q, want the one InternetDB request", got)
	}
}

// An http base URL, even to loopback, is refused while a relay is set, whether the file sets it
// or --socks5 does, and nothing is sent.
func TestBrokerIP_AnHTTPBrokerUnderARelayIsRefused(t *testing.T) {
	t.Parallel()
	for _, viaFlag := range []bool{false, true} {
		name := "egress.socks5"
		if viaFlag {
			name = "--socks5"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newIPWorld(t)
			w.seed("8.8.4.4")
			w.sealProbes([]string{"8.8.4.4"})
			b := egresstest.NewBroker(t, egresstest.BrokerOptions{Plain: true, Handler: w.idb.serve})
			lookupBrokerSettings(w.h, "", map[string]string{ipHostInternetDB: b.BaseURL("127.0.0.1")})
			rig := relayfixture.New(t)
			args := []string{"8.8.4.4"}
			if viaFlag {
				args = append(args, "--socks5", rig.Addr)
			} else {
				w.h.Relay(rig.Addr)
			}
			f := w.h.Failed(w.runJSON(args...), 2, true)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "sources.base_urls") || !f.HasInput("sources.base_urls") {
				t.Errorf("error %+v, want INVALID_INPUT naming sources.base_urls", f)
			}
			if n := rig.Accepts(); n != 0 {
				t.Errorf("the relay was sent %d connections", n)
			}
			if got := lookupBrokerPaths(b); len(got) != 0 {
				t.Errorf("the broker received %q", got)
			}
			w.untouched()
		})
	}
}

// A key that a declared source pattern matches is accepted when some procedure, of the full
// list, declares the pattern, and is not otherwise.
func TestBrokerIP_APatternMatchedKeyNeedsAProcedureThatDeclaresIt(t *testing.T) {
	t.Parallel()
	const key = "s3.eu-west-1.amazonaws.com"
	for _, declared := range []bool{true, false} {
		t.Run(map[bool]string{true: "declared", false: "not declared"}[declared], func(t *testing.T) {
			t.Parallel()
			w := newIPWorld(t)
			facts := w.seed("8.8.4.4")
			w.sealProbes([]string{"8.8.4.4"})
			if declared {
				w.h.Procedures = []run.Procedure{&testkit.Procedure{ProcedureName: "buckets", Kind: run.ThirdParty, Src: []string{"s3.*.amazonaws.com"}}}
			}
			lookupBrokerSettings(w.h, "", map[string]string{key: "https://localhost:8443"})
			if declared {
				facts.check(t, w.record("8.8.4.4"))
				return
			}
			f := w.h.Failed(w.runJSON("8.8.4.4"), 2, true)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "sources.base_urls") || !strings.Contains(f.Message, key) {
				t.Errorf("error %+v, want INVALID_INPUT naming sources.base_urls and %s", f, key)
			}
			w.untouched()
		})
	}
}

// With a broker for every source, the --json result is byte for byte the result of the same run
// routed to the same fakes by the test hook, and names no broker.
func TestBrokerIP_ResultsAreTheSameThroughBrokers(t *testing.T) {
	t.Parallel()
	const addr = "8.8.4.4"
	w := newIPWorld(t)
	w.seed(addr)
	w.sealProbes([]string{addr})
	if code := w.runJSON(addr); code != 0 {
		t.Fatalf("through the hook: exit %d: %s", code, w.h.Stderr.String())
	}
	want := w.h.Stdout.String()
	before := w.httpRequests()

	ca := egresstest.NewCA(t)
	brokers := map[string]*egresstest.Broker{}
	base := map[string]string{}
	for host, s := range lookupBrokerIPSources(w) {
		brokers[host] = lookupBrokerFor(t, ca, s.serve)
		base[host] = brokers[host].BaseURL("localhost")
	}
	lookupBrokerSettings(w.h, ca.WriteFile(t), base)
	if code := w.runJSON(addr); code != 0 {
		t.Fatalf("through the brokers: exit %d: %s", code, w.h.Stderr.String())
	}
	got := w.h.Stdout.String()
	if got != want {
		t.Errorf("the brokers changed the result:\n got %s\nwant %s", got, want)
	}
	sent := 0
	for host, b := range brokers {
		sent += len(b.Requests())
		if strings.Contains(got, lookupBrokerAddr(b)) || strings.Contains(got, "localhost:"+b.Port) {
			t.Errorf("the result names the broker of %s", host)
		}
	}
	if strings.Contains(got, "localhost") {
		t.Errorf("the result names the brokers' hostname: %s", got)
	}
	if n := w.httpRequests() - before; sent == 0 || sent != n {
		t.Errorf("the brokers received %d requests and the fakes %d: every request should have gone through a broker", sent, n)
	}
}

// When the broker refuses the connection, the source's failure names both the source's host and
// the broker's host:port.
func TestBrokerIP_ARefusingBrokerIsNamedInTheFailure(t *testing.T) {
	t.Parallel()
	const addr = "8.8.4.4"
	w := newIPWorld(t)
	w.seed(addr)
	w.sealProbes([]string{addr})
	lookupBrokerSettings(w.h, "", map[string]string{ipHostInternetDB: lookupBrokerRefusing})
	env, _ := w.partial(addr)
	if len(env.Records) != 1 {
		t.Fatalf("records %s", w.h.Stdout.String())
	}
	f := env.Records[0].failureOf("internetdb")
	if !strings.Contains(f.Message, ipHostInternetDB) || !lookupBrokerNamesRefusing.MatchString(f.Message) {
		t.Errorf("failure %+v, want its message to name %s and %s", f, ipHostInternetDB, lookupBrokerRefusingAddr)
	}
	if n := w.idb.count(); n != 0 {
		t.Errorf("InternetDB's fake was asked %d times directly", n)
	}
}

// Under a relay, the relay is sent the broker's address (127.0.0.1 for localhost), never the
// mapped source's, while the sources that are not mapped are sent as before.
func TestBrokerIP_UnderARelayTheRelayIsSentTheBroker(t *testing.T) {
	t.Parallel()
	const addr = "8.8.4.4"
	w := newIPWorld(t)
	w.seed(addr)
	w.sealProbes([]string{addr})
	b := lookupBrokerFor(t, nil, w.idb.serve)
	rig := relayfixture.New(t)
	rig.Behind(w.h, w.dns)
	w.h.Relay(rig.Addr)
	lookupBrokerSettings(w.h, b.CAFile, map[string]string{ipHostInternetDB: b.BaseURL("localhost")})

	relayIP(w, false, addr)
	dests := rig.Dests()
	if !slices.Contains(dests, lookupBrokerAddr(b)) {
		t.Errorf("the relay was asked for %v, not the broker %s", dests, lookupBrokerAddr(b))
	}
	if slices.Contains(dests, rig.Sources[ipHostInternetDB]) {
		t.Errorf("the relay was asked for InternetDB's own address %s", rig.Sources[ipHostInternetDB])
	}
	if !slices.Contains(dests, rig.Sources[ipHostRIPEstat]) {
		t.Errorf("the relay was not asked for RIPEstat, which is not mapped: %v", dests)
	}
	for _, c := range rig.Connects() {
		if c.Host == "localhost" {
			t.Errorf("the relay was sent the hostname localhost for %s", c.Dest())
		}
	}
	rig.OnlyTo(append(rig.SourceAddrs(), rig.DnsAddr, lookupBrokerAddr(b))...)
	if got := lookupBrokerPaths(b); !slices.Equal(got, []string{"GET /" + addr}) {
		t.Errorf("the broker received %q, want the one InternetDB request", got)
	}
	rig.Silent(w.h)
}

// ---- nyx cve ----

// The NVD request goes to the broker, once, with its path and query.
func TestBrokerCVE_TheRequestGoesToTheBroker(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	id := nvd.fixture("primary-over-secondary.json")
	b := lookupBrokerFor(t, nil, nvd.serve)
	lookupBrokerSettings(h, b.CAFile, map[string]string{cve.Host: b.BaseURL("localhost")})
	if code := cveRun(h, true, id); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if got := cveEnvelope(h).ids(); !slices.Equal(got, []string{id}) {
		t.Errorf("records %v", got)
	}
	if got := lookupBrokerPaths(b); !slices.Equal(got, []string{"GET /rest/json/cves/2.0?cveId=" + id}) {
		t.Errorf("the broker received %q, want the one NVD request", got)
	}
	if got := nvd.requests(); !slices.Equal(got, []string{id}) {
		t.Errorf("the NVD's fake answered %v, want only the request the broker passed on", got)
	}
}

// An invalid sources setting is an INVALID_INPUT naming the key, exit 2, and the NVD and the
// broker are sent nothing.
func TestBrokerCVE_AnInvalidSourcesSettingIsInvalidInput(t *testing.T) {
	t.Parallel()
	for _, c := range lookupBrokerInvalid {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t)
			nvd := newNVD(t, h)
			id := nvd.fixture("rejected.json")
			b := lookupBrokerFor(t, nil, nvd.serve)
			c.set(t, h, b)
			f := h.Failed(cveRun(h, true, id), 2, true)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, c.key) || !f.HasInput(c.key) {
				t.Errorf("error %+v, want INVALID_INPUT naming %s", f, c.key)
			}
			if got := nvd.requests(); len(got) != 0 {
				t.Errorf("the NVD saw %v", got)
			}
			h.Untouched()
			if got := lookupBrokerPaths(b); len(got) != 0 {
				t.Errorf("the broker received %q", got)
			}
		})
	}
}

// An http base URL, even to loopback, is refused while a relay is set, whether the file sets it
// or --socks5 does, and nothing is sent.
func TestBrokerCVE_AnHTTPBrokerUnderARelayIsRefused(t *testing.T) {
	t.Parallel()
	for _, viaFlag := range []bool{false, true} {
		name := "egress.socks5"
		if viaFlag {
			name = "--socks5"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t)
			nvd := newNVD(t, h)
			id := nvd.fixture("rejected.json")
			b := egresstest.NewBroker(t, egresstest.BrokerOptions{Plain: true, Handler: nvd.serve})
			lookupBrokerSettings(h, "", map[string]string{cve.Host: b.BaseURL("127.0.0.1")})
			rig := relayfixture.New(t)
			args := []string{id}
			if viaFlag {
				args = append(args, "--socks5", rig.Addr)
			} else {
				h.Relay(rig.Addr)
			}
			f := h.Failed(cveRun(h, true, args...), 2, true)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "sources.base_urls") || !f.HasInput("sources.base_urls") {
				t.Errorf("error %+v, want INVALID_INPUT naming sources.base_urls", f)
			}
			if n := rig.Accepts(); n != 0 {
				t.Errorf("the relay was sent %d connections", n)
			}
			if got := lookupBrokerPaths(b); len(got) != 0 {
				t.Errorf("the broker received %q", got)
			}
			if got := nvd.requests(); len(got) != 0 {
				t.Errorf("the NVD saw %v", got)
			}
		})
	}
}

// A key that a declared source pattern matches is accepted when some procedure, of the full
// list, declares the pattern, and is not otherwise.
func TestBrokerCVE_APatternMatchedKeyNeedsAProcedureThatDeclaresIt(t *testing.T) {
	t.Parallel()
	const key = "s3.eu-west-1.amazonaws.com"
	for _, declared := range []bool{true, false} {
		t.Run(map[bool]string{true: "declared", false: "not declared"}[declared], func(t *testing.T) {
			t.Parallel()
			var procs []run.Procedure
			if declared {
				procs = []run.Procedure{&testkit.Procedure{ProcedureName: "buckets", Kind: run.ThirdParty, Src: []string{"s3.*.amazonaws.com"}}}
			}
			h := clitest.New(t, procs...)
			nvd := newNVD(t, h)
			id := nvd.fixture("rejected.json")
			lookupBrokerSettings(h, "", map[string]string{key: "https://localhost:8443"})
			if declared {
				if code := cveRun(h, true, id); code != 0 {
					t.Errorf("exit %d: %s", code, h.Stderr.String())
				}
				return
			}
			f := h.Failed(cveRun(h, true, id), 2, true)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "sources.base_urls") || !strings.Contains(f.Message, key) {
				t.Errorf("error %+v, want INVALID_INPUT naming sources.base_urls and %s", f, key)
			}
			if got := nvd.requests(); len(got) != 0 {
				t.Errorf("the NVD saw %v", got)
			}
		})
	}
}

// With a broker for the NVD, the --json result is byte for byte the result of the same run routed
// to the same fake by the test hook, and names no broker.
func TestBrokerCVE_ResultsAreTheSameThroughABroker(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	ids := []string{nvd.fixture("primary-over-secondary.json"), nvd.fixture("rejected.json"), "CVE-2024-0001"}
	args := append(slices.Clone(ids), "--fields", "all")
	if code := cveRun(h, true, args...); code != 7 && code != 0 {
		t.Fatalf("through the hook: exit %d: %s", code, h.Stderr.String())
	}
	want := h.Stdout.String()
	before := len(nvd.requests())

	b := lookupBrokerFor(t, nil, nvd.serve)
	lookupBrokerSettings(h, b.CAFile, map[string]string{cve.Host: b.BaseURL("localhost")})
	if code := cveRun(h, true, args...); code != 7 && code != 0 {
		t.Fatalf("through the broker: exit %d: %s", code, h.Stderr.String())
	}
	got := h.Stdout.String()
	if got != want {
		t.Errorf("the broker changed the result:\n got %s\nwant %s", got, want)
	}
	if strings.Contains(got, "localhost") || strings.Contains(got, lookupBrokerAddr(b)) {
		t.Errorf("the result names the broker: %s", got)
	}
	if sent, n := len(b.Requests()), len(nvd.requests())-before; sent == 0 || sent != n {
		t.Errorf("the broker received %d requests and the NVD's fake %d: every request should have gone through the broker", sent, n)
	}
}

// When the broker refuses the connection, the error names both the NVD's host and the broker's
// host:port.
func TestBrokerCVE_ARefusingBrokerIsNamedInTheError(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	id := nvd.fixture("rejected.json")
	lookupBrokerSettings(h, "", map[string]string{cve.Host: lookupBrokerRefusing})
	f := h.Failed(cveRun(h, true, id), clierr.ExitCode(clierr.NetworkError), true)
	if f.Code != "NETWORK_ERROR" || !strings.Contains(f.Message, cve.Host) || !lookupBrokerNamesRefusing.MatchString(f.Message) {
		t.Errorf("error %+v, want a NETWORK_ERROR naming %s and %s", f, cve.Host, lookupBrokerRefusingAddr)
	}
	if got := nvd.requests(); len(got) != 0 {
		t.Errorf("the NVD's fake was asked directly: %v", got)
	}
}

// Under a relay, the relay is sent the broker's address (127.0.0.1 for localhost), never the
// NVD's.
func TestBrokerCVE_UnderARelayTheRelayIsSentTheBroker(t *testing.T) {
	t.Parallel()
	const id = "CVE-2021-44228"
	h, nvd, rig := cveRelayWorld(t, id)
	b := lookupBrokerFor(t, nil, nvd.serve)
	lookupBrokerSettings(h, b.CAFile, map[string]string{cve.Host: b.BaseURL("localhost")})
	if code := cveRun(h, true, id); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	dests := rig.Dests()
	if !slices.Contains(dests, lookupBrokerAddr(b)) {
		t.Errorf("the relay was asked for %v, not the broker %s", dests, lookupBrokerAddr(b))
	}
	for _, c := range rig.Connects() {
		if c.Host == "localhost" {
			t.Errorf("the relay was sent the hostname localhost for %s", c.Dest())
		}
	}
	rig.OnlyTo(lookupBrokerAddr(b))
	if got := lookupBrokerPaths(b); !slices.Equal(got, []string{"GET /rest/json/cves/2.0?cveId=" + id}) {
		t.Errorf("the broker received %q, want the one NVD request", got)
	}
	rig.Silent(h)
}

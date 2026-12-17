package recon_test

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// One call answers every kind of item, reports an unparseable one on its own and exits 7.
func TestScopeQuery_AnswersEachKindOfItem(t *testing.T) {
	t.Parallel()
	h := newScopeQWorld(t)
	items := []string{"www.a.com", scopeQWWWAddr, "https://www.a.com:8443/login", "https://www.a.com:8444/",
		"198.51.100.0/25", "198.51.100.0/23", "8.8.8.0/24", "203.0.113.0/26", "AS64500", "AS64501", "AS64999"}
	orgs := []string{"ACME Networks", scopeQCandOrg, "Globex"}
	const bad = "bad_name.a.com"
	args := append([]string{"-e", scopeQEng}, items...)
	args = append(args, bad)
	for _, o := range orgs {
		args = append(args, "--org", o)
	}

	code := scopeQRun(h, true, args...)
	if code != 7 {
		t.Fatalf("exit %d, want 7 (PARTIAL)\nstdout %q\nstderr %q", code, h.Stdout.String(), h.Stderr.String())
	}
	if f := h.TheError(true); f.Code != "PARTIAL" {
		t.Errorf("stderr error %+v, want PARTIAL", f)
	}
	env := scopeQEnvelope(t, h)
	scopeQCheckMeta(t, env, len(items)+len(orgs), scopeQSettingsRec)
	scopeQCheckBadItem(t, env, bad)

	scopeQCheckHostAndAddress(t, env)
	scopeQCheckURLs(t, env)
	scopeQCheckNetblocks(t, env)
	scopeQCheckASNsAndOrgs(t, env)
	if h.Network() != 0 {
		t.Errorf("the scope check made %d network requests", h.Network())
	}

	// Text: the answers on stdout, the partial failure on stderr.
	code = scopeQRun(h, false, args...)
	if code != 7 {
		t.Fatalf("text: exit %d, want 7\nstdout %q\nstderr %q", code, h.Stdout.String(), h.Stderr.String())
	}
	if f := h.TheError(false); f.Code != "PARTIAL" {
		t.Errorf("text: stderr error %+v, want PARTIAL", f)
	}
	for _, item := range append(slices.Clone(items), orgs...) {
		if !strings.Contains(h.Stdout.String(), item) {
			t.Errorf("text: stdout does not answer %s:\n%s", item, h.Stdout.String())
		}
	}
	if !strings.Contains(h.Stdout.String()+h.Stderr.String(), bad) {
		t.Errorf("text: the unparseable item is not reported:\nstdout %s\nstderr %s", h.Stdout.String(), h.Stderr.String())
	}
}

// scopeQCheckHostAndAddress checks the answers for an in-scope hostname and its address.
func scopeQCheckHostAndAddress(t *testing.T, env scopeQEnv) {
	t.Helper()
	www := scopeQEntry(t, env, "www.a.com")
	if scopeQStr(www, scopeQType) != scopeQTypeHostname || www[scopeQRecorded] != true || scopeQStr(www, scopeQClass) != scopeQInScopeClass {
		t.Errorf("www.a.com: %v, want a recorded in-scope hostname", www)
	}
	if !strings.Contains(scopeQStr(www, scopeQReason), "a.com") {
		t.Errorf("www.a.com: reason %q does not name its root", scopeQStr(www, scopeQReason))
	}
	if scopeQDNS(www) != true {
		t.Errorf("www.a.com: dns = %v, want true", scopeQDNS(www))
	}
	scopeQWantAllowed(t, "www.a.com http", scopeQHTTP(www))
	if got := scopeQStrings(scopeQHTTP(www), scopeQAddresses); !slices.Equal(got, []string{scopeQWWWAddr}) {
		t.Errorf("www.a.com: http would dial %v, want %s", got, scopeQWWWAddr)
	}
	scopeQWantAllowed(t, "www.a.com ports on "+scopeQWWWAddr, scopeQPort(t, www, scopeQWWWAddr))
	if tp := scopeQObj(www, scopeQVerdict)["third_party"]; tp != nil {
		t.Errorf("www.a.com is contacted as a target, not as a third party: third_party = %v", tp)
	}

	addr := scopeQEntry(t, env, scopeQWWWAddr)
	if scopeQStr(addr, scopeQType) != scopeQTypeAddress || addr[scopeQRecorded] != true || scopeQStr(addr, scopeQClass) != scopeQInScopeClass {
		t.Errorf("%s: %v, want a recorded in-scope address", scopeQWWWAddr, addr)
	}
	if r := scopeQStr(addr, scopeQReason); !strings.Contains(r, scopeQNetblock) || !strings.Contains(r, "AS64500") {
		t.Errorf("%s: reason %q does not name its netblock %s and the ASN AS64500 it came from", scopeQWWWAddr, r, scopeQNetblock)
	}
	if scopeQDNS(addr) != nil {
		t.Errorf("%s: dns = %v, want none for an address", scopeQWWWAddr, scopeQDNS(addr))
	}
	scopeQWantAllowed(t, scopeQWWWAddr+" http", scopeQHTTP(addr))
	scopeQWantAllowed(t, scopeQWWWAddr+" ports", scopeQPort(t, addr, scopeQWWWAddr))

}

// scopeQCheckURLs checks that a URL gets its host's answer, and whether nyx would request its scheme
// and port.
func scopeQCheckURLs(t *testing.T, env scopeQEnv) {
	t.Helper()
	// A URL: its host's answer, and whether nyx would request its scheme and port. The run
	// checked ports 22, 443 and 8443.
	u := scopeQEntry(t, env, "https://www.a.com:8443/login")
	if scopeQStr(u, scopeQType) != scopeQTypeURL || scopeQStr(u, scopeQClass) != scopeQInScopeClass {
		t.Errorf("https://www.a.com:8443/login: %v, want a URL on an in-scope host", u)
	}
	scopeQWantAllowed(t, "https://www.a.com:8443/login http", scopeQHTTP(u))
	scopeQWantRefused(t, "https://www.a.com:8444/ http", scopeQHTTP(scopeQEntry(t, env, "https://www.a.com:8444/")), "port-not-requested")

}

// scopeQCheckNetblocks checks netblocks wholly, partly and outside scope, naming the parts.
func scopeQCheckNetblocks(t *testing.T, env scopeQEnv) {
	t.Helper()
	// Netblocks: wholly, partly and outside scope, naming the parts.
	for _, c := range []struct {
		item, class                string
		inScope, excluded, outside []string
		candidate                  any
	}{
		{"198.51.100.0/25", scopeQInScopeClass, []string{"198.51.100.0/25"}, nil, nil, nil},
		{"198.51.100.0/23", scopeQPartlyClass, []string{"198.51.100.0/25", "198.51.100.128/26"}, []string{scopeQExclInBlock},
			[]string{"198.51.101.0/24"}, nil},
		{"8.8.8.0/24", scopeQOutsideClass, nil, nil, []string{"8.8.8.0/24"}, nil},
		// Outside scope, inside a candidate netblock.
		{"203.0.113.0/26", scopeQOutsideClass, nil, nil, []string{"203.0.113.0/26"}, scopeQCandBlock},
	} {
		e := scopeQEntry(t, env, c.item)
		if scopeQStr(e, scopeQType) != scopeQTypeNetblock || scopeQStr(e, scopeQClass) != c.class {
			t.Errorf("%s: type %v class %v, want netblock %s", c.item, e[scopeQType], e[scopeQClass], c.class)
		}
		parts := scopeQObj(e, scopeQParts)
		for _, p := range []struct {
			key  string
			want []string
		}{{scopeQInScope, c.inScope}, {scopeQExcluded, c.excluded}, {scopeQOutside, c.outside}} {
			if got := scopeQStrings(parts, p.key); !scopeQCovers(got, p.want) {
				t.Errorf("%s: %s parts %v, want those covering %v", c.item, p.key, got, p.want)
			}
		}
		if e[scopeQCandidate] != c.candidate {
			t.Errorf("%s: candidate = %v, want %v", c.item, e[scopeQCandidate], c.candidate)
		}
	}

}

// scopeQCheckASNsAndOrgs checks that ASNs and organisations are inputs, candidates or neither.
func scopeQCheckASNsAndOrgs(t *testing.T, env scopeQEnv) {
	t.Helper()
	// ASNs and organisations: input, candidate or neither, matched as nyx matches them.
	for item, want := range map[string][2]string{
		"AS64500": {scopeQTypeASN, scopeQInputClass}, "AS64501": {scopeQTypeASN, scopeQCandClass}, "AS64999": {scopeQTypeASN, scopeQNeitherClass},
		// The input "Acme Corp" matches by its meaningful words.
		"ACME Networks": {scopeQTypeOrg, scopeQInputClass}, scopeQCandOrg: {scopeQTypeOrg, scopeQCandClass}, "Globex": {scopeQTypeOrg, scopeQNeitherClass},
	} {
		e := scopeQEntry(t, env, item)
		if scopeQStr(e, scopeQType) != want[0] || scopeQStr(e, scopeQClass) != want[1] {
			t.Errorf("%s: type %v class %v, want %s %s", item, e[scopeQType], e[scopeQClass], want[0], want[1])
		}
	}
}

// scopeQCheckMeta checks the envelope's meta after a run that recorded its times and settings.
func scopeQCheckMeta(t *testing.T, env scopeQEnv, answered int, settings string) {
	t.Helper()
	if env.Meta["engagement"] != scopeQEng {
		t.Errorf("meta.engagement = %v, want %s", env.Meta["engagement"], scopeQEng)
	}
	if env.Meta["settings"] != settings {
		t.Errorf("meta.settings = %v, want %s", env.Meta["settings"], settings)
	}
	r := scopeQObj(env.Meta, "run")
	if scopeQStr(r, "status") != scopeQStatusCompleted || !strings.Contains(scopeQStr(r, "started"), "2026-11-01") ||
		!strings.Contains(scopeQStr(r, "ended"), "2026-11-01") {
		t.Errorf("meta.run = %v, want the completed run of 2026-11-01 with its start and end", env.Meta["run"])
	}
	if _, ok := env.Meta["recorded_through"]; !ok {
		t.Errorf("meta has no recorded_through: %v", env.Meta)
	}
	if len(env.Data) != answered || env.Meta["count"] != float64(answered) {
		t.Errorf("%d entries, meta.count %v, want %d answered items", len(env.Data), env.Meta["count"], answered)
	}
}

// scopeQCheckBadItem checks that the unparseable item has its own error, and no answer.
func scopeQCheckBadItem(t *testing.T, env scopeQEnv, bad string) {
	t.Helper()
	errs, _ := env.Meta["errors"].([]any)
	if len(errs) != 1 {
		t.Fatalf("meta.errors = %v, want one error for %s", env.Meta["errors"], bad)
	}
	e, _ := errs[0].(map[string]any)
	raw, _ := json.Marshal(e)
	if e["code"] != "INVALID_INPUT" || !strings.Contains(string(raw), bad) {
		t.Errorf("meta.errors[0] = %s, want INVALID_INPUT naming %s", raw, bad)
	}
	for _, d := range env.Data {
		if d[scopeQItem] == bad {
			t.Errorf("the unparseable item is answered: %v", d)
		}
	}
}

// With only unparseable items, nothing is answered and the call exits 2.
func TestScopeQuery_OnlyUnparseableItems(t *testing.T) {
	t.Parallel()
	h := newScopeQWorld(t)
	for _, jsonMode := range []bool{false, true} {
		f := h.Failed(scopeQRun(h, jsonMode, "-e", scopeQEng, "bad_name.a.com", "AS99999999999"), 2, jsonMode)
		if f.Code != "INVALID_INPUT" {
			t.Errorf("json=%v: %+v, want INVALID_INPUT", jsonMode, f)
		}
		for _, item := range []string{"bad_name.a.com", "AS99999999999"} {
			if !strings.Contains(h.Stderr.String(), item) {
				t.Errorf("json=%v: the error does not name %s: %s", jsonMode, item, h.Stderr.String())
			}
		}
	}
}

// A name in scope as a hostname (by its address) and a candidate as a root gets both roles.
func TestScopeQuery_ItemWithTwoRoles(t *testing.T) {
	t.Parallel()
	h := newScopeQWorld(t)
	if code := scopeQRun(h, true, "-e", scopeQEng, "b.org"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if h.Stderr.Len() != 0 {
		t.Errorf("stderr is not empty: %s", h.Stderr.String())
	}
	e := scopeQEntry(t, scopeQEnvelope(t, h), "b.org")
	if scopeQStr(e, scopeQClass) != scopeQInScopeClass {
		t.Errorf("b.org: class %v, want in scope", e[scopeQClass])
	}
	if roles := scopeQRolesOf(e); roles["hostname"] != scopeQInScopeClass || roles["root"] != scopeQCandClass {
		t.Errorf("b.org: roles %v, want an in-scope hostname and a candidate root", e[scopeQRoles])
	}
	if r := scopeQRoleReason(e, "hostname"); !strings.Contains(r, scopeQByAddrIn) || !strings.Contains(r, scopeQNetblock) {
		t.Errorf("b.org: hostname reason %q does not name the in-scope address and netblock that brought it in", r)
	}
	if scopeQDNS(e) != true {
		t.Errorf("b.org: dns = %v, want true", scopeQDNS(e))
	}
	// A name in scope by address is contacted only inside its netblock.
	scopeQWantAllowed(t, "b.org http", scopeQHTTP(e))
	if got := scopeQStrings(scopeQHTTP(e), scopeQAddresses); !slices.Equal(got, []string{scopeQByAddrIn}) {
		t.Errorf("b.org: http would dial %v, want only %s", got, scopeQByAddrIn)
	}
	scopeQWantAllowed(t, "b.org ports on "+scopeQByAddrIn, scopeQPort(t, e, scopeQByAddrIn))
	scopeQWantRefused(t, "b.org ports on "+scopeQDedicated, scopeQPort(t, e, scopeQDedicated), "outside-netblock")
}

// Recorded hostnames and addresses: the D5 port refusals, and the class refusals.
func TestScopeQuery_RecordedRefusals(t *testing.T) {
	t.Parallel()
	h := newScopeQWorld(t)
	if code := scopeQRun(h, true, "-e", scopeQEng, "app.a.com", "cdn.a.com", "admin.a.com", "evil.example", scopeQAzureAddr, scopeQCDNAddr); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	env := scopeQEnvelope(t, h)

	app := scopeQEntry(t, env, "app.a.com")
	if scopeQStr(app, scopeQClass) != scopeQInScopeClass {
		t.Errorf("app.a.com: class %v, want in scope", app[scopeQClass])
	}
	scopeQWantAllowed(t, "app.a.com http", scopeQHTTP(app))
	scopeQWantRefused(t, "app.a.com ports on an Azure address", scopeQPort(t, app, scopeQAzureAddr), "cloud-not-dedicated")
	scopeQWantAllowed(t, "cdn.a.com http", scopeQHTTP(scopeQEntry(t, env, "cdn.a.com")))
	scopeQWantRefused(t, "cdn.a.com ports on a CDN address", scopeQPort(t, scopeQEntry(t, env, "cdn.a.com"), scopeQCDNAddr), "shared-infrastructure")

	admin := scopeQEntry(t, env, "admin.a.com")
	if scopeQStr(admin, scopeQClass) != scopeQExclClass || !strings.Contains(scopeQStr(admin, scopeQReason), "admin.a.com") {
		t.Errorf("admin.a.com: class %v reason %v, want excluded naming the exclusion", admin[scopeQClass], admin[scopeQReason])
	}
	if scopeQDNS(admin) != true {
		t.Errorf("admin.a.com: dns = %v, want true: an excluded name is resolved", scopeQDNS(admin))
	}
	scopeQWantRefused(t, "admin.a.com http", scopeQHTTP(admin), "excluded")
	scopeQNoPortAllowed(t, "admin.a.com", admin)

	evil := scopeQEntry(t, env, "evil.example")
	if scopeQStr(evil, scopeQClass) != scopeQCandClass {
		t.Errorf("evil.example: class %v, want candidate", evil[scopeQClass])
	}
	scopeQWantRefused(t, "evil.example http", scopeQHTTP(evil), "candidate")
	scopeQNoPortAllowed(t, "evil.example", evil)

	az := scopeQEntry(t, env, scopeQAzureAddr)
	if c := scopeQStr(az, scopeQClass); c != scopeQOutsideClass || az[scopeQRecorded] != true {
		t.Errorf("%s: class %q recorded %v, want a recorded address outside scope", scopeQAzureAddr, c, az[scopeQRecorded])
	}
	scopeQWantRefused(t, scopeQAzureAddr+" http", scopeQHTTP(az), "outside-scope")
	scopeQWantRefused(t, scopeQAzureAddr+" ports", scopeQPort(t, az, scopeQAzureAddr), "cloud-not-dedicated")
	scopeQWantRefused(t, scopeQCDNAddr+" ports", scopeQPort(t, scopeQEntry(t, env, scopeQCDNAddr), scopeQCDNAddr), "shared-infrastructure")
}

// An in-scope alias of an RDS endpoint makes its address on Amazon's ASN port-checkable, which
// its owner alone would not, and the verdict names the alias in JSON and in text.
func TestScopeQuery_DedicatedAlias(t *testing.T) {
	t.Parallel()
	h := newScopeQWorld(t)
	if code := scopeQRun(h, true, "-e", scopeQEng, "db.a.com", scopeQRDSAddr); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	env := scopeQEnvelope(t, h)
	note := "taken as dedicated, because db.a.com is an alias of aws RDS endpoint " + scopeQRDSEndpoint
	for _, item := range []string{"db.a.com", scopeQRDSAddr} {
		d := scopeQPort(t, scopeQEntry(t, env, item), scopeQRDSAddr)
		scopeQWantAllowed(t, item+" ports", d)
		if got := scopeQStr(d, "note"); got != note {
			t.Errorf("%s ports: note %q, want %q", item, got, note)
		}
	}

	h.Stdout.Reset()
	if code := scopeQRun(h, false, "-e", scopeQEng, "db.a.com"); code != 0 {
		t.Fatalf("text exit %d: %s", code, h.Stderr.String())
	}
	if want := "ports on " + scopeQRDSAddr + ": allowed (" + note + ")"; !strings.Contains(h.Stdout.String(), want) {
		t.Errorf("text output lacks %q:\n%s", want, h.Stdout.String())
	}
}

// Items nyx has no record of are answered from the inputs: a name under a root is DNS only, any
// other name is not contacted, and an address outside the netblock names the rule that refuses it.
func TestScopeQuery_UnrecordedItems(t *testing.T) {
	t.Parallel()
	h := newScopeQWorld(t)
	items := []string{"new.a.com", "other.example", "secret.a.com", scopeQPagesAddr, scopeQUnknownAddr, scopeQExclAddr, scopeQDedicatedNew}
	if code := scopeQRun(h, true, append([]string{"-e", scopeQEng}, items...)...); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	env := scopeQEnvelope(t, h)
	for _, item := range items {
		if e := scopeQEntry(t, env, item); e[scopeQRecorded] != false {
			t.Errorf("%s: recorded = %v, want false", item, e[scopeQRecorded])
		}
	}

	for _, c := range []struct {
		name, class string
		dns         bool
	}{
		{"new.a.com", scopeQInScopeClass, true}, // DNS only until a run resolves it
		{"other.example", scopeQOutsideClass, false},
		{"secret.a.com", scopeQExclClass, false},
	} {
		e := scopeQEntry(t, env, c.name)
		if scopeQStr(e, scopeQClass) != c.class || scopeQDNS(e) != c.dns {
			t.Errorf("%s: class %v dns %v, want %s and dns %v", c.name, e[scopeQClass], scopeQDNS(e), c.class, c.dns)
		}
		if scopeQAllowedOf(scopeQHTTP(e)) {
			t.Errorf("%s: http is allowed: %v", c.name, scopeQHTTP(e))
		}
		scopeQNoPortAllowed(t, c.name, e)
	}

	for addr, rule := range map[string]string{
		scopeQPagesAddr:    "shared-infrastructure",
		scopeQUnknownAddr:  "unknown-owner",
		scopeQExclAddr:     "excluded",
		scopeQDedicatedNew: "outside-scope",
	} {
		e := scopeQEntry(t, env, addr)
		scopeQWantRefused(t, addr+" ports", scopeQPort(t, e, addr), rule)
		if scopeQAllowedOf(scopeQHTTP(e)) {
			t.Errorf("%s: http is allowed: %v", addr, scopeQHTTP(e))
		}
	}
	if e := scopeQEntry(t, env, scopeQExclAddr); scopeQStr(e, scopeQClass) != scopeQExclClass || !strings.Contains(scopeQStr(e, scopeQReason), scopeQExclCIDR) {
		t.Errorf("%s: class %v reason %v, want excluded by %s", scopeQExclAddr, e[scopeQClass], e[scopeQReason], scopeQExclCIDR)
	}

	if code := scopeQRun(h, false, append([]string{"-e", scopeQEng}, items...)...); code != 0 {
		t.Fatalf("text: exit %d: %s", code, h.Stderr.String())
	}
	if !strings.Contains(h.Stdout.String(), "not recorded") {
		t.Errorf("text: unrecorded items are not reported as not recorded:\n%s", h.Stdout.String())
	}
}

// An engagement with no recorded run settings is answered from the current settings, labelled
// as such: the config file, or the one --config names.
func TestScopeQuery_NoRecordedSettings(t *testing.T) {
	t.Parallel()
	h := newScopeQWorld(t)
	scopeQForgetRunInfo(t, h)
	query := func(extra ...string) map[string]any {
		t.Helper()
		if code := scopeQRun(h, true, append([]string{"-e", scopeQEng, "www.a.com"}, extra...)...); code != 0 {
			t.Fatalf("%v: exit %d: %s", extra, code, h.Stderr.String())
		}
		env := scopeQEnvelope(t, h)
		if env.Meta["settings"] != scopeQSettingsCur {
			t.Errorf("%v: meta.settings = %v, want %s", extra, env.Meta["settings"], scopeQSettingsCur)
		}
		if r := scopeQObj(env.Meta, "run"); scopeQStr(r, "status") != scopeQStatusUnknown {
			t.Errorf("%v: meta.run = %v, want status unknown", extra, env.Meta["run"])
		}
		if s, _ := env.Meta["recorded_through"].(string); !strings.Contains(s, "2026-11-01") {
			t.Errorf("%v: meta.recorded_through = %v, want the latest last_seen, 2026-11-01", extra, env.Meta["recorded_through"])
		}
		return scopeQEntry(t, env, "www.a.com")
	}

	scopeQWantAllowed(t, "with no skip set, ports", scopeQPort(t, query(), scopeQWWWAddr))

	h.Set("skip", []string{"ports"})
	www := query()
	scopeQWantRefused(t, "with skip: [ports] in the config file, ports", scopeQPort(t, www, scopeQWWWAddr), "skipped-by-settings")
	scopeQWantAllowed(t, "with skip: [ports] in the config file, http", scopeQHTTP(www))
	h.Set("skip", nil)

	other := clitest.WriteFile(t, t.TempDir(), "other.yaml", "skip:\n  - ports\n")
	scopeQWantRefused(t, "with skip: [ports] in --config, ports", scopeQPort(t, query("--config", other), scopeQWWWAddr), "skipped-by-settings")

	if code := scopeQRun(h, false, "-e", scopeQEng, "www.a.com"); code != 0 {
		t.Fatalf("text: exit %d: %s", code, h.Stderr.String())
	}
	if !strings.Contains(h.Stdout.String()+h.Stderr.String(), "current") {
		t.Errorf("text: the answer does not say it uses the current settings:\nstdout %s\nstderr %s", h.Stdout.String(), h.Stderr.String())
	}
}

// The last run's recorded settings decide the verdict, not the current ones.
func TestScopeQuery_RecordedSettings(t *testing.T) {
	t.Parallel()
	h := newScopeQWorld(t)
	query := func(what string) map[string]any {
		t.Helper()
		if code := scopeQRun(h, true, "-e", scopeQEng, "www.a.com"); code != 0 {
			t.Fatalf("%s: exit %d: %s", what, code, h.Stderr.String())
		}
		env := scopeQEnvelope(t, h)
		if env.Meta["settings"] != scopeQSettingsRec {
			t.Errorf("%s: meta.settings = %v, want %s", what, env.Meta["settings"], scopeQSettingsRec)
		}
		return scopeQEntry(t, env, "www.a.com")
	}

	h.Set("skip", []string{"ports"})
	scopeQWantAllowed(t, "a run that checked ports, then skip set in the config, ports", scopeQPort(t, query("config skip"), scopeQWWWAddr))
	h.Set("skip", nil)

	if code := h.Recon("-e", scopeQEng, "--passive", "--skip", "ports"); code != 0 {
		t.Fatalf("run with --skip ports: exit %d: %s", code, h.Stderr.String())
	}
	www := query("after --skip ports")
	scopeQWantRefused(t, "after a run with --skip ports, ports", scopeQPort(t, www, scopeQWWWAddr), "skipped-by-settings")
	scopeQWantAllowed(t, "after a run with --skip ports, http", scopeQHTTP(www))
}

// An unknown engagement exits 3 with export's error and hint, in text and as one JSON line, and
// stdout stays empty; so does a .nyx directory with no state database.
func TestScopeQuery_UnknownEngagement(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	check := func(what string) {
		t.Helper()
		for _, jsonMode := range []bool{false, true} {
			args := []string{"-e", "nope"}
			if jsonMode {
				args = append(args, "--json")
			}
			want := h.Failed(h.ExportExec(args...), 3, jsonMode)
			got := h.Failed(scopeQRun(h, jsonMode, "-e", "nope", "www.a.com"), 3, jsonMode)
			if got.Code != "NOT_FOUND" || got.Message != want.Message || got.Hint != want.Hint || want.Hint == "" {
				t.Errorf("%s json=%v: %+v, want export's %+v", what, jsonMode, got, want)
			}
			if jsonMode && !slices.Equal(got.InputOf("engagement"), []string{"nope"}) {
				t.Errorf("%s: input %v", what, got.Input)
			}
		}
	}
	check("no engagements")
	h.Untouched()
	makeEngagements(t, h.OutputDir, "other")
	check("another engagement")

	if err := os.MkdirAll(filepath.Join(h.OutputDir, "hollow", ".nyx"), 0o755); err != nil {
		t.Fatal(err)
	}
	before := clitest.SnapshotDir(t, h.OutputDir)
	for _, jsonMode := range []bool{false, true} {
		h.Failed(scopeQRun(h, jsonMode, "-e", "hollow", "www.a.com"), 3, jsonMode)
	}
	if after := clitest.SnapshotDir(t, h.OutputDir); !maps.Equal(before, after) {
		t.Errorf("the scope check changed the directory: %v -> %v", slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
	}
}

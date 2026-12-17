package recon_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// The JSON names of `nyx recon scope --json` that the spec does not give. The spec names the
// envelope (data, meta), meta's keys (engagement, run with started, ended and status,
// recorded_through, settings, count, errors), the verdict's fields (dns, http, ports,
// third_party) and the rule codes. Everything here is this test's choice, kept in one place so
// that it can be renamed to match the implementation. Shape of one data entry:
//
//	{"item": "<as given>", "type": "hostname|address|url|netblock|asn|organisation",
//	 "recorded": bool, "class": "<the item's own class>", "reason": "...",
//	 "roles": [{"role": "hostname|root|...", "class": "...", "reason": "..."}],
//	 "verdict": {"dns": bool, "http": {"allowed": bool, "rule": "<code>", "addresses": [...]},
//	             "ports": [{"address": "...", "allowed": bool, "rule": "<code>"}], "third_party": ...},
//	 "parts": {"in_scope": [...], "excluded": [...], "outside": [...]}, "candidate": "<netblock>"|null}
const (
	scopeQItem      = "item"
	scopeQType      = "type"
	scopeQRecorded  = "recorded"
	scopeQClass     = "class"
	scopeQReason    = "reason"
	scopeQRoles     = "roles"
	scopeQRole      = "role"
	scopeQVerdict   = "verdict"
	scopeQAllowed   = "allowed"
	scopeQRule      = "rule"
	scopeQAddress   = "address"
	scopeQAddresses = "addresses"
	scopeQParts     = "parts"
	scopeQInScope   = "in_scope"
	scopeQExcluded  = "excluded"
	scopeQOutside   = "outside"
	scopeQCandidate = "candidate"

	// Values of type.
	scopeQTypeHostname = "hostname"
	scopeQTypeAddress  = "address"
	scopeQTypeURL      = "url"
	scopeQTypeNetblock = "netblock"
	scopeQTypeASN      = "asn"
	scopeQTypeOrg      = "organisation"

	// Values of class. In scope, candidate and excluded are export's scope values.
	scopeQInScopeClass = "in-scope"
	scopeQCandClass    = "candidate"
	scopeQExclClass    = "excluded"
	scopeQOutsideClass = "outside-scope"   // a hostname, address or netblock outside scope
	scopeQPartlyClass  = "partly-in-scope" // a netblock partly in scope
	scopeQInputClass   = "input"           // an ASN or organisation that is an input
	scopeQNeitherClass = "neither"         // an ASN or organisation neither input nor candidate

	// Values of meta.run.status and meta.settings.
	scopeQStatusCompleted = "completed"
	scopeQStatusUnknown   = "unknown"
	scopeQSettingsRec     = "recorded"
	scopeQSettingsCur     = "current"
)

// The addresses and names of scopeQWorld. The world's addresses outside its netblock are public,
// so no answer depends on the harness treating the documentation ranges as public.
const (
	scopeQEng          = "a.com"
	scopeQNetblock     = "198.51.100.0/24" // the in-scope netblock, from the input ASN
	scopeQExclInBlock  = "198.51.100.192/26"
	scopeQExclCIDR     = "81.2.70.0/24" // an excluded netblock outside scope
	scopeQWWWAddr      = "198.51.100.5" // www.a.com's address
	scopeQByAddrIn     = "198.51.100.20"
	scopeQAzureAddr    = "20.0.0.1"       // app.a.com's address: an Azure ASN
	scopeQCDNAddr      = "104.16.0.5"     // cdn.a.com's address: a CDN's ASN
	scopeQRDSAddr      = "52.95.0.10"     // db.a.com's address: Amazon's ASN, through an RDS endpoint
	scopeQRDSEndpoint  = "acme.c1abc.ap-southeast-2.rds.amazonaws.com"
	scopeQDedicated    = "64.225.1.77"    // b.org's address outside the netblock, in a dedicated provider range
	scopeQDedicatedNew = "64.225.9.9"     // unrecorded, in the same dedicated provider range
	scopeQPagesAddr    = "185.199.109.10" // unrecorded, in nyx's built-in GitHub Pages range
	scopeQUnknownAddr  = "81.2.69.160"    // unrecorded, no owner or range data
	scopeQExclAddr     = "81.2.70.5"      // unrecorded, inside an excluded CIDR
	scopeQCandBlock    = "203.0.113.0/24"
	scopeQCandOrg      = "Initech Pty Ltd"
)

// newScopeQWorld is an engagement a.com recorded by a passive run, with the real Target
// procedures registered so that the run settings name real procedures. Its inputs are the root
// a.com, --org "Acme Corp" and --asn 64500 (announcing 198.51.100.0/24), excluding admin.a.com,
// secret.a.com, 198.51.100.192/26 and 81.2.70.0/24. The run records:
//   - www.a.com at 198.51.100.5, inside the netblock;
//   - app.a.com at 20.0.0.1 (Azure's ASN) and cdn.a.com at 104.16.0.5 (Cloudflare's ASN);
//   - db.a.com, an alias of an RDS endpoint, at 52.95.0.10 (Amazon's ASN);
//   - admin.a.com, excluded, and evil.example, a candidate;
//   - b.org as a candidate root and as a hostname in scope by its lookup address 198.51.100.20,
//     also at 64.225.1.77 in a DigitalOcean range;
//   - the candidates 203.0.113.0/24, AS64501 and the organisation Initech Pty Ltd.
//
// The run checks ports 22, 443 and 8443.
func newScopeQWorld(t *testing.T) *clitest.Harness {
	t.Helper()
	var regs []run.Observation
	for i, start := range []string{"5.10.0.0", "5.11.0.0", "5.12.0.0"} {
		end := strings.Replace(start, ".0.0", ".0.255", 1)
		regs = append(regs, kinds.Registration.Obs(kinds.RegistrationAttrs{Start: start, End: end, Registrant: scopeQCandOrg,
			Registry: "ripe", Handle: "INITECH-" + string(rune('A'+i))}))
	}
	disc := testkit.Finder("disc", append(regs,
		testkit.Obs("hostname", "www.a.com"), testkit.ResolutionObs("www.a.com", "A", scopeQWWWAddr), testkit.Obs("ip", scopeQWWWAddr),
		testkit.Obs("hostname", "app.a.com"), testkit.ResolutionObs("app.a.com", "A", scopeQAzureAddr), testkit.Obs("ip", scopeQAzureAddr),
		kinds.IPOwner.Obs(scopeQAzureAddr, kinds.IPOwnerAttrs{ASN: 8075, Holder: "MICROSOFT-CORP-MSN-AS-BLOCK"}),
		testkit.Obs("hostname", "cdn.a.com"), testkit.ResolutionObs("cdn.a.com", "A", scopeQCDNAddr), testkit.Obs("ip", scopeQCDNAddr),
		kinds.IPOwner.Obs(scopeQCDNAddr, kinds.IPOwnerAttrs{ASN: 13335, Holder: "CLOUDFLARENET"}),
		testkit.Obs("hostname", "db.a.com"), testkit.ResolutionObs("db.a.com", "CNAME", scopeQRDSEndpoint),
		testkit.ResolutionObs("db.a.com", "A", scopeQRDSAddr), testkit.Obs("ip", scopeQRDSAddr),
		kinds.IPOwner.Obs(scopeQRDSAddr, kinds.IPOwnerAttrs{ASN: 16509, Holder: "AMAZON-02"}),
		testkit.Obs("hostname", "admin.a.com"),
		testkit.Obs("hostname", "evil.example"),
		kinds.Root.Obs("b.org"), testkit.Obs("hostname", "b.org"),
		testkit.ResolutionObs("b.org", "A", scopeQByAddrIn), testkit.ResolutionObs("b.org", "A", scopeQDedicated),
		kinds.CandidateLookup.Obs("b.org", kinds.CandidateLookupAttrs{Addrs: []string{scopeQByAddrIn, scopeQDedicated}}),
		kinds.ProviderRange.Obs(kinds.ProviderRangeAttrs{Provider: "digitalocean", Prefix: "64.225.0.0/16"}),
		kinds.Netblock.Obs(scopeQCandBlock, kinds.NetblockAttrs{}),
		kinds.ASN.Obs("AS64501", kinds.ASNAttrs{}),
		kinds.Organisation.Obs(scopeQCandOrg),
	)...)
	procedures := []run.Procedure{newASN(), disc}
	for _, p := range clitest.DefaultProcedureList() {
		if p.Contact() == run.Target {
			procedures = append(procedures, p)
		}
	}
	h := clitest.New(t, procedures...)
	prefix := scopeQNetblock
	asnServer(t, h, &prefix)
	if code := h.Recon("a.com", "--passive", "--org", "Acme Corp", "--asn", "64500", "--ports", "22,443,8443",
		"-x", "admin.a.com", "-x", "secret.a.com", "-x", scopeQExclInBlock, "-x", scopeQExclCIDR); code != 0 {
		t.Fatalf("run exit %d: %s", code, h.Stderr.String())
	}
	// The fixture is what the tests say it is.
	cands := h.Table(scopeQEng, "candidates.csv")
	for _, v := range []string{"b.org", scopeQCandBlock, "AS64501", scopeQCandOrg} {
		if clitest.Find(cands, "value", v) == nil {
			t.Fatalf("precondition: %s is not a candidate: %v", v, cands)
		}
	}
	for _, p := range []string{"ports", "httpprobe"} {
		if !slices.ContainsFunc(procedures, func(s run.Procedure) bool { return s.Name() == p }) {
			t.Fatalf("precondition: the default registry has no %s procedure", p)
		}
	}
	return h
}

// scopeQForgetRunInfo removes what a run records about itself, as for an engagement from before
// runs recorded it.
func scopeQForgetRunInfo(t *testing.T, h *clitest.Harness) {
	t.Helper()
	if _, err := h.OpenDB(scopeQEng).Exec(
		"DELETE FROM meta WHERE key IN ('run_started_at','run_ended_at','run_settings','run_unfinished')"); err != nil {
		t.Fatal(err)
	}
}

// scopeQRun runs nyx recon scope on the world's output directory, with --json in JSON mode.
func scopeQRun(h *clitest.Harness, jsonMode bool, args ...string) int {
	h.T.Helper()
	all := append([]string{"recon", "scope", "--output-dir", h.OutputDir}, args...)
	if jsonMode {
		all = append(all, "--json")
	}
	return h.Run(all...)
}

// scopeQEnv is the decoded --json result.
type scopeQEnv struct {
	Data []map[string]any `json:"data"`
	Meta map[string]any   `json:"meta"`
}

// scopeQEnvelope decodes stdout as exactly one JSON object holding data and meta.
func scopeQEnvelope(t *testing.T, h *clitest.Harness) scopeQEnv {
	t.Helper()
	raw := h.Stdout.Bytes()
	dec := json.NewDecoder(bytes.NewReader(raw))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		t.Fatalf("stdout is not a JSON object: %v\n%s", err, raw)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatalf("stdout holds more than one JSON object:\n%s", raw)
	}
	if keys := clitest.Sorted(scopeQMapKeys(top)); !slices.Equal(keys, []string{"data", "meta"}) {
		t.Errorf("envelope keys = %v, want data and meta", keys)
	}
	var env scopeQEnv
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("envelope: %v\n%s", err, raw)
	}
	if env.Meta == nil {
		t.Fatalf("no meta object:\n%s", raw)
	}
	return env
}

func scopeQMapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// scopeQEntry is the one data entry for the item as given.
func scopeQEntry(t *testing.T, env scopeQEnv, item string) map[string]any {
	t.Helper()
	var got []map[string]any
	for _, e := range env.Data {
		if e[scopeQItem] == item {
			got = append(got, e)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want one entry for %q, got %d in %v", item, len(got), env.Data)
	}
	return got[0]
}

// scopeQStr is a string field of m, "" when absent or not a string.
func scopeQStr(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// scopeQObj is an object field of m, nil when absent.
func scopeQObj(m map[string]any, key string) map[string]any {
	o, _ := m[key].(map[string]any)
	return o
}

// scopeQList is a list-of-objects field of m.
func scopeQList(m map[string]any, key string) []map[string]any {
	l, _ := m[key].([]any)
	var out []map[string]any
	for _, v := range l {
		if o, ok := v.(map[string]any); ok {
			out = append(out, o)
		}
	}
	return out
}

// scopeQStrings is a list-of-strings field of m.
func scopeQStrings(m map[string]any, key string) []string {
	l, _ := m[key].([]any)
	out := []string{}
	for _, v := range l {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// scopeQDNS is the verdict's dns field: whether nyx would resolve the name.
func scopeQDNS(e map[string]any) any { return scopeQObj(e, scopeQVerdict)["dns"] }

// scopeQHTTP is the verdict's http decision.
func scopeQHTTP(e map[string]any) map[string]any {
	return scopeQObj(scopeQObj(e, scopeQVerdict), "http")
}

// scopeQPorts is the verdict's port decisions, one per address.
func scopeQPorts(e map[string]any) []map[string]any {
	return scopeQList(scopeQObj(e, scopeQVerdict), "ports")
}

// scopeQPort is the port decision for one address of the entry.
func scopeQPort(t *testing.T, e map[string]any, addr string) map[string]any {
	t.Helper()
	for _, p := range scopeQPorts(e) {
		if scopeQStr(p, scopeQAddress) == addr {
			return p
		}
	}
	t.Fatalf("%s: no port decision for %s in %v", e[scopeQItem], addr, scopeQObj(e, scopeQVerdict))
	return nil
}

// scopeQAllowedOf reports whether a decision allows contact; a missing decision allows none.
func scopeQAllowedOf(d map[string]any) bool { b, _ := d[scopeQAllowed].(bool); return b }

// scopeQWantAllowed checks that a decision allows contact and names no rule.
func scopeQWantAllowed(t *testing.T, what string, d map[string]any) {
	t.Helper()
	if !scopeQAllowedOf(d) || scopeQStr(d, scopeQRule) != "" {
		t.Errorf("%s: decision %v, want allowed with no rule", what, d)
	}
}

// scopeQWantRefused checks that a decision refuses contact by the rule.
func scopeQWantRefused(t *testing.T, what string, d map[string]any, rule string) {
	t.Helper()
	if d == nil || scopeQAllowedOf(d) || scopeQStr(d, scopeQRule) != rule {
		t.Errorf("%s: decision %v, want refused by %s", what, d, rule)
	}
}

// scopeQNoPortAllowed checks that no address of the entry may be port-checked.
func scopeQNoPortAllowed(t *testing.T, what string, e map[string]any) {
	t.Helper()
	for _, p := range scopeQPorts(e) {
		if scopeQAllowedOf(p) {
			t.Errorf("%s: a port check is allowed: %v", what, p)
		}
	}
}

// scopeQRolesOf maps each role of the entry to its class.
func scopeQRolesOf(e map[string]any) map[string]string {
	out := map[string]string{}
	for _, r := range scopeQList(e, scopeQRoles) {
		out[scopeQStr(r, scopeQRole)] = scopeQStr(r, scopeQClass)
	}
	return out
}

// scopeQRoleReason is the reason the entry gives for one of its roles.
func scopeQRoleReason(e map[string]any, role string) string {
	for _, r := range scopeQList(e, scopeQRoles) {
		if scopeQStr(r, scopeQRole) == role {
			return scopeQStr(r, scopeQReason)
		}
	}
	return ""
}

// scopeQCovers reports whether the prefixes cover exactly the addresses the wanted prefixes do.
// Both are IPv4.
func scopeQCovers(got, want []string) bool {
	ranges := func(ps []string) [][2]uint64 {
		var rs [][2]uint64
		for _, s := range ps {
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.Addr().Is4() {
				return nil
			}
			b := p.Masked().Addr().As4()
			lo := uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
			rs = append(rs, [2]uint64{lo, lo + 1<<(32-p.Bits()) - 1})
		}
		slices.SortFunc(rs, func(a, b [2]uint64) int { return int(a[0]) - int(b[0]) })
		var merged [][2]uint64
		for _, r := range rs {
			if n := len(merged); n > 0 && r[0] <= merged[n-1][1]+1 {
				merged[n-1][1] = max(merged[n-1][1], r[1])
				continue
			}
			merged = append(merged, r)
		}
		return merged
	}
	g, w := ranges(got), ranges(want)
	return (len(got) == 0) == (len(want) == 0) && slices.Equal(g, w)
}

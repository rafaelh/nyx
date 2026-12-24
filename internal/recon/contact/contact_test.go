package contact_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/knowledge/addrkind"
	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/contact"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/procedures/dns"
	"github.com/rafaelh/nyx/internal/recon/procedures/ports"
	"github.com/rafaelh/nyx/internal/recon/procedures/risk"
	"github.com/rafaelh/nyx/internal/recon/procedures/web"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// blobRef is a recorded storage reference to a candidate Azure blob host.
const (
	blobHost = "acmeassets.blob.core.windows.net"
	blobRef  = "https://" + blobHost + "/public/logo.png"
)

// httpProcedures are the registered Target procedures that send HTTP requests: every Target
// procedure but ports.
var httpProcedures = []string{"httpprobe", "crawl", "archived-pages", "jsparse", "takeover", "sensitive-paths", "origincheck"}

// procedures are the Target procedures of the default registry, and a third-party one.
func procedures() []run.Procedure {
	return []run.Procedure{dns.NewResolve(), web.NewProbe(), web.NewCrawl(), web.NewArchivedPages(), web.NewJSParse(),
		risk.NewTakeover(), risk.NewSensitivePaths(), web.NewOriginCheck(), ports.New()}
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// docPublic treats the documentation ranges as public, as the harness's egress does.
func docPublic(a netip.Addr) bool {
	a = a.Unmap()
	return addrkind.Of(a) == addrkind.Public ||
		slices.ContainsFunc(egresstest.DocumentationRanges, func(p netip.Prefix) bool { return p.Contains(a) })
}

type modelOptions struct {
	skip    []string
	promote bool // in_netblock.enabled: promotion by address is on
}

// newModel is a model over one engagement holding every case the verdict distinguishes:
//
//   - www.example.com, 203.0.113.10: in scope, dedicated (AS64500);
//   - ec2.example.com, 203.0.113.20: in scope, in an EC2 range;
//   - cdn.example.com, 203.0.113.30: in scope, CNAME to CloudFront;
//   - app.example.com, 203.0.113.40: in scope, CNAME to App Service, on an Azure AS;
//   - azure.example.com, 203.0.113.50: in scope, on an Azure AS only;
//   - unknown.example.com, 203.0.113.60: in scope, owner unknown;
//   - cf.example.com, 203.0.113.65: in scope, on a CDN's AS;
//   - wild.example.com, 203.0.113.70: in scope, wildcard-only;
//   - 203.0.113.80: known only from DNS history;
//   - old.example.com, 203.0.113.100: excluded by name;
//   - partner.example.org, 203.0.113.110: a candidate;
//   - 203.0.113.120: dedicated, used by no name;
//   - intranet.example.com, 10.1.2.3: in scope, non-public;
//   - shop.example.net, 198.51.100.5 and 203.0.113.90: in scope by address (when promote);
//   - 198.51.100.0/24 in scope, 198.51.100.128/25 excluded, and legacy.example.com excluded.
func newModel(t *testing.T, o modelOptions) *contact.Model {
	t.Helper()
	var d inventory.Data
	d.Roots = []string{"example.com"}
	resolveTo := func(name string, addrs ...string) {
		for _, s := range addrs {
			d.Resolutions = append(d.Resolutions, inventory.Resolution{Name: name, Type: "A", Value: s})
			d.IPs = append(d.IPs, addr(s))
		}
		d.Hosts = append(d.Hosts, inventory.Host{Name: name, Producers: []string{"crtsh"}})
	}
	alias := func(name, target string) {
		d.Resolutions = append(d.Resolutions, inventory.Resolution{Name: name, Type: "CNAME", Value: target})
	}
	resolveTo("www.example.com", "203.0.113.10")
	resolveTo("ec2.example.com", "203.0.113.20")
	resolveTo("cdn.example.com", "203.0.113.30")
	alias("cdn.example.com", "d1.cloudfront.net")
	resolveTo("app.example.com", "203.0.113.40")
	alias("app.example.com", "acme.azurewebsites.net")
	resolveTo("azure.example.com", "203.0.113.50")
	resolveTo("unknown.example.com", "203.0.113.60")
	resolveTo("cf.example.com", "203.0.113.65")
	resolveTo("wild.example.com", "203.0.113.70")
	d.Wildcards = []inventory.Wildcard{{Zone: "example.com", Addrs: []netip.Addr{addr("203.0.113.70")}}}
	resolveTo("old.example.com", "203.0.113.100")
	resolveTo("partner.example.org", "203.0.113.110")
	resolveTo("intranet.example.com", "10.1.2.3")
	resolveTo("shop.example.net", "198.51.100.5", "203.0.113.90")
	d.IPs = append(d.IPs, addr("203.0.113.80"), addr("203.0.113.120"), addr("198.51.100.20"), addr("198.51.100.130"))
	acme := provider.Owner{ASN: 64500, Holder: "ACME-NET", Known: true}
	microsoft := provider.Owner{ASN: 8075, Holder: "MICROSOFT-CORP", Known: true}
	d.Owners = map[netip.Addr]provider.Owner{
		addr("203.0.113.20"): {ASN: 16509, Holder: "AMAZON-02", Known: true},
		addr("203.0.113.40"): microsoft,
		addr("203.0.113.50"): microsoft,
		addr("203.0.113.65"): {ASN: 13335, Holder: "CLOUDFLARENET", Known: true},
	}
	for _, s := range []string{"203.0.113.10", "203.0.113.30", "203.0.113.70", "203.0.113.80", "203.0.113.90",
		"203.0.113.100", "203.0.113.110", "203.0.113.120", "198.51.100.5", "198.51.100.20", "198.51.100.130"} {
		d.Owners[addr(s)] = acme
	}
	d.Ranges = provider.NewRanges([]provider.Range{
		{Prefix: netip.MustParsePrefix("203.0.113.16/28"), Provider: "aws", Service: "EC2", Region: "ap-southeast-2"},
	})
	inv := inventory.New(d, provider.Default())
	b := fixture.Scope(t, "example.com").Netblocks("198.51.100.0/24").
		Exclude("old.example.com", "legacy.example.com", "198.51.100.128/25").Inventory(inv)
	if o.promote {
		b = b.Lookup("shop.example.net", "198.51.100.5", "203.0.113.90").MaxNamesPerAddress(5)
	}
	sc := b.Build()
	s := config.Defaults()
	s.Ports = []int{22, 443}
	s.Skip = o.skip
	return &contact.Model{
		Policy:      egress.NewPolicy(sc, inv, s, false, nil),
		Scope:       sc,
		Inventory:   inv,
		HistoryOnly: func(a netip.Addr) bool { return a.Unmap() == addr("203.0.113.80") },
		Procedures:  procedures(),
		Skip:        o.skip,
		Public:      docPublic,
		StorageRefs: []string{blobRef},
	}
}

// portOf is the port-check decision a verdict holds for an address.
func portOf(t *testing.T, v contact.Verdict, a string) contact.Decision {
	t.Helper()
	for _, d := range v.Ports {
		if d.Addr == addr(a) {
			return d.Decision
		}
	}
	t.Errorf("the verdict has no port decision for %s: %+v", a, v.Ports)
	return contact.Decision{Rule: "(none)"}
}

// allRules are the stable rule codes.
var allRules = []contact.Rule{"excluded", "outside-scope", "candidate", "shared-infrastructure", "cloud-not-dedicated",
	"unknown-owner", "non-public", "dns-history-only", "wildcard-only", "outside-netblock", "skipped-by-settings",
	"scheme-not-requested", "port-not-requested"}

// ruleConstants are the package's rule codes, in allRules' order.
func ruleConstants() []contact.Rule {
	return []contact.Rule{contact.Excluded, contact.OutsideScope, contact.Candidate, contact.SharedInfrastructure,
		contact.CloudNotDedicated, contact.UnknownOwner, contact.NonPublic, contact.DNSHistoryOnly, contact.WildcardOnly,
		contact.OutsideNetblock, contact.SkippedBySettings, contact.SchemeNotRequested, contact.PortNotRequested}
}

// Each scope rule code is produced by its own case, and an allowed decision names none: the three
// ways a port check is refused to shared or unknown addresses, the refinements of "not in scope"
// for an address, the scheme and the port. A refusal carries the policy's reason and is a scope
// rule, not a setting.
func TestVerdict_EachRuleByItsCase(t *testing.T) {
	t.Parallel()
	if got := ruleConstants(); !slices.Equal(got, allRules) {
		t.Errorf("rule codes = %v, want %v", got, allRules)
	}
	m := newModel(t, modelOptions{promote: true})
	host := func(h string) contact.Verdict { return m.Hostname(h, true) }
	http := func(v contact.Verdict) contact.Decision { return v.HTTP }
	ports := func(a string) func(contact.Verdict) contact.Decision {
		return func(v contact.Verdict) contact.Decision { return portOf(t, v, a) }
	}
	cases := []struct {
		name    string
		verdict contact.Verdict
		pick    func(contact.Verdict) contact.Decision
		want    contact.Rule // "" for allowed
	}{
		{"HTTP to an in-scope name", host("www.example.com"), http, ""},
		{"port check of an in-scope name's dedicated address", host("www.example.com"), ports("203.0.113.10"), ""},
		{"port check of an EC2 address", host("ec2.example.com"), ports("203.0.113.20"), ""},
		{"HTTP to an excluded name", host("old.example.com"), http, contact.Excluded},
		{"port check of an excluded name's address", host("old.example.com"), ports("203.0.113.100"), contact.Excluded},
		{"HTTP to an address in an excluded CIDR", m.Address(addr("198.51.100.130")), http, contact.Excluded},
		{"port check of an address in an excluded CIDR", m.Address(addr("198.51.100.130")), ports("198.51.100.130"), contact.Excluded},
		{"HTTP to a candidate", host("partner.example.org"), http, contact.Candidate},
		{"HTTP to an address no name uses", m.Address(addr("203.0.113.120")), http, contact.OutsideScope},
		{"port check of an address no name uses", m.Address(addr("203.0.113.120")), ports("203.0.113.120"), contact.OutsideScope},
		{"port check behind a CloudFront CNAME", host("cdn.example.com"), ports("203.0.113.30"), contact.SharedInfrastructure},
		{"port check behind an App Service CNAME on an Azure AS", host("app.example.com"), ports("203.0.113.40"), contact.SharedInfrastructure},
		{"port check on a CDN's AS", host("cf.example.com"), ports("203.0.113.65"), contact.SharedInfrastructure},
		{"port check on an Azure AS only", host("azure.example.com"), ports("203.0.113.50"), contact.CloudNotDedicated},
		{"port check of an Azure address", m.Address(addr("203.0.113.50")), ports("203.0.113.50"), contact.CloudNotDedicated},
		{"port check of an address whose owner is unknown", host("unknown.example.com"), ports("203.0.113.60"), contact.UnknownOwner},
		{"HTTP to a name with only a non-public address", host("intranet.example.com"), http, contact.NonPublic},
		{"port check of an address known only from DNS history", m.Address(addr("203.0.113.80")), ports("203.0.113.80"), contact.DNSHistoryOnly},
		{"HTTP to a wildcard-only name", host("wild.example.com"), http, ""},
		{"port check of a wildcard-only name's address", host("wild.example.com"), ports("203.0.113.70"), contact.WildcardOnly},
		{"HTTP to a name in scope by address", host("shop.example.net"), http, ""},
		{"port check of a by-address name inside its netblock", host("shop.example.net"), ports("198.51.100.5"), ""},
		{"port check of a by-address name outside its netblock", host("shop.example.net"), ports("203.0.113.90"), contact.OutsideNetblock},
		{"HTTP to an address inside a netblock", m.Address(addr("198.51.100.20")), http, ""},
		{"port check of an address inside a netblock", m.Address(addr("198.51.100.20")), ports("198.51.100.20"), ""},
		{"a URL with an allowed scheme and port", m.URL("http://www.example.com/"), http, ""},
		{"a URL whose scheme nyx does not request", m.URL("ftp://www.example.com/"), http, contact.SchemeNotRequested},
		{"a URL on a port nyx does not request", m.URL("http://www.example.com:8443/"), http, contact.PortNotRequested},
	}
	covered := map[contact.Rule]bool{}
	for _, c := range cases {
		d := c.pick(c.verdict)
		covered[c.want] = true
		if d.Rule != c.want || d.Allowed != (c.want == "") {
			t.Errorf("%s: allowed %v, rule %q (%s); want rule %q", c.name, d.Allowed, d.Rule, d.Reason, c.want)
			continue
		}
		if !d.Allowed && d.Reason == "" {
			t.Errorf("%s: refused as %s with no reason", c.name, d.Rule)
		}
		if d.Setting {
			t.Errorf("%s: marked as a setting; %q is a scope rule", c.name, d.Rule)
		}
	}
	for _, r := range allRules {
		if r != contact.SkippedBySettings && !covered[r] {
			t.Errorf("no case here produces %s", r)
		}
	}
}

// HTTP to a name gives the addresses the policy would dial: for a name in scope by address, only
// those inside its netblock. A hostname lists each of its current addresses with its own port
// decision. HTTP to a wildcard-only name is allowed with a note, since one name per wildcard zone
// is probed.
func TestVerdict_HostnameAddressesAndNote(t *testing.T) {
	t.Parallel()
	m := newModel(t, modelOptions{promote: true})
	shop := m.Hostname("shop.example.net", true)
	if !slices.Equal(shop.HTTP.Addrs, []netip.Addr{addr("198.51.100.5")}) {
		t.Errorf("HTTP to shop.example.net dials %v, want only 198.51.100.5", shop.HTTP.Addrs)
	}
	var listed []netip.Addr
	for _, d := range shop.Ports {
		listed = append(listed, d.Addr)
	}
	slices.SortFunc(listed, netip.Addr.Compare)
	if want := []netip.Addr{addr("198.51.100.5"), addr("203.0.113.90")}; !slices.Equal(listed, want) {
		t.Errorf("shop.example.net's port decisions are for %v, want each of its addresses %v", listed, want)
	}
	www := m.Hostname("www.example.com", true)
	if !slices.Equal(www.HTTP.Addrs, []netip.Addr{addr("203.0.113.10")}) || www.HTTP.Note != "" {
		t.Errorf("HTTP to www.example.com = %+v, want 203.0.113.10 and no note", www.HTTP)
	}
	if w := m.Hostname("wild.example.com", true).HTTP; !w.Allowed || w.Note == "" {
		t.Errorf("HTTP to wild.example.com = %+v, want allowed with a note that one name per wildcard zone is probed", w)
	}
	if u := m.URL("http://www.example.com/"); !slices.Equal(u.HTTP.Addrs, []netip.Addr{addr("203.0.113.10")}) {
		t.Errorf("HTTP to http://www.example.com/ dials %v, want 203.0.113.10", u.HTTP.Addrs)
	}
}

// A kind of contact is refused by settings when the recorded skip list holds every Target
// procedure that makes it, and the verdict marks that as a setting. Skipping only some of the
// procedures that send HTTP refuses nothing.
func TestVerdict_SkippedBySettings(t *testing.T) {
	t.Parallel()
	noHTTP := newModel(t, modelOptions{promote: true, skip: httpProcedures})
	v := noHTTP.Hostname("www.example.com", true)
	if v.HTTP.Allowed || v.HTTP.Rule != contact.SkippedBySettings || !v.HTTP.Setting {
		t.Errorf("HTTP with every HTTP procedure skipped = %+v, want refused as a setting, %s", v.HTTP, contact.SkippedBySettings)
	}
	if d := portOf(t, v, "203.0.113.10"); !d.Allowed {
		t.Errorf("port check with only the HTTP procedures skipped = %+v, want allowed", d)
	}
	if u := noHTTP.URL("http://www.example.com/").HTTP; u.Rule != contact.SkippedBySettings {
		t.Errorf("HTTP to a URL with every HTTP procedure skipped = %+v, want %s", u, contact.SkippedBySettings)
	}

	noPorts := newModel(t, modelOptions{promote: true, skip: []string{"ports"}})
	v = noPorts.Hostname("www.example.com", true)
	if d := portOf(t, v, "203.0.113.10"); d.Allowed || d.Rule != contact.SkippedBySettings || !d.Setting {
		t.Errorf("port check with ports skipped = %+v, want refused as a setting, %s", d, contact.SkippedBySettings)
	}
	if !v.HTTP.Allowed {
		t.Errorf("HTTP with only ports skipped = %+v, want allowed", v.HTTP)
	}
	if d := portOf(t, noPorts.Address(addr("198.51.100.20")), "198.51.100.20"); d.Rule != contact.SkippedBySettings {
		t.Errorf("port check of a netblock address with ports skipped = %+v, want %s", d, contact.SkippedBySettings)
	}

	some := newModel(t, modelOptions{promote: true, skip: slices.DeleteFunc(slices.Clone(httpProcedures),
		func(s string) bool { return s == "httpprobe" })})
	if h := some.Hostname("www.example.com", true).HTTP; !h.Allowed {
		t.Errorf("HTTP with httpprobe still run = %+v, want allowed", h)
	}
}

// DNS is given for a hostname only. In-scope and excluded names are resolved; a candidate only
// while promotion by address is on with a netblock in scope. An unrecorded name is resolved only
// under an input root and not excluded, and then is DNS only until a run resolves it.
func TestVerdict_DNS(t *testing.T) {
	t.Parallel()
	on := newModel(t, modelOptions{promote: true})
	off := newModel(t, modelOptions{promote: false})
	cases := []struct {
		name     string
		m        *contact.Model
		host     string
		recorded bool
		want     bool
	}{
		{"in-scope name", on, "www.example.com", true, true},
		{"excluded name", on, "old.example.com", true, true},
		{"candidate, promotion on", on, "partner.example.org", true, true},
		{"candidate, promotion off", off, "partner.example.org", true, false},
		{"unrecorded name under a root", on, "new.example.com", false, true},
		{"unrecorded excluded name under a root", on, "legacy.example.com", false, false},
		{"unrecorded name outside the roots", on, "elsewhere.example.net", false, false},
		{"unrecorded name outside the roots, promotion off", off, "elsewhere.example.net", false, false},
	}
	for _, c := range cases {
		v := c.m.Hostname(c.host, c.recorded)
		if v.DNS == nil || *v.DNS != c.want {
			t.Errorf("%s: DNS for %s = %v, want %v", c.name, c.host, v.DNS, c.want)
		}
	}
	fresh := on.Hostname("new.example.com", false)
	if fresh.HTTP.Allowed || len(fresh.Ports) != 0 {
		t.Errorf("unrecorded new.example.com = HTTP %+v, ports %+v; want DNS only", fresh.HTTP, fresh.Ports)
	}
	if v := on.Address(addr("203.0.113.10")); v.DNS != nil {
		t.Errorf("DNS for an address = %v, want none", *v.DNS)
	}
	if v := on.URL("http://www.example.com/"); v.DNS != nil {
		t.Errorf("DNS for a URL = %v, want none", *v.DNS)
	}
}

// A candidate blob host from a recorded storage reference is contacted only as a third party:
// the verdict names its storage provider, apart from the target contact it refuses.
func TestVerdict_ThirdPartyStorage(t *testing.T) {
	t.Parallel()
	m := newModel(t, modelOptions{promote: true})
	v := m.Hostname(blobHost, true)
	if v.ThirdParty != cloudstorage.Azure {
		t.Errorf("third party for %s = %q, want %q", blobHost, v.ThirdParty, cloudstorage.Azure)
	}
	if v.HTTP.Allowed || v.HTTP.Rule != contact.Candidate {
		t.Errorf("HTTP to %s = %+v, want refused as %s", blobHost, v.HTTP, contact.Candidate)
	}
	if u := m.URL(blobRef); u.ThirdParty != cloudstorage.Azure {
		t.Errorf("third party for %s = %q, want %q", blobRef, u.ThirdParty, cloudstorage.Azure)
	}
	for _, h := range []string{"www.example.com", "partner.example.org", "otheracct.blob.core.windows.net"} {
		if got := m.Hostname(h, true).ThirdParty; got != "" {
			t.Errorf("third party for %s = %q, want none", h, got)
		}
	}
}

// A candidate host that a recorded Firebase reference names is contacted as a third party. A host
// no reference names is not, nor is one that is in scope.
func TestVerdict_ThirdPartyFirebase(t *testing.T) {
	t.Parallel()
	const database, other, inScope = "acme-app.firebaseio.com", "acme-other.firebaseio.com", "www.example.com"
	m := newModel(t, modelOptions{})
	m.FirebaseHosts = []string{database, inScope}
	for host, want := range map[string]string{database: "Firebase Realtime Database", other: "", inScope: ""} {
		if got := m.Hostname(host, true).ThirdParty; got != want {
			t.Errorf("third party for %s = %q, want %q", host, got, want)
		}
		if got := m.URL("https://" + host + "/users.json").ThirdParty; got != want {
			t.Errorf("third party for a URL at %s = %q, want %q", host, got, want)
		}
	}
}

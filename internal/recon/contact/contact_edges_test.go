package contact_test

import (
	"net/netip"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/contact"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// A URL that cannot be parsed, or names userinfo, is refused as a whole with its reason; an
// address literal in a URL gets its own port decision and the URL's scheme and port.
func TestVerdict_URLShapes(t *testing.T) {
	t.Parallel()
	m := newModel(t, modelOptions{promote: true})
	for _, raw := range []string{"http://[::1", "http://user:pw@www.example.com/"} {
		v := m.URL(raw)
		if v.HTTP.Allowed || v.HTTP.Rule == "" || v.HTTP.Reason == "" || len(v.Ports) != 0 {
			t.Errorf("URL(%q) = %+v, want refused with a rule and reason, and no port decisions", raw, v)
		}
	}
	lit := m.URL("https://198.51.100.20/login")
	if !lit.HTTP.Allowed || len(lit.Ports) != 1 || !lit.Ports[0].Allowed || lit.Ports[0].Addr != addr("198.51.100.20") {
		t.Errorf("URL of an address in a netblock = %+v, want HTTP allowed and its one port decision", lit)
	}
	if d := m.URL("http://198.51.100.20:8443/").HTTP; d.Rule != contact.PortNotRequested {
		t.Errorf("URL of an address in a netblock on an unrequested port = %+v, want %s", d, contact.PortNotRequested)
	}
	if d := m.URL("https://www.example.com/").HTTP; !d.Allowed {
		t.Errorf("HTTPS URL of an in-scope name = %+v, want allowed", d)
	}
	if v := m.URL("http://www.example.com/"); len(v.Ports) != 1 || v.Ports[0].Addr != addr("203.0.113.10") {
		t.Errorf("URL of an in-scope name has port decisions %+v, want its address's", v.Ports)
	}
}

// With no public predicate, addrkind decides: a documentation address is not public, so a name
// that has only such addresses is refused as non-public. A name whose address is excluded by the
// name of another host is refused as excluded.
func TestVerdict_DialRefusals(t *testing.T) {
	t.Parallel()
	m := newModel(t, modelOptions{promote: true})
	m.Public = nil
	if d := m.Hostname("www.example.com", true).HTTP; d.Allowed || d.Rule != contact.NonPublic {
		t.Errorf("HTTP to a name on a documentation address with no predicate = %+v, want %s", d, contact.NonPublic)
	}

	var d inventory.Data
	d.Roots = []string{"example.com"}
	for _, n := range []string{"old.example.com", "twin.example.com"} {
		d.Resolutions = append(d.Resolutions, inventory.Resolution{Name: n, Type: "A", Value: "203.0.113.100"})
		d.Hosts = append(d.Hosts, inventory.Host{Name: n, Producers: []string{"crtsh"}})
	}
	d.IPs = []netip.Addr{addr("203.0.113.100")}
	d.Owners = map[netip.Addr]provider.Owner{addr("203.0.113.100"): {ASN: 64500, Holder: "ACME-NET", Known: true}}
	inv := inventory.New(d, provider.Default())
	sc := fixture.Scope(t, "example.com").Exclude("old.example.com").Inventory(inv).Build()
	twin := &contact.Model{Policy: egress.NewPolicy(sc, inv, config.Defaults(), false, nil), Scope: sc, Inventory: inv,
		Public: docPublic}
	if d := twin.Hostname("twin.example.com", true).HTTP; d.Allowed || d.Rule != contact.Excluded || d.Reason == "" {
		t.Errorf("HTTP to a name on an excluded host's address = %+v, want refused as %s", d, contact.Excluded)
	}
}

// A policy that refuses before the scope is asked, as --passive does, still gives every refusal a
// rule and a reason, and the verdict carries the policy's reason.
func TestVerdict_PassivePolicy(t *testing.T) {
	t.Parallel()
	m := newModel(t, modelOptions{promote: true})
	m.Policy = egress.NewPolicy(m.Scope, m.Inventory, config.Defaults(), true, nil)
	v := m.Hostname("www.example.com", true)
	if v.HTTP.Allowed || v.HTTP.Reason != "passive-only" || v.HTTP.Rule == "" {
		t.Errorf("HTTP under a passive policy = %+v, want refused as passive-only with a rule", v.HTTP)
	}
	if d := portOf(t, v, "203.0.113.10"); d.Allowed || d.Reason != "passive-only" || d.Rule == "" {
		t.Errorf("port check under a passive policy = %+v, want refused as passive-only with a rule", d)
	}
}

// A URL gets the answer for its host: a name nyx holds no record of, outside the input roots, is
// refused as outside scope, as the hostname itself is, while a recorded candidate stays a
// candidate.
func TestVerdict_URLOfUnrecordedHost(t *testing.T) {
	t.Parallel()
	m := newModel(t, modelOptions{promote: true})
	host := m.Hostname("elsewhere.example.net", false).HTTP
	url := m.URLOf("https://elsewhere.example.net/", false).HTTP
	if host.Rule != contact.OutsideScope || url.Rule != host.Rule || url.Allowed {
		t.Errorf("unrecorded name outside the roots: hostname rule %q, URL %+v; want both %s", host.Rule, url,
			contact.OutsideScope)
	}
	if d := m.URLOf("https://partner.example.org/", true).HTTP; d.Rule != contact.Candidate {
		t.Errorf("URL of a recorded candidate = %+v, want %s", d, contact.Candidate)
	}
	if d := m.URLOf("ftp://elsewhere.example.net/", false).HTTP; d.Rule != contact.SchemeNotRequested {
		t.Errorf("unrequested scheme of an unrecorded name = %+v, want %s", d, contact.SchemeNotRequested)
	}
}

// A storage host that only a recorded storage reference names is still contacted as a third
// party, so the hostname and its URL name the same provider.
func TestVerdict_ThirdPartyUnrecordedStorageHost(t *testing.T) {
	t.Parallel()
	m := newModel(t, modelOptions{promote: true})
	if got := m.Hostname(blobHost, false).ThirdParty; got != cloudstorage.Azure {
		t.Errorf("third party for unrecorded %s = %q, want %q", blobHost, got, cloudstorage.Azure)
	}
	if got := m.URLOf(blobRef, false).ThirdParty; got != cloudstorage.Azure {
		t.Errorf("third party for %s with an unrecorded host = %q, want %q", blobRef, got, cloudstorage.Azure)
	}
}

// An empty port list is a run setting that requests no port, not a scope rule: an in-scope
// address is refused port checks as port-not-requested, marked as a setting, with the policy's
// reason.
func TestVerdict_EmptyPortList(t *testing.T) {
	t.Parallel()
	m := newModel(t, modelOptions{promote: true})
	s := config.Defaults()
	s.Ports = []int{}
	m.Policy = egress.NewPolicy(m.Scope, m.Inventory, s, false, nil)
	d := portOf(t, m.Hostname("www.example.com", true), "203.0.113.10")
	if d.Allowed || d.Rule != contact.PortNotRequested || !d.Setting || d.Reason == "" {
		t.Errorf("port check with no configured ports = %+v, want refused as %s, a setting, with a reason", d,
			contact.PortNotRequested)
	}
}

// An in-scope name that is an alias of an RDS database makes its AWS address port-checkable, and
// the verdict says why. The same address through a name outside the roots stays refused.
func TestVerdict_DedicatedAlias(t *testing.T) {
	t.Parallel()
	var d inventory.Data
	d.Roots = []string{"example.com"}
	for name, a := range map[string]string{"db.example.com": "203.0.113.10", "db.example.org": "203.0.113.20"} {
		d.Resolutions = append(d.Resolutions,
			inventory.Resolution{Name: name, Type: "CNAME", Value: "acme.c1abc.ap-southeast-2.rds.amazonaws.com"},
			inventory.Resolution{Name: name, Type: "A", Value: a})
		d.Hosts = append(d.Hosts, inventory.Host{Name: name, Producers: []string{"crtsh"}})
		d.IPs = append(d.IPs, addr(a))
	}
	aws := provider.Owner{ASN: 16509, Holder: "AMAZON-02", Known: true}
	d.Owners = map[netip.Addr]provider.Owner{addr("203.0.113.10"): aws, addr("203.0.113.20"): aws}
	inv := inventory.New(d, provider.Default())
	sc := fixture.Scope(t, "example.com").Inventory(inv).Build()
	s := config.Defaults()
	s.Ports = []int{5432}
	m := &contact.Model{Policy: egress.NewPolicy(sc, inv, s, false, nil), Scope: sc, Inventory: inv, Public: docPublic}

	got := portOf(t, m.Hostname("db.example.com", true), "203.0.113.10")
	const note = "taken as dedicated, because db.example.com is an alias of aws RDS endpoint " +
		"acme.c1abc.ap-southeast-2.rds.amazonaws.com"
	if !got.Allowed || got.Note != note {
		t.Errorf("port check of the RDS alias's address = %+v, want allowed with note %q", got, note)
	}
	if got := portOf(t, m.Address(addr("203.0.113.10")), "203.0.113.10"); !got.Allowed || got.Note != note {
		t.Errorf("port check of the address itself = %+v, want allowed with the same note", got)
	}
	if got := portOf(t, m.Address(addr("203.0.113.20")), "203.0.113.20"); got.Allowed || got.Rule != contact.SharedInfrastructure {
		t.Errorf("port check of a candidate alias's address = %+v, want refused as %s", got, contact.SharedInfrastructure)
	}
}

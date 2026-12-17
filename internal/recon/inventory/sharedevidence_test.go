package inventory_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/scope"
)

// CNAMEShared exposes, per address, the CNAME evidence of a shared provider. It holds for an
// Azure address whose AS alone says hyperscaler, where Shared and SharedInfrastructure keep their
// answers, so what recon contacts does not change.
func TestCNAMEShared(t *testing.T) {
	t.Parallel()
	var d inventory.Data
	d.Roots = []string{"example.com"}
	resolve(&d, "cdn.example.com", "203.0.113.30")
	cname(&d, "cdn.example.com", "d1.cloudfront.net")
	// An App Service frontend on an Azure address: the AS gives the hyperscaler class first.
	resolve(&d, "app.example.com", "203.0.113.40")
	cname(&d, "app.example.com", "acme.azurewebsites.net")
	// Another name on the same address as cdn.example.com, with no CNAME of its own.
	resolve(&d, "www.example.com", "203.0.113.30", "203.0.113.10")
	resolve(&d, "azure.example.com", "203.0.113.50")
	// A chain that leaves the roots for a third party the provider table does not list.
	resolve(&d, "partner.example.com", "203.0.113.60")
	cname(&d, "partner.example.com", "acme.unlisted-host.example.net")
	d.Owners = map[netip.Addr]provider.Owner{
		ip("203.0.113.10"): {ASN: 64500, Holder: "ACME-NET", Known: true},
		ip("203.0.113.40"): {ASN: 8075, Holder: "MICROSOFT-CORP", Known: true},
		ip("203.0.113.50"): {ASN: 8075, Holder: "MICROSOFT-CORP", Known: true},
		ip("203.0.113.60"): {ASN: 64500, Holder: "ACME-NET", Known: true},
	}
	inv := inventory.New(d, provider.Default())
	for a, want := range map[string]bool{
		"203.0.113.30": true,  // CloudFront by CNAME
		"203.0.113.40": true,  // App Service by CNAME, on an Azure AS
		"203.0.113.10": false, // a dedicated address
		"203.0.113.50": false, // Azure by AS alone
		"203.0.113.60": false, // an unlisted third party says nothing of sharing
		"198.51.100.1": false, // no record at all
	} {
		if got := inv.CNAMEShared(ip(a)); got != want {
			t.Errorf("CNAMEShared(%s) = %v, want %v", a, got, want)
		}
	}
	// The evidence is reported, not applied: the Azure address stays a hyperscaler's.
	if a := ip("203.0.113.40"); !inv.Shared(a) || inv.SharedInfrastructure(a) {
		t.Errorf("203.0.113.40: Shared = %v, SharedInfrastructure = %v; want true, false as before",
			inv.Shared(a), inv.SharedInfrastructure(a))
	}
}

// DedicatedAliases holds the in-scope-or-not aliases of customer-specific endpoints (an RDS
// database, a load balancer, a Global Accelerator) by the address they resolve to, only where
// nothing else says the address is shared: no name leads to another listed provider, and the
// address's own AS or range names the endpoint's provider and no CDN, WAF or SaaS platform.
func TestDedicatedAliases(t *testing.T) {
	t.Parallel()
	var d inventory.Data
	d.Roots = []string{"example.com"}
	aws := provider.Owner{ASN: 16509, Holder: "AMAZON-02", Known: true}
	d.Owners = map[netip.Addr]provider.Owner{}
	alias := func(name, target, addr string, owner provider.Owner) {
		resolve(&d, name, addr)
		cname(&d, name, target)
		if owner.Known {
			d.Owners[ip(addr)] = owner
		}
	}
	alias("db.example.com", "acme.c1abc.ap-southeast-2.rds.amazonaws.com", "203.0.113.10", aws)
	alias("lb.example.com", "acme-123.ap-southeast-2.elb.amazonaws.com", "203.0.113.20", aws)
	alias("ga.example.com", "a1b2c3.awsglobalaccelerator.com", "203.0.113.30", aws)
	// Another name on the GA address, through the same accelerator.
	alias("ga2.example.com", "a1b2c3.awsglobalaccelerator.com", "203.0.113.30", aws)
	// The same load balancer, also behind CloudFront from another name: shared after all.
	alias("lb2.example.com", "acme-456.ap-southeast-2.elb.amazonaws.com", "203.0.113.40", aws)
	alias("cdn.example.com", "d1.cloudfront.net", "203.0.113.40", aws)
	// An RDS alias whose address's owner is unknown, or on a CDN's or another cloud's AS.
	alias("unknown.example.com", "u.c1abc.ap-southeast-2.rds.amazonaws.com", "203.0.113.50", provider.Owner{})
	alias("cf.example.com", "cf.c1abc.ap-southeast-2.rds.amazonaws.com", "203.0.113.60",
		provider.Owner{ASN: 13335, Holder: "CLOUDFLARENET", Known: true})
	alias("az.example.com", "az.c1abc.ap-southeast-2.rds.amazonaws.com", "203.0.113.70",
		provider.Owner{ASN: 8075, Holder: "MICROSOFT-CORP", Known: true})
	// A CNAME to the bare suffix names no customer's endpoint.
	alias("bare.example.com", "elb.amazonaws.com", "203.0.113.80", aws)
	// A wildcard-only name is not evidence.
	alias("x.wild.example.com", "w.c1abc.ap-southeast-2.rds.amazonaws.com", "203.0.113.90", aws)
	d.Wildcards = []inventory.Wildcard{{Zone: "wild.example.com", Addrs: ips("203.0.113.90")}}
	inv := inventory.New(d, provider.Default())

	want := map[string][]string{
		"203.0.113.10": {"db.example.com"},
		"203.0.113.20": {"lb.example.com"},
		"203.0.113.30": {"ga.example.com", "ga2.example.com"},
	}
	for _, a := range []string{"203.0.113.10", "203.0.113.20", "203.0.113.30", "203.0.113.40", "203.0.113.50",
		"203.0.113.60", "203.0.113.70", "203.0.113.80", "203.0.113.90"} {
		if got := inv.DedicatedBy(ip(a)); !slices.Equal(got, want[a]) {
			t.Errorf("DedicatedBy(%s) = %v, want %v", a, got, want[a])
		}
	}
	if got := inv.DedicatedAliases(ip("203.0.113.10")); len(got) != 1 ||
		got[0].Target != "acme.c1abc.ap-southeast-2.rds.amazonaws.com" || got[0].Entry.Service != "RDS" {
		t.Errorf("DedicatedAliases(203.0.113.10) = %+v, want the RDS endpoint", got)
	}

	// The evidence makes in-scope aliases' addresses port-eligible, and nothing else changes:
	// they are still counted shared.
	sc := newScope(t, inv)
	for a, wantOK := range map[string]bool{"203.0.113.10": true, "203.0.113.30": true, "203.0.113.40": false,
		"203.0.113.50": false, "203.0.113.90": false} {
		if got := inv.PortEligible(ip(a), sc); got != wantOK {
			t.Errorf("PortEligible(%s) = %v, want %v", a, got, wantOK)
		}
	}
	if a := ip("203.0.113.10"); !inv.Shared(a) || !inv.CNAMEShared(a) {
		t.Errorf("203.0.113.10: Shared = %v, CNAMEShared = %v; want both kept true", inv.Shared(a), inv.CNAMEShared(a))
	}
}

// An alias of a customer-specific endpoint that is not in scope by name does not make the
// address port-eligible, and an exclusion of the alias still applies.
func TestDedicatedAliases_NeedAnInScopeName(t *testing.T) {
	t.Parallel()
	var d inventory.Data
	d.Roots = []string{"example.com"}
	aws := provider.Owner{ASN: 16509, Holder: "AMAZON-02", Known: true}
	resolve(&d, "db.example.org", "203.0.113.10")
	cname(&d, "db.example.org", "acme.c1abc.ap-southeast-2.rds.amazonaws.com")
	resolve(&d, "old.example.com", "203.0.113.20")
	cname(&d, "old.example.com", "old.c1abc.ap-southeast-2.rds.amazonaws.com")
	// An in-scope alias of the excluded host's database.
	resolve(&d, "db.example.com", "203.0.113.20")
	cname(&d, "db.example.com", "old.c1abc.ap-southeast-2.rds.amazonaws.com")
	d.Owners = map[netip.Addr]provider.Owner{ip("203.0.113.10"): aws, ip("203.0.113.20"): aws}
	inv := inventory.New(d, provider.Default())
	sc := newScope(t, inv, "old.example.com")
	for _, a := range []string{"203.0.113.10", "203.0.113.20"} {
		if inv.PortEligible(ip(a), sc) {
			t.Errorf("PortEligible(%s) = true, want false", a)
		}
	}
	if ok, _, excluded := sc.PortEligible(ip("203.0.113.20"), func(netip.Addr) scope.Ownership {
		return scope.Ownership{Known: true, Shared: true, Infrastructure: true, DedicatedBy: inv.DedicatedBy(ip("203.0.113.20"))}
	}); ok || !excluded {
		t.Errorf("the excluded host's dedicated address: ok %v, excluded %v; want refused as excluded", ok, excluded)
	}
}

package inventory_test

import (
	"net/netip"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/inventory"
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
		"203.0.113.30":        true,  // CloudFront by CNAME
		"::ffff:203.0.113.30": true,  // the same address, IPv4-mapped
		"203.0.113.40":        true,  // App Service by CNAME, on an Azure AS
		"203.0.113.10":        false, // a dedicated address
		"203.0.113.50":        false, // Azure by AS alone
		"203.0.113.60":        false, // an unlisted third party says nothing of sharing
		"198.51.100.1":        false, // no record at all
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

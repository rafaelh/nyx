package clitest

import (
	"slices"
	"sort"
	"testing"

	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// DNSReconCanarySilent fails the test if the harness's default resolver canary heard anything.
func DNSReconCanarySilent(t *testing.T, h *Harness) {
	t.Helper()
	if u, c := h.Canaries.UDP.Load(), h.Canaries.DNSTCP.Load(); u != 0 || c != 0 {
		t.Errorf("the default resolver received %d datagrams and %d TCP connections, want none", u, c)
	}
}

// --- B6: an invalid dns.* setting stops recon and recon export ---

// DNSReconInvalid are invalid dns settings: the key set, its value, and the key the problem
// names.
var DNSReconInvalid = []struct {
	Name string
	Key  string
	Val  any
	Want string
}{
	{"hostname resolver", "dns.resolvers", "resolver.example.com", "dns.resolvers"},
	{"duplicate resolvers", "dns.resolvers", []string{"10.0.0.2", "10.0.0.2:53"}, "dns.resolvers"},
	{"several in one string", "dns.resolvers", "10.0.0.2,10.0.0.3", "dns.resolvers"},
	{"tcp_only not a boolean", "dns.tcp_only", "yes", "dns.tcp_only"},
	{"local_resolver a list", "dns.local_resolver", []string{"10.0.0.2"}, "dns.local_resolver"},
	{"unknown dns child", "dns.bogus", 1, "dns.bogus"},
	{"dns not a mapping", "dns", "10.0.0.2", "dns"},
}

// dnsTypes are the query types dnsNames asks the fake about.
var dnsTypes = []string{"A", "AAAA", "PTR", "TXT", "MX", "NS", "SOA", "CAA", "SRV", "CNAME"}

// DNSNames are the names a fake DNS server was asked about, of any type, sorted and without repeats.
func DNSNames(d *egresstest.DNS) []string {
	var out []string
	for _, ty := range dnsTypes {
		out = append(out, d.Queried(ty)...)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

package serveraddr

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
)

// The alias chain is followed whatever order the answer lists it in, and an address owned by a
// name off the chain is ignored. The DNS fake always lists a chain in order, so this is tested
// here rather than through a run.
func TestOwned_ChainInAnyOrder(t *testing.T) {
	t.Parallel()
	res := egress.DNSResult{
		CNAMEs: []egress.CNAME{
			{Name: "b.example.net", Target: "c.example.net"},
			{Name: "ns1.example.com", Target: "b.example.net"},
			{Name: "c.example.net", Target: "ns1.example.com"}, // a loop must still end
		},
		Answers: []egress.Answer{
			{Name: "c.example.net", Type: "A", Value: "192.0.2.10"},
			{Name: "other.example.net", Type: "A", Value: "192.0.2.99"},
		},
	}
	if got := owned("ns1.example.com", res); !slices.Equal(got, []string{"192.0.2.10"}) {
		t.Errorf("owned = %v, want the address at the end of the chain only", got)
	}
}

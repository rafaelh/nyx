package dns

import (
	"context"
	"fmt"
	"iter"
	"maps"
	"net/netip"
	"slices"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/ipsource"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// NetblockOwner queries Cymru once per occupied /24 (IPv4), /48 (IPv6), or narrower in-scope
// netblock. These units reflect global routing prefix limits.
//
// Results use netblock_owner solely for abuse findings. Scope and contact decisions do not read
// them. ipowner separately records per-address ownership outside these blocks as ip_owner.
type NetblockOwner struct{ base }

// NewNetblockOwner returns the netblockowner procedure.
func NewNetblockOwner() *NetblockOwner { return &NetblockOwner{base{"netblockowner"}} }

func (*NetblockOwner) Describe() run.Description {
	return run.Description{Does: "Origin AS of the addresses inside the in-scope netblocks, once per /24 or /48, for the abusive-network check (Team Cymru)"}
}

// Jobs lists occupied ownership units in address order, including history-only IPs because
// the answer describes the entire unit.
func (*NetblockOwner) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	sc := v.Scope()
	set := map[netip.Prefix]bool{}
	for _, a := range v.IPs(func(netip.Addr) bool { return true }) {
		if unit, ok := sc.OwnerUnit(a); ok { // ok only inside an in-scope netblock
			set[unit] = true
		}
	}
	units := slices.SortedFunc(maps.Keys(set), func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return run.JobsOf(units, func(u netip.Prefix) run.Job { return run.Job{Key: u.String(), Input: u} })
}

// Run queries the unit's first address. NXDOMAIN and AS0 complete without a record; other
// failures are retried later.
func (*NetblockOwner) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	unit := c.Input.(netip.Prefix)
	owner, found, err := ipsource.Origin(ctx, e.DNS, unit.Addr())
	if err != nil {
		return nil, fmt.Errorf("owner of %s: %w", unit, err)
	}
	if !found {
		return nil, nil
	}
	return []run.Observation{kinds.NetblockOwner.Obs(unit.String(), kinds.NetblockOwnerAttrs{ASN: owner.ASN, Prefix: owner.Prefix})}, nil
}

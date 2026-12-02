package dns

import (
	"context"
	"fmt"
	"iter"
	"net/netip"
	"sync"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/ipsource"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// IPOwner finds the origin AS of each address outside the in-scope netblocks
// using Team Cymru's DNS service through the public resolvers.
type IPOwner struct {
	base
	mu      sync.Mutex
	holders map[int]string // cached per ASN for the life of the process
}

// NewIPOwner returns the ipowner procedure.
func NewIPOwner() *IPOwner { return &IPOwner{base: base{"ipowner"}, holders: map[int]string{}} }

func (*IPOwner) Describe() run.Description {
	return run.Description{Does: "Origin AS of each address outside the in-scope netblocks (Team Cymru)"}
}

// Required: owners identify shared addresses that must not be port-checked, so it cannot be
// skipped.
func (*IPOwner) Required() {}

// Jobs yields one job per ip record outside the in-scope netblocks.
func (*IPOwner) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	sc := v.Scope()
	addrs := v.IPs(func(a netip.Addr) bool { return !sc.InScopeIP(a) })
	return run.JobsOf(addrs, func(a netip.Addr) run.Job { return run.Job{Key: a.String(), Input: a} })
}

// Run resolves the announcing AS and holder. Unknown Cymru addresses complete without
// ownership; other failures remain retryable and leave ownership unknown.
func (o *IPOwner) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	addr := c.Input.(netip.Addr)
	owner, found, err := ipsource.Origin(ctx, e.DNS, addr)
	if err != nil {
		return nil, fmt.Errorf("owner of %s: %w", addr, err)
	}
	if !found {
		return nil, nil
	}
	holder, err := o.holder(ctx, owner.ASN, e)
	if err != nil {
		return nil, fmt.Errorf("owner of %s: %w", addr, err)
	}
	return []run.Observation{kinds.IPOwner.Obs(addr.String(), kinds.IPOwnerAttrs{ASN: owner.ASN, Prefix: owner.Prefix, Holder: holder})}, nil
}

func (o *IPOwner) holder(ctx context.Context, asn int, e egress.Clients) (string, error) {
	o.mu.Lock()
	h, ok := o.holders[asn]
	o.mu.Unlock()
	if ok {
		return h, nil
	}
	h, err := ipsource.ASName(ctx, e.DNS, asn)
	if err != nil {
		return "", err
	}
	o.mu.Lock()
	o.holders[asn] = h
	o.mu.Unlock()
	return h, nil
}

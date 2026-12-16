package dns

import (
	"context"
	"fmt"
	"strings"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// postureType selects a root's posture job: the zone that holds it, the CAA records that apply to
// it and whether its zone is signed. Its queries are asked in turn, not as one record type.
var postureType = rootType{name: "posture"}

// runPosture climbs from the root to its registrable domain. The zone is the nearest name that
// owns an SOA record. The CAA records are those of the nearest name that has any, as a
// certificate authority looks them up (RFC 8659 section 3), following an alias. The zone is
// signed when its parent holds a DS record for it; the resolver asks the parent. A root whose
// registrable domain has no SOA record has an empty zone: the domain does not exist. Any answer
// but NOERROR or NXDOMAIN fails the job, so a resolver failure is never read as a missing record.
func runPosture(ctx context.Context, in recordInput, e egress.Clients) ([]run.Observation, error) {
	var a kinds.DNSPostureAttrs
	names := towardsRegistrable(in.name)
	zone, err := nearest(ctx, e, names, egress.TypeSOA, func(res egress.DNSResult, name string) []string {
		return ownedValues(res, name, "SOA")
	})
	if err != nil {
		return nil, err
	}
	// An alias's CAA records are its target's, and they apply to the alias.
	caa, err := nearest(ctx, e, names, egress.TypeCAA, func(res egress.DNSResult, _ string) []string {
		var out []string
		for _, ans := range res.Answers {
			if ans.Type == "CAA" && ans.Value != "" {
				out = append(out, ans.Value)
			}
		}
		return out
	})
	if err != nil {
		return nil, err
	}
	a.Zone, a.CAAAt, a.CAA = zone.name, caa.name, caa.values
	if a.Zone != "" {
		ds, err := postureLookup(ctx, e, a.Zone, egress.TypeDS)
		if err != nil {
			return nil, err
		}
		a.Signed = len(ownedValues(ds, a.Zone, "DS")) > 0
	}
	return []run.Observation{kinds.DNSPosture.Obs(in.name, a)}, nil
}

// found is the first name of a climb whose answer has records, and those records.
type found struct {
	name   string
	values []string
}

// nearest asks each of names in turn for qtype and stops at the first whose answer gives values.
// It finds nothing when none does.
func nearest(ctx context.Context, e egress.Clients, names []string, qtype uint16,
	values func(res egress.DNSResult, name string) []string) (found, error) {
	for _, name := range names {
		res, err := postureLookup(ctx, e, name, qtype)
		if err != nil {
			return found{}, err
		}
		if v := values(res, name); len(v) > 0 {
			return found{name, v}, nil
		}
	}
	return found{}, nil
}

// towardsRegistrable lists name and each parent of it up to its registrable domain, nearest
// first. A name with no registrable domain above it is listed alone.
func towardsRegistrable(name string) []string {
	out := []string{name}
	org, ok := dnsname.ETLDPlusOne(name)
	if !ok || !dnsname.Under(name, org) {
		return out
	}
	for n := name; n != org; {
		_, n, _ = strings.Cut(n, ".")
		if n == "" {
			break
		}
		out = append(out, n)
	}
	return out
}

// postureLookup asks one question and fails on any answer but NOERROR or NXDOMAIN.
func postureLookup(ctx context.Context, e egress.Clients, name string, qtype uint16) (egress.DNSResult, error) {
	res, err := lookup(ctx, e, name, qtype)
	if err != nil {
		return res, err
	}
	if res.RCode != egress.RCodeSuccess && res.RCode != egress.RCodeNXDomain {
		return res, fmt.Errorf("%s: DNS rcode %d", name, res.RCode)
	}
	return res, nil
}

// ownedValues are the values of the answer's records of type typ that name itself owns.
func ownedValues(res egress.DNSResult, name, typ string) []string {
	var out []string
	for _, a := range res.Answers {
		if a.Type == typ && a.Name == name && a.Value != "" {
			out = append(out, a.Value)
		}
	}
	return out
}

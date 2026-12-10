package dns

import (
	"context"
	"encoding/json"
	"iter"
	"net/netip"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/digest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/scope"
)

// Resolve queries A/AAAA for input roots and in-scope/excluded names. Address answers stay
// associated with the queried name even when CNAMEs change the answer owner.
//
// Scope is not in a job's key: which CNAME targets become hostnames depends on an answer the key
// cannot know before the lookup, and keying the whole scope would repeat every lookup when it
// changed. Visibility hides what a later exclusion covers; a target that a scope change brings in
// waits for a refresh or --redo resolve.
type Resolve struct{ base }

// NewResolve returns the resolve procedure.
func NewResolve() *Resolve { return &Resolve{base{"resolve"}} }

func (*Resolve) Describe() run.Description {
	return run.Description{Does: "A and AAAA records of each hostname and root, from the configured resolvers (the public ones by default)"}
}

// Required: resolution decides which names are real, so it cannot be skipped.
func (*Resolve) Required() {}

// parentPrefix marks the key of a parent job: one for a name between a found hostname and its
// input root, which no source found. The separate key gives such a name a normal job once a
// source does find it.
const parentPrefix = "parent|"

// parentKey is the key of a parent job: "parent|<name>", or "parent|<name>|wc=<hash>" in a zone
// with a wildcard (wildcardParentKey), so that a changed wildcard asks the name again.
func parentKey(name string, w *kinds.WildcardAttrs) string {
	if w == nil {
		return parentPrefix + name
	}
	return parentPrefix + wildcardParentKey(name, *w)
}

// wildcardParentKey is "<name>|wc=<hash>" of the wildcard answer w: the key of the wildcard_parent
// marker that says name's answer is w's. A marker of an earlier answer does not match a changed one.
func wildcardParentKey(name string, w kinds.WildcardAttrs) string {
	b, _ := json.Marshal(w) // a struct of strings always marshals
	return name + "|wc=" + digest.Short(b, 6)
}

// zoneWildcards are the current wildcard answers, by zone.
type zoneWildcards map[string]kinds.WildcardAttrs

func wildcardsOf(v run.View) zoneWildcards {
	wild := zoneWildcards{}
	for _, rec := range v.Records(kinds.Wildcard) {
		wild[rec.Key] = kinds.Wildcard.Attrs(rec)
	}
	return wild
}

// of returns the wildcard answer of name's zone, nil when the zone has none.
func (z zoneWildcards) of(name string) *kinds.WildcardAttrs {
	_, zone, _ := strings.Cut(name, ".")
	if w, ok := z[zone]; ok {
		return &w
	}
	return nil
}

// wildcardParent reports whether name's parent job found that its answer is its zone's current
// wildcard's. markers are the keys of the current wildcard_parent records.
func (z zoneWildcards) wildcardParent(markers map[string]bool, name string) bool {
	w := z.of(name)
	return w != nil && markers[wildcardParentKey(name, *w)]
}

// parentDone reports whether resolve has completed name's parent job for its zone's current
// wildcard answer.
func parentDone(v run.View, wild zoneWildcards, name string) bool {
	return v.DoneBy(NewResolve().Name(), parentKey(name, wild.of(name)))
}

// Jobs yields one job per resolvable hostname and per in-scope CNAME target only resolve has
// found, then one per parent name that has no job of its own.
func (r *Resolve) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return func(yield func(run.Job, error) bool) {
		sc := v.Scope()
		hosts := v.ResolvableHostnames(r.Name())
		asked := map[string]bool{}
		for _, h := range hosts {
			asked[h] = true
		}
		for _, h := range append(hosts, cnameTargets(v, asked)...) {
			if !yield(run.Job{Key: h, Input: resolveInput{name: h, sc: sc}}, nil) {
				return
			}
		}
		parents := v.ParentNames(r.Name())
		if len(parents) == 0 {
			return
		}
		zones, wild := wildcardZones(v), wildcardsOf(v)
		for _, p := range parents {
			_, zone, _ := strings.Cut(p, ".")
			if asked[p] || wildcardPending(v, zones, zone) {
				continue // asked as a name, or its answer can be told from the wildcard's only once the check is done
			}
			w := wild.of(p)
			in := resolveInput{name: p, sc: sc, parent: true, wildcard: w}
			if !yield(run.Job{Key: parentKey(p, w), Input: in}, nil) {
				return
			}
		}
	}
}

// cnameTargets returns, sorted, the targets of current CNAME rows that are hostnames and are not
// asked yet, adding each to asked: ResolvableHostnames leaves out a name only resolve produced,
// which a CNAME target is.
func cnameTargets(v run.View, asked map[string]bool) []string {
	var out []string
	for _, rec := range v.Records(kinds.Resolution) {
		a := kinds.Resolution.Attrs(rec)
		if a.Type != "CNAME" {
			continue
		}
		if t := dnsname.Normalise(a.Value); !asked[t] && cnameHost(v.Scope(), a.Name, t) {
			asked[t] = true
			out = append(out, t)
		}
	}
	slices.Sort(out)
	return out
}

// resolveInput is a job's input: the name, the scope snapshot, and for a parent job its zone's
// wildcard, if the zone has one.
type resolveInput struct {
	name     string
	sc       *scope.Scope
	parent   bool
	wildcard *kinds.WildcardAttrs
}

// cnameHost reports whether the target of an alias's CNAME is a hostname: the alias is in scope
// and the target passes the rule for names a record points at.
func cnameHost(sc *scope.Scope, alias, target string) bool {
	return sc.HostInScope(alias) && recordHost(sc, target)
}

// Run resolves the name. NXDOMAIN, NODATA and SERVFAIL are results recorded as
// kind unresolved; a timeout is an error. A parent name that has an address or a CNAME is
// recorded as a hostname too; one that has neither records nothing, so it is listed nowhere. One
// whose answer is its zone's wildcard's records only a wildcard_parent marker, so that dnsrecords
// does not write the wildcard's records against a name that does not exist. The in-scope target of
// an in-scope alias's CNAME is a hostname.
func (*Resolve) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	in := c.Input.(resolveInput)
	obs, ans, err := resolve(ctx, e, in.name, in.sc)
	switch {
	case err != nil || !in.parent:
		return obs, err
	case !ans.found():
		return nil, nil
	case in.wildcard != nil && ans.matches(*in.wildcard):
		return []run.Observation{kinds.WildcardParent.Obs(wildcardParentKey(in.name, *in.wildcard))}, nil
	}
	return append(obs, kinds.Hostname.Obs(in.name, kinds.HostnameAttrs{})), nil
}

// answer is what the A and AAAA lookups of a name gave: its distinct addresses and CNAME links, in
// answer order, and the reason it has no address when it has none.
type answer struct {
	name  string
	addrs []netip.Addr
	links []egress.CNAME
	rcode string
}

func (a answer) found() bool { return len(a.addrs) > 0 || len(a.links) > 0 }

// matches reports whether the answer is its zone's wildcard's, by the rule inventory uses to mark
// a name wildcard-only: one of its addresses is a wildcard address, or its own CNAME is the
// wildcard's target.
func (a answer) matches(w kinds.WildcardAttrs) bool {
	return w.CNAME != "" && slices.ContainsFunc(a.links, func(l egress.CNAME) bool {
		return dnsname.Normalise(l.Name) == a.name && l.Target == w.CNAME
	}) || slices.ContainsFunc(a.addrs, func(addr netip.Addr) bool { return slices.Contains(w.Addrs, addr.String()) })
}

// resolve asks A and AAAA for the name and returns its observations and the answer.
func resolve(ctx context.Context, e egress.Clients, name string, sc *scope.Scope) ([]run.Observation, answer, error) {
	ans, err := ask(ctx, e, name)
	if err != nil {
		return nil, ans, err
	}
	obs := ans.observations(sc)
	if len(ans.addrs) == 0 {
		obs = append(obs, kinds.Unresolved.Obs(name, kinds.UnresolvedAttrs{RCode: ans.rcode}))
	}
	return obs, ans, nil
}

// ask asks A and AAAA for the name. A timeout is an error.
func ask(ctx context.Context, e egress.Clients, name string) (answer, error) {
	ans := answer{name: name}
	a, err := lookup(ctx, e, name, egress.TypeA)
	if err != nil {
		return ans, err
	}
	aaaa, err := lookup(ctx, e, name, egress.TypeAAAA)
	if err != nil {
		return ans, err
	}
	for _, res := range []egress.DNSResult{a, aaaa} {
		for _, l := range res.CNAMEs {
			if !slices.Contains(ans.links, l) {
				ans.links = append(ans.links, l)
			}
		}
	}
	for _, res := range []egress.DNSResult{a, aaaa} {
		for _, addr := range res.Addrs() {
			if !slices.Contains(ans.addrs, addr) {
				ans.addrs = append(ans.addrs, addr)
			}
		}
	}
	if len(ans.addrs) == 0 {
		ans.rcode = rcodeName(a, aaaa)
	}
	return ans, nil
}

// observations turns an answer into its records: a resolution row per CNAME link and per address,
// an ip per address, and a hostname for the in-scope target of each in-scope alias in the chain.
func (a answer) observations(sc *scope.Scope) []run.Observation {
	var obs []run.Observation
	for _, l := range a.links {
		obs = append(obs, kinds.Resolution.Obs(kinds.ResolutionAttrs{Name: l.Name, Type: "CNAME", Value: l.Target}))
		if cnameHost(sc, l.Name, l.Target) {
			obs = append(obs, kinds.Hostname.Obs(l.Target, kinds.HostnameAttrs{}))
		}
	}
	for _, addr := range a.addrs {
		typ := "AAAA"
		if addr.Is4() {
			typ = "A"
		}
		obs = append(obs,
			kinds.Resolution.Obs(kinds.ResolutionAttrs{Name: a.name, Type: typ, Value: addr.String()}),
			kinds.IP.Obs(addr.String()))
	}
	return obs
}

// rcodeName prioritises NXDOMAIN, then either query's SERVFAIL, otherwise NODATA when no
// address exists.
func rcodeName(a, aaaa egress.DNSResult) string {
	switch {
	case a.RCode == egress.RCodeNXDomain:
		return "NXDOMAIN"
	case a.RCode == egress.RCodeServFail || aaaa.RCode == egress.RCodeServFail:
		return "SERVFAIL"
	}
	return "NODATA"
}

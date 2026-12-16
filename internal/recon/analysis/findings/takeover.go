package findings

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// evidence combines takeover signals into one finding per hostname or URL-only bucket target.
type evidence struct {
	types   map[string]bool
	details []string
	attrs   map[string]any
	refs    []kinds.Ref // the records the signals read
}

type evidenceSet map[string]*evidence

// add folds a signal into the target's finding. refs are the records that establish it.
func (s evidenceSet) add(target, typ, detail string, attrs map[string]any, refs ...kinds.Ref) {
	e := s[target]
	if e == nil {
		e = &evidence{types: map[string]bool{}, attrs: map[string]any{}}
		s[target] = e
	}
	e.types[typ] = true
	e.refs = append(e.refs, refs...)
	if !slices.Contains(e.details, detail) {
		e.details = append(e.details, detail)
	}
	for k, v := range attrs {
		if s, ok := v.(string); ok && s == "" {
			continue
		}
		if _, set := e.attrs[k]; !set {
			e.attrs[k] = v
		}
	}
}

// takeovers derives the takeover candidates: DNS evidence needs no query
// of its own, so it is derived under --passive too.
func (d *calc) takeovers() []Finding {
	ev := evidenceSet{}
	d.dnsTakeovers(ev)
	d.httpTakeovers(ev)
	d.missingStorage(ev)
	// last: they leave a name with claimable evidence to that evidence
	d.danglingAliases(ev)
	d.danglingAddresses(ev)
	var out []Finding
	for target, e := range ev {
		typ := strings.Join(slices.Sorted(maps.Keys(e.types)), ";")
		out = append(out, newFinding(Takeover, typ, Severity(Takeover, typ), target, strings.Join(e.details, "; "), e.attrs, e.refs...))
	}
	return out
}

// dnsTakeovers: a provider host that does not resolve (NXDOMAIN), matching a
// cname entry marked claimable.
func (d *calc) dnsTakeovers(ev evidenceSet) {
	nx := map[string]bool{}
	for _, r := range d.current(kinds.Unresolved) {
		if kinds.Unresolved.Attrs(r).RCode == "NXDOMAIN" {
			nx[r.Key] = true
		}
	}
	for _, ph := range d.in.Inv.ProviderHosts(d.in.Scope) {
		if ph.Evidence != "cname" || ph.Resolves || !ph.Entry.NXDomain || !nx[ph.Hostname] {
			continue
		}
		ev.add(ph.Hostname, "dns-nxdomain",
			fmt.Sprintf("%s is an alias of %s (%s %s), which does not exist and can be claimed", ph.Hostname, ph.CNAME, ph.Provider, ph.Service),
			map[string]any{"service": ph.Service, "cname": ph.CNAME, "provider": ph.Provider},
			d.chainRefs(ph.Hostname, ph.CNAME)...)
	}
}

// chainRefs names the unresolved record of the name and the resolution records of its CNAME chain
// to target.
func (d *calc) chainRefs(name, target string) []kinds.Ref {
	refs := []kinds.Ref{kinds.RefTo(kinds.Unresolved, name)}
	for _, r := range d.in.Inv.ChainTo(name, target) {
		refs = append(refs, resolutionRef(r))
	}
	return refs
}

// danglingAliases: a name whose alias leaves the input roots and leads to no address, once
// resolve has found that out. Nothing shows the target can be claimed, so it is a stale record
// and medium; a name the other takeover evidence already reports is left to it.
func (d *calc) danglingAliases(ev evidenceSet) {
	unresolved := map[string]bool{} // answered with no address; a SERVFAIL is no answer
	for _, r := range d.current(kinds.Unresolved) {
		if rc := kinds.Unresolved.Attrs(r).RCode; rc == "NXDOMAIN" || rc == "NODATA" {
			unresolved[r.Key] = true
		}
	}
	for _, a := range d.in.Inv.DanglingAliases(d.in.Scope) {
		if _, claimable := ev[a.Hostname]; claimable || !unresolved[a.Hostname] {
			continue
		}
		ev.add(a.Hostname, "dangling-alias",
			fmt.Sprintf("%s is an alias of %s, which leads to no address", a.Hostname, a.Target),
			map[string]any{"cname": a.Target, "provider": dnsname.Registrable(a.Target)},
			d.chainRefs(a.Hostname, a.Target)...)
	}
}

// danglingAddresses: an in-scope name whose own A or AAAA record holds the address of a cloud
// machine (inventory.CloudMachine) where nothing answers. The probe found no HTTP on port 80 and
// no HTTPS on 443, no other web service of the name answered and no port of its addresses is
// known to be open. The address may have been released, and the provider can lend it to another
// customer, who then serves the name. Nothing shows that it was, so it is low. A name the probe
// has not reached, as under --passive, has no evidence and no finding.
func (d *calc) danglingAddresses(ev evidenceSet) {
	silent := map[string]kinds.Ref{} // origin -> its no_web_service record
	for _, r := range d.current(kinds.NoWebService) {
		if d.vis.Shown(kinds.NoWebService, r) {
			silent[r.Key] = kinds.RefTo(kinds.NoWebService, r.Key)
		}
	}
	if len(silent) == 0 {
		return
	}
	served := map[string]bool{} // hosts with a web service
	for _, a := range d.serviceAttrs() {
		served[dnsname.Normalise(a.Host)] = true
	}
	// Addresses with a port nyx found open or a third party reports and nyx did not find closed.
	// These are read whether or not they are shown: an address that is not port-eligible, such as
	// most cloud machines', hides its ports, but they still show that something answers.
	open := map[netip.Addr]bool{}
	for _, r := range d.current(kinds.OpenPort) {
		if ap, ok := kinds.ParsePortKey(r.Key); ok {
			open[ap.Addr()] = true
		}
	}
	for _, r := range d.current(kinds.ReportedPort) {
		if ap, ok := kinds.ParsePortKey(r.Key); ok && !d.in.Inv.PortClosed(ap) {
			open[ap.Addr()] = true
		}
	}
	for _, h := range d.in.Inv.AddressHosts(d.in.Scope) {
		if _, seen := ev[h.Hostname]; seen || served[h.Hostname] || slices.ContainsFunc(h.Addrs, func(a netip.Addr) bool { return open[a] }) {
			continue
		}
		plain, okPlain := silent[weburl.Origin("http", h.Hostname, 80)]
		secure, okSecure := silent[weburl.Origin("https", h.Hostname, 443)]
		if !okPlain || !okSecure {
			continue
		}
		refs := []kinds.Ref{plain, secure}
		var where, providers, services []string
		for _, a := range h.Addrs {
			r, ok := d.in.Inv.CloudMachine(a)
			if !ok {
				continue
			}
			label := r.Provider
			if r.Service != "" {
				label += " " + r.Service
			}
			where = append(where, fmt.Sprintf("%s (%s)", a, label))
			providers = appendNew(providers, r.Provider)
			services = appendNew(services, label)
			refs = append(refs, d.answerRefs(h.Hostname, a)...)
		}
		if len(where) == 0 {
			continue
		}
		ev.add(h.Hostname, "dangling-address",
			fmt.Sprintf("%s has an address record to %s, where nothing answered HTTP on port 80 or HTTPS on 443 and no port is known to be open",
				h.Hostname, strings.Join(where, ", ")),
			map[string]any{"provider": strings.Join(providers, ";"), "service": strings.Join(services, ";")},
			refs...)
	}
}

// appendNew appends s to list unless it is empty or already there.
func appendNew(list []string, s string) []string {
	if s == "" || slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

// answerRefs names the resolution records of name's A or AAAA answers of a.
func (d *calc) answerRefs(name string, a netip.Addr) []kinds.Ref {
	var refs []kinds.Ref
	for _, r := range d.in.Inv.AnswersFor(a) {
		if r.Name == name {
			refs = append(refs, resolutionRef(r))
		}
	}
	return refs
}

// httpTakeovers: a provider-hosted service answering with its unclaimed-resource page.
func (d *calc) httpTakeovers(ev evidenceSet) {
	svcs := d.services()
	for _, r := range d.current(kinds.TakeoverHTTP) {
		a := kinds.TakeoverHTTP.Attrs(r)
		if _, ok := svcs[a.Service]; !ok {
			continue
		}
		ev.add(a.Host, "http-fingerprint",
			fmt.Sprintf("%s serves the page of an unclaimed %s resource (HTTP %d)", a.Service, a.ProviderService, a.Status),
			map[string]any{"service": a.ProviderService, "cname": a.CNAME, "provider": a.Provider},
			kinds.RefTo(kinds.TakeoverHTTP, r.Key))
	}
}

// missingStorage finds absent attributed buckets/accounts. CNAME references produce findings
// for their hostnames; URL-only references produce a bucket finding, downgraded to low when all
// are plain links.
func (d *calc) missingStorage(ev evidenceSet) {
	refs := d.storageAttr().References()
	missing := d.missingResources()
	if len(missing) == 0 {
		return
	}
	type use struct {
		cname []string // hostnames whose CNAME names it
		asset bool     // a page loads it, rather than only linking to it
	}
	uses := map[string]*use{}
	for _, ref := range refs {
		key := refKey(ref)
		if _, ok := missing[key]; !ok {
			continue
		}
		u := uses[key]
		if u == nil {
			u = &use{}
			uses[key] = u
		}
		switch ref.Via {
		case "cname":
			u.cname = append(u.cname, ref.From)
		case "link":
		default:
			u.asset = true
		}
	}
	for _, key := range slices.Sorted(maps.Keys(uses)) { // sorted: a name's details keep their order
		u := uses[key]
		label := strings.Replace(key, "|", ":", 1)
		if len(u.cname) > 0 {
			for _, h := range u.cname {
				ev.add(h, "storage-missing", fmt.Sprintf("%s is an alias of %s, which does not exist and can be claimed", h, label), nil, missing[key])
			}
			continue
		}
		detail := fmt.Sprintf("%s does not exist and can be claimed", label)
		typ := "storage-missing"
		if !u.asset {
			typ = "storage-missing-link"
		}
		ev.add(label, typ, detail, nil, missing[key])
	}
}

// refKey identifies the claimable resource: a bucket, or an Azure account. A missing Azure
// container alone is not claimable by outsiders.
func refKey(ref cloudstorage.Reference) string {
	if ref.Provider != cloudstorage.Azure {
		return cloudstorage.Key(ref.Provider, ref.Name, "")
	}
	return cloudstorage.AccountKey(ref.Name)
}

// missingResources are the storage keys known not to exist: a bucket, a
// container, or an Azure account (cloudstorage.AccountKey). Each maps to the record that says so.
func (d *calc) missingResources() map[string]kinds.Ref {
	out := map[string]kinds.Ref{}
	for _, r := range d.current(kinds.Storage) {
		if e := kinds.Storage.Attrs(r).Exists; e != nil && !*e { // known not to exist, not merely unknown
			out[r.Key] = kinds.RefTo(kinds.Storage, r.Key)
		}
	}
	for _, r := range d.current(kinds.StorageAccount) {
		if e := kinds.StorageAccount.Attrs(r).Exists; e != nil && !*e { // known not to exist
			out[cloudstorage.AccountKey(r.Key)] = kinds.RefTo(kinds.StorageAccount, r.Key)
		}
	}
	return out
}

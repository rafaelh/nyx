package findings

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/addrkind"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/scope"
)

// publicDatabases: an in-scope name whose CNAME chain passes through a managed database endpoint
// (provider.ClassDatabase) and that resolves to a public address. The provider gives such an
// endpoint a public address only when the database accepts connections from the internet, so the
// DNS answers are the evidence. It needs no query of its own, so it is derived under --passive
// too. One finding per name, from the first database endpoint along its chain.
func (d *calc) publicDatabases() []Finding {
	public := d.in.Public
	if public == nil {
		public = func(a netip.Addr) bool { return addrkind.Of(a) == addrkind.Public }
	}
	addrs := d.in.Inv.Addrs()
	done := map[string]bool{}
	var out []Finding
	for _, ph := range d.in.Inv.ProviderHosts(d.in.Scope) {
		if ph.Evidence != "cname" || ph.Entry.Class != provider.ClassDatabase || done[ph.Hostname] {
			continue
		}
		var pub []netip.Addr
		for _, a := range addrs[ph.Hostname] {
			if public(a) {
				pub = append(pub, a)
			}
		}
		if len(pub) == 0 {
			continue
		}
		done[ph.Hostname] = true
		slices.SortFunc(pub, netip.Addr.Compare)
		pub = slices.Compact(pub)
		var refs []kinds.Ref
		for _, r := range d.in.Inv.ChainTo(ph.Hostname, ph.CNAME) {
			refs = append(refs, resolutionRef(r))
		}
		list := make([]string, len(pub))
		for i, a := range pub {
			list[i] = a.String()
			for _, r := range d.in.Inv.AnswersFor(a) {
				if r.Name == ph.Hostname {
					refs = append(refs, resolutionRef(r))
				}
			}
		}
		noun := "the public address"
		if len(list) > 1 {
			noun = "the public addresses"
		}
		detail := fmt.Sprintf("%s is an alias of %s (%s %s), which resolves to %s %s. The provider gives a database a public address only when it accepts connections from the internet",
			ph.Hostname, ph.CNAME, ph.Provider, ph.Service, noun, strings.Join(list, ", "))
		attrs := map[string]any{"hostname": ph.Hostname, "provider": ph.Provider, "service": ph.Service, "cname": ph.CNAME, "addresses": list}
		out = append(out, newFinding(Exposure, "public-database", Severity(Exposure, "public-database"), ph.Hostname, detail, attrs, refs...))
	}
	return out
}

// nonProduction derives one finding per named host whose name marks a non-production
// environment (dnsname.NonProduction), such as qa.example.com, and that answered HTTP 200 from the
// internet on one of its web services, bot challenges aside. A name that exists only through a
// wildcard is no host of its own and is left out. The evidence is the services that answered.
func (d *calc) nonProduction() []Finding {
	attrs := d.serviceAttrs()
	wo := d.in.Inv.WildcardOnly()
	byHost := map[string][]string{} // host -> the keys of its services that answered 200
	for key, a := range attrs {
		if a.Status != 200 || a.Challenge != "" || wo[a.Host] || dnsname.NonProduction(a.Host) == "" {
			continue
		}
		if _, isIP := input.IPLiteral(a.Host); isIP {
			continue
		}
		byHost[a.Host] = append(byHost[a.Host], key)
	}
	var out []Finding
	for host, keys := range byHost {
		slices.Sort(keys)
		refs := make([]kinds.Ref, len(keys))
		for i, k := range keys {
			refs[i] = kinds.RefTo(kinds.WebService, k)
		}
		detail := fmt.Sprintf("%s has the non-production word %q in its name and answers HTTP 200 from the internet at %s. "+
			"Test and staging systems often run debug or development settings, test accounts or older builds; "+
			"check whether it should be public", host, dnsname.NonProduction(host), strings.Join(keys, ", "))
		out = append(out, newFinding(Exposure, "non-production", Severity(Exposure, "non-production"), host, detail,
			map[string]any{"hostname": host}, refs...))
	}
	return out
}

// firebaseReadable derives one finding per in-scope hostname with a page or script that names a
// Firebase Realtime Database anyone can read. It lists each such database with the first page or
// script of that hostname, by URL, that names it. A page reached by IP address has no
// hostname to report.
func (d *calc) firebaseReadable() []Finding {
	databases := map[string]kinds.FirebaseDatabaseAttrs{}
	for _, r := range d.current(kinds.FirebaseDatabase) {
		// A database whose own host is now in scope or excluded is no longer asked, so what it
		// answered before is not reported.
		if c := d.in.Scope.ClassifyHost(r.Key).Class; c == scope.InScope || c == scope.Excluded {
			continue
		}
		if a := kinds.FirebaseDatabase.Attrs(r); a.Readable {
			databases[r.Key] = a
		}
	}
	if len(databases) == 0 {
		return nil
	}
	type hostRefs struct {
		refs  []kinds.Ref
		first map[string]string // database -> the first page that names it, by URL
	}
	byHost := map[string]*hostRefs{} // by the page's hostname
	for _, r := range d.current(kinds.FirebaseRef) {
		a := kinds.FirebaseRef.Attrs(r)
		if _, ok := databases[a.Database]; !ok || !d.vis.Shown(kinds.FirebaseRef, r) {
			continue
		}
		if _, isIP := input.IPLiteral(a.PageHost); isIP {
			continue
		}
		h := byHost[a.PageHost]
		if h == nil {
			h = &hostRefs{first: map[string]string{}}
			byHost[a.PageHost] = h
		}
		h.refs = append(h.refs, kinds.RefTo(kinds.FirebaseRef, r.Key))
		if u, seen := h.first[a.Database]; !seen || a.Page < u {
			h.first[a.Database] = a.Page
		}
	}
	var out []Finding
	for host, h := range byHost {
		var list []string
		for _, database := range slices.Sorted(maps.Keys(h.first)) {
			h.refs = append(h.refs, kinds.RefTo(kinds.FirebaseDatabase, database))
			empty := ""
			if databases[database].Empty {
				empty = ", no data present"
			}
			list = append(list, fmt.Sprintf("%s (named by %s%s)", database, h.first[database], empty))
		}
		detail := fmt.Sprintf("%s names Firebase Realtime Databases that anyone can read: %s", host, strings.Join(list, "; "))
		attrs := map[string]any{"hostname": host, "provider": "gcp", "service": "Firebase Realtime Database"}
		out = append(out, newFinding(Exposure, "firebase-readable", Severity(Exposure, "firebase-readable"), host, detail, attrs, h.refs...))
	}
	return out
}

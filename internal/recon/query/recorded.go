package query

import (
	"net/netip"
	"net/url"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// recorded is what the engagement holds a current record of: the names and the addresses a query
// answers from the records, not from the inputs alone.
type recorded struct {
	names     map[string]bool // a hostname, root or unresolved name
	hostnames map[string]bool // a hostname record
	roots     map[string]bool // a root record or an input root
	addrs     map[netip.Addr]bool
	netblocks map[netip.Prefix]bool
}

func newRecorded(records map[string][]store.Record, b *run.Built, roots []string) recorded {
	r := recorded{names: map[string]bool{}, hostnames: map[string]bool{}, roots: map[string]bool{},
		addrs: map[netip.Addr]bool{}, netblocks: map[netip.Prefix]bool{}}
	current := func(k kinds.Named, f func(store.Record)) {
		for _, rec := range records[k.Name()] {
			if rec.Current {
				f(rec)
			}
		}
	}
	name := func(set map[string]bool) func(store.Record) {
		return func(rec store.Record) {
			n := dnsname.Normalise(rec.Key)
			r.names[n], set[n] = true, true
		}
	}
	current(kinds.Hostname, name(r.hostnames))
	current(kinds.Root, name(r.roots))
	current(kinds.Unresolved, name(map[string]bool{}))
	// The host of a storage reference is a name nyx knows, though no record of its own holds it.
	current(kinds.StorageRef, func(rec store.Record) {
		if u, err := url.Parse(kinds.StorageRef.Attrs(rec).URL); err == nil && u.Hostname() != "" {
			r.names[dnsname.Normalise(u.Hostname())] = true
		}
	})
	current(kinds.FirebaseRef, func(rec store.Record) { // likewise a Firebase database's host
		r.names[dnsname.Normalise(kinds.FirebaseRef.Attrs(rec).Database)] = true
	})
	for _, root := range roots {
		n := dnsname.Normalise(root)
		r.names[n], r.roots[n] = true, true
	}
	addr := func(rec store.Record) {
		if a, ok := ipaddr.Parse(rec.Key); ok {
			r.addrs[a] = true
		}
	}
	current(kinds.IP, addr)
	current(kinds.IPOwner, addr)
	for _, as := range b.Inv.Addrs() {
		for _, a := range as {
			r.addrs[a] = true
		}
	}
	current(kinds.Netblock, func(rec store.Record) {
		if p, ok := ipaddr.ParsePrefix(rec.Key); ok {
			r.netblocks[p.Masked()] = true
		}
	})
	return r
}

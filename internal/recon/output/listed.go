package output

import (
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/scope"
)

// Listed returns the rule for whether a record of the kind has a row as that kind in the output
// files, current or not. changes.csv compares the rows it accepts, so a change is reported when a
// file gains or loses a row:
//
//   - A record of an ordinary kind is listed while Visibility shows it. A superseded kind's record
//     is not listed when a record of the kind that replaces it, current or not, has its key.
//   - An entity is listed where it is placed: in scope, as a candidate or as excluded. In scope,
//     some are listed as another kind instead (see listedInScope).
func (s Snapshot) Listed(kind kinds.Named) func(store.Record) bool {
	vis := s.vis()
	k, _ := kinds.Get(kind.Name())
	if !k.Entity() {
		replaced := kinds.SupersedingKeys(s.Records, k)
		return func(r store.Record) bool { return !replaced[r.Key] && vis.Shown(kind, r) }
	}
	inScope := s.listedInScope(kind)
	return func(r store.Record) bool {
		class, placed := vis.Placement(kind, r)
		return placed && (class != scope.InScope || inScope(r.Key))
	}
}

// listedInScope returns whether an in-scope entity of the kind, named by its key, is listed as
// that kind. A hostname that resolves only through a wildcard is listed in wildcard-excluded.txt,
// not as a host. A netblock is listed in scope.csv only when an ASN input brought it in; any other
// is an input and is listed as one.
func (s Snapshot) listedInScope(kind kinds.Named) func(key string) bool {
	switch kind.Name() {
	case kinds.Hostname.Name():
		wo := s.Inv.WildcardOnly()
		return func(key string) bool { return !wo[key] }
	case kinds.Netblock.Name():
		return func(key string) bool { _, ok := s.ASNNetblocks[key]; return ok }
	}
	return func(string) bool { return true }
}

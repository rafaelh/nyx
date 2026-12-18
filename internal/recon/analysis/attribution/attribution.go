// Package attribution decides which cloud-storage buckets are the engagement's, from stored
// evidence, scope, inventory and inputs, without I/O. A bucket is attributed when an in-scope
// name's CNAME or an in-scope page references it. A bucket that only an input's guessed names
// reach is not known to be the organisation's. The storage procedure checks the referenced
// buckets, the findings package reports their exposure, and storage-unattributed.csv lists the
// guessed ones nothing references.
package attribution

import (
	"cmp"
	"slices"

	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/scope"
)

// Input is the evidence attribution reads. Records is called only for the kinds needed.
type Input struct {
	Scope   *scope.Scope
	Inv     *inventory.Inventory
	Records func(kinds.Named) []store.Record
	// Vis, if set, is the Visibility of Scope and Inv to reuse.
	Vis *kinds.Visibility
	// Roots and Orgs are the stored engagement inputs, and MaxNames the storage.max_names
	// setting, from which the guessed names come. Only GeneratedFrom reads them.
	Roots, Orgs []string
	MaxNames    int
}

// Storage answers attribution questions about one Input, computing each index once.
type Storage struct {
	in   Input
	refs []cloudstorage.Reference // see References

	by      map[string][]string // see ReferencedBy
	guessed map[string][]string // see GeneratedFrom
	objects map[string][]object // see Public and PublicObjects
}

// object is a current storage_object record: its key and whether its anonymous HEAD succeeded.
type object struct {
	key    string
	public bool
}

// New returns the attribution of in.
func New(in Input) *Storage {
	if in.Vis == nil {
		in.Vis = kinds.NewVisibility(in.Scope, in.Inv)
	}
	return &Storage{in: in}
}

// References are the sorted, unique storage references from the CNAMEs of in-scope names that
// are not wildcard-only (inventory.CNAMEs) and from the current storage references of in-scope
// pages.
func (s *Storage) References() []cloudstorage.Reference {
	if s.refs != nil {
		return s.refs
	}
	out := []cloudstorage.Reference{}
	for name, target := range s.in.Inv.CNAMEs(s.in.Scope) {
		if ref, ok := cloudstorage.ParseCNAME(name, target); ok {
			out = append(out, cloudstorage.Reference{Ref: ref, Via: "cname", From: name})
		}
	}
	for _, r := range s.in.Records(kinds.StorageRef) {
		if !r.Current || !s.in.Vis.Shown(kinds.StorageRef, r) {
			continue
		}
		a := kinds.StorageRef.Attrs(r)
		out = append(out, cloudstorage.Reference{
			Provider: a.Provider, Name: a.Name, Container: a.Container, Object: a.Object,
			Via: a.Via, From: a.Page,
		})
	}
	slices.SortFunc(out, refCompare)
	s.refs = slices.Compact(out)
	return s.refs
}

func refCompare(a, b cloudstorage.Reference) int {
	return cmp.Or(cmp.Compare(a.Provider, b.Provider), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Container, b.Container),
		cmp.Compare(a.Object, b.Object), cmp.Compare(a.Via, b.Via), cmp.Compare(a.From, b.From))
}

// bucketKey attributes Azure containers at account level; other providers use bucket identity.
func bucketKey(provider, name string) string { return cloudstorage.Key(provider, name, "") }

// Attributed reports whether a reference names the bucket, or for Azure the account.
func (s *Storage) Attributed(provider, name string) bool {
	return len(s.ReferencedBy(provider, name)) > 0
}

// ReferencedBy lists, in reference order, the names and pages that reference the bucket, or for
// Azure the account.
func (s *Storage) ReferencedBy(provider, name string) []string {
	if s.by == nil {
		s.by = map[string][]string{}
		seen := map[[2]string]bool{}
		for _, r := range s.References() {
			k := bucketKey(r.Provider, r.Name)
			if p := [2]string{k, r.From}; !seen[p] {
				seen[p] = true
				s.by[k] = append(s.by[k], r.From)
			}
		}
	}
	return s.by[bucketKey(provider, name)]
}

// GeneratedFrom lists the inputs whose guessed names include the bucket, or for Azure the
// account.
func (s *Storage) GeneratedFrom(provider, name string) []string {
	if s.guessed == nil {
		s.guessed = map[string][]string{}
		seen := map[[2]string]bool{}
		for input, g := range cloudstorage.InputGuesses(s.in.Roots, s.in.Orgs, s.in.MaxNames) {
			k := bucketKey(g.Provider, g.Name)
			if p := [2]string{k, input}; !seen[p] {
				seen[p] = true
				s.guessed[k] = append(s.guessed[k], input)
			}
		}
	}
	return s.guessed[bucketKey(provider, name)]
}

// index reads the current storage_object records once, by the bucket each belongs to.
func (s *Storage) index() {
	if s.objects != nil {
		return
	}
	s.objects = map[string][]object{}
	for _, r := range s.in.Records(kinds.StorageObject) {
		if r.Current {
			a := kinds.StorageObject.Attrs(r)
			s.objects[a.Bucket] = append(s.objects[a.Bucket], object{key: r.Key, public: a.Public})
		}
	}
}

// Public is the cloudstorage.PublicState of the storage record keyed key, from the anonymous
// HEADs of its known objects (the current storage_object records).
func (s *Storage) Public(key string) string {
	s.index()
	var public []bool
	for _, o := range s.objects[key] {
		public = append(public, o.public)
	}
	return cloudstorage.PublicState(public)
}

// PublicObjects are the keys of the storage_object records that decide Public(key): the objects
// that answered anonymously, or, when none did, every object checked.
func (s *Storage) PublicObjects(key string) []string {
	s.index()
	var open, all []string
	for _, o := range s.objects[key] {
		all = append(all, o.key)
		if o.public {
			open = append(open, o.key)
		}
	}
	if len(open) > 0 {
		return open
	}
	return all
}

// Exposure is what an existing bucket shows to anyone: "listable", "public" (an object is
// readable), "exists" for an attributed bucket that shows neither, or "" for a private bucket
// nothing references, which is not an exposure. It is the type of the bucket's storage or
// storage-unattributed finding.
func Exposure(listable bool, public string, attributed bool) string {
	switch {
	case listable:
		return "listable"
	case public == "yes":
		return "public"
	case attributed:
		return "exists"
	}
	return ""
}

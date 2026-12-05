package findings

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"

	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// References collects sorted, unique storage references from the CNAMEs of in-scope names that
// are not wildcard-only (inventory.CNAMEs) and from in-scope pages. A reference establishes bucket/container attribution.
func References(in Input) []cloudstorage.Reference {
	return newCalc(in).references()
}

// references computes References once per calc.
func (d *calc) references() []cloudstorage.Reference {
	if d.refs != nil {
		return d.refs
	}
	out := []cloudstorage.Reference{}
	for name, target := range d.in.Inv.CNAMEs(d.in.Scope) {
		if ref, ok := cloudstorage.ParseCNAME(name, target); ok {
			out = append(out, cloudstorage.Reference{Ref: ref, Via: "cname", From: name})
		}
	}
	for _, r := range d.current(kinds.StorageRef) {
		if !d.vis.Shown(kinds.StorageRef, r) {
			continue
		}
		a := kinds.StorageRef.Attrs(r)
		out = append(out, cloudstorage.Reference{
			Provider: a.Provider, Name: a.Name, Container: a.Container, Object: a.Object,
			Via: a.Via, From: a.Page,
		})
	}
	slices.SortFunc(out, refCompare)
	d.refs = slices.Compact(out)
	return d.refs
}

func refCompare(a, b cloudstorage.Reference) int {
	return cmp.Or(cmp.Compare(a.Provider, b.Provider), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Container, b.Container),
		cmp.Compare(a.Object, b.Object), cmp.Compare(a.Via, b.Via), cmp.Compare(a.From, b.From))
}

// StorageAttr records references, guessing inputs, public state and any severity used by
// storage-unattributed.csv.
type StorageAttr struct {
	Attributed    bool
	GeneratedFrom []string
	Public        string
	Severity      string
}

// attribution maps each storage record key, current or not, to its StorageAttr.
func (d *calc) attribution() map[string]StorageAttr {
	attributed, guessed, public := attributedSet(d.references()), d.guessed(), d.publicStates()
	out := map[string]StorageAttr{}
	for _, r := range d.in.Records(kinds.Storage) {
		sa := kinds.Storage.Attrs(r)
		k := bucketKey(sa.Provider, sa.Name)
		a := StorageAttr{Attributed: attributed[k], GeneratedFrom: guessed[k], Public: cloudstorage.PublicState(public[r.Key])}
		if typ := storageType(isTrue(sa.Listable), a.Public, a.Attributed); typ != "" && !a.Attributed {
			a.Severity = Severity(StorageUnattributed, typ)
		}
		out[r.Key] = a
	}
	return out
}

// bucketKey attributes Azure containers at account level; other providers use bucket identity.
func bucketKey(provider, name string) string { return cloudstorage.Key(provider, name, "") }

// attributedSet is the set of referenced buckets, by bucketKey.
func attributedSet(refs []cloudstorage.Reference) map[string]bool {
	set := map[string]bool{}
	for _, r := range refs {
		set[bucketKey(r.Provider, r.Name)] = true
	}
	return set
}

// guessed lists, per guessed bucketKey, the inputs that generate it.
func (d *calc) guessed() map[string][]string {
	out := map[string][]string{}
	for input, g := range cloudstorage.InputGuesses(d.in.Roots, d.in.Orgs, d.in.Settings.Storage.MaxNames) {
		k := bucketKey(g.Provider, g.Name)
		if !slices.Contains(out[k], input) {
			out[k] = append(out[k], input)
		}
	}
	return out
}

// publicStates maps a storage record key to the results of the anonymous HEADs
// of its known objects (the storage_object records), for cloudstorage.PublicState.
func (d *calc) publicStates() map[string][]bool {
	if d.public != nil {
		return d.public
	}
	d.public = map[string][]bool{}
	for _, r := range d.current(kinds.StorageObject) {
		a := kinds.StorageObject.Attrs(r)
		d.public[a.Bucket] = append(d.public[a.Bucket], a.Public)
	}
	return d.public
}

// storageType is the finding type of an existing bucket, or "" when it is not a
// finding (a private guessed bucket).
func storageType(listable bool, public string, attributed bool) string {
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

// storageRisk is the storage risk file, whose list columns the storage findings fill.
var storageRisk = schema.MustLookup(schema.RiskFile(Storage))

// storage derives the attributed and unattributed storage findings (the
// takeovers of missing buckets are takeovers()).
func (d *calc) storage() []Finding {
	refs := d.references()
	attributed := attributedSet(refs)
	public := d.publicStates()
	referencedBy := map[string][]string{}
	for _, r := range refs {
		k := bucketKey(r.Provider, r.Name)
		if !slices.Contains(referencedBy[k], r.From) {
			referencedBy[k] = append(referencedBy[k], r.From)
		}
	}
	var out []Finding
	for _, r := range d.current(kinds.Storage) {
		a := kinds.Storage.Attrs(r)
		if !isTrue(a.Exists) {
			continue
		}
		provider, name, container := a.Provider, a.Name, a.Container
		listable := isTrue(a.Listable)
		pub := cloudstorage.PublicState(public[r.Key])
		attr := attributed[bucketKey(provider, name)]
		typ := storageType(listable, pub, attr)
		if typ == "" {
			continue
		}
		category := Storage
		if !attr {
			category = StorageUnattributed
		}
		url := cloudstorage.Ref{Provider: provider, Name: name, Container: container}.URL("")
		by := referencedBy[bucketKey(provider, name)]
		if len(by) > 5 {
			by = by[:5]
		}
		listableCell := "" // unknown
		if a.Listable != nil {
			listableCell = strconv.FormatBool(*a.Listable)
		}
		out = append(out, newFinding(category, typ, Severity(category, typ), url,
			fmt.Sprintf("%s bucket %s is %s", provider, url, typ),
			map[string]any{
				"provider": provider, "name": name, "url": url, "exists": "true", "public": pub, "listable": listableCell,
				"object_count": a.ObjectCount, "first_keys": storageRisk.Join("first_keys", a.FirstKeys),
				"referenced_by": storageRisk.Join("referenced_by", by),
			}))
	}
	return out
}

package findings

import (
	"fmt"
	"strconv"

	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/recon/analysis/attribution"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// storageAttr is the storage attribution of the calculation's input, made once per calc.
func (d *calc) storageAttr() *attribution.Storage {
	if d.attr == nil {
		d.attr = attribution.New(attribution.Input{Scope: d.in.Scope, Inv: d.in.Inv, Records: d.in.Records, Vis: d.vis})
	}
	return d.attr
}

// storageRisk is the storage risk file, whose list columns the storage findings fill.
var storageRisk = schema.MustLookup(schema.RiskFile(Storage))

// storage derives the attributed and unattributed storage findings (the
// takeovers of missing buckets are takeovers()).
func (d *calc) storage() []Finding {
	at := d.storageAttr()
	var out []Finding
	for _, r := range d.current(kinds.Storage) {
		a := kinds.Storage.Attrs(r)
		if !isTrue(a.Exists) {
			continue
		}
		provider, name, container := a.Provider, a.Name, a.Container
		pub := at.Public(r.Key)
		attr := at.Attributed(provider, name)
		typ := attribution.Exposure(isTrue(a.Listable), pub, attr)
		if typ == "" {
			continue
		}
		category := Storage
		if !attr {
			category = StorageUnattributed
		}
		url := cloudstorage.Ref{Provider: provider, Name: name, Container: container}.URL("")
		by := at.ReferencedBy(provider, name)
		if len(by) > 5 {
			by = by[:5]
		}
		listableCell := "" // unknown
		if a.Listable != nil {
			listableCell = strconv.FormatBool(*a.Listable)
		}
		evidence := []kinds.Ref{kinds.RefTo(kinds.Storage, r.Key)}
		for _, key := range at.PublicObjects(r.Key) {
			evidence = append(evidence, kinds.RefTo(kinds.StorageObject, key))
		}
		out = append(out, newFinding(category, typ, Severity(category, typ), url,
			fmt.Sprintf("%s bucket %s is %s", provider, url, typ),
			map[string]any{
				"provider": provider, "name": name, "url": url, "exists": "true", "public": pub, "listable": listableCell,
				"object_count": a.ObjectCount, "first_keys": storageRisk.Join("first_keys", a.FirstKeys),
				"referenced_by": storageRisk.Join("referenced_by", by),
			}, evidence...))
	}
	return out
}

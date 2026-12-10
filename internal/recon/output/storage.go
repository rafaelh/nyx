package output

import (
	"strconv"

	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/recon/analysis/attribution"
	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

var storageUnattributedFile = schema.MustLookup("storage-unattributed.csv")

// storageUnattributedRows lists existing storage that nothing in scope references but an input's
// guessed names reach. Public or listable storage is a low finding; private storage is listed
// without one.
func storageUnattributedRows(s Snapshot) []Row {
	in := engagement.ParseInputs(s.Inputs)
	at := attribution.New(attribution.Input{Scope: s.Scope, Inv: s.Inv, Vis: s.vis(),
		Records: s.of,
		Roots:   in.Roots, Orgs: in.Orgs, MaxNames: s.StorageMaxNames})
	var rows []Row
	for _, r := range s.of(kinds.Storage) {
		a := kinds.Storage.Attrs(r)
		if a.Exists == nil || !*a.Exists || at.Attributed(a.Provider, a.Name) {
			continue
		}
		from := at.GeneratedFrom(a.Provider, a.Name)
		if len(from) == 0 {
			continue
		}
		listable := ""
		if a.Listable != nil {
			listable = strconv.FormatBool(*a.Listable)
		}
		public := at.Public(r.Key)
		f := storageUnattributedFile
		rows = append(rows, recordRow(r, bindCells(f, map[string]string{
			"provider": a.Provider, "name": a.Name,
			"url":    cloudstorage.Ref{Provider: a.Provider, Name: a.Name, Container: a.Container}.URL(""),
			"exists": "true", "public": public, "listable": listable, "object_count": a.ObjectCount,
			"first_keys": f.Join("first_keys", a.FirstKeys), "generated_from": f.Join("generated_from", from),
			"severity": findings.Severity(findings.StorageUnattributed, attribution.Exposure(listable == "true", public, false)),
		})...))
	}
	return rows
}

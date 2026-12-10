package output_test

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// storageSnapshot shows recs for the inputs example.com and Acme, where static.example.com's
// CNAME references the S3 bucket acme-assets.
func storageSnapshot(recs map[string][]store.Record) output.Snapshot {
	s := snapshot(recs)
	s.Inv = inventory.New(inventory.Data{Roots: []string{"example.com"},
		Hosts:       []inventory.Host{{Name: "static.example.com"}},
		Resolutions: []inventory.Resolution{{Name: "static.example.com", Type: "CNAME", Value: "acme-assets.s3.amazonaws.com"}},
	}, provider.Default())
	s.Vis = kinds.NewVisibility(s.Scope, s.Inv)
	s.Inputs = []store.Input{{Kind: "root", Value: "example.com"}, {Kind: "org", Value: "Acme"}}
	s.StorageMaxNames = 50
	return s
}

// storage-unattributed.csv lists existing buckets that no reference attributes and an input's
// guesses reach. A listable or public one carries its low finding's severity.
func TestStorageUnattributedFile(t *testing.T) {
	t.Parallel()
	st := func(key string, kv ...any) store.Record { return srec("storage", key, true, kv...) }
	snap := storageSnapshot(map[string][]store.Record{
		"storage": {
			st("s3|example-backup", "provider", "s3", "name", "example-backup", "container", "", "exists", true, "listable", true, "object_count", "1000+", "first_keys", []any{"a", "b"}),
			st("gcs|acme-dev", "provider", "gcs", "name", "acme-dev", "container", "", "exists", true, "listable", false),
			st("s3|acme-assets", "provider", "s3", "name", "acme-assets", "container", "", "exists", true, "listable", true),
			st("s3|example-gone", "provider", "s3", "name", "example-gone", "container", "", "exists", false),
			st("s3|unrelated-backup", "provider", "s3", "name", "unrelated-backup", "container", "", "exists", true, "listable", true),
			st("azure|example/media", "provider", "azure", "name", "example", "container", "media", "exists", true, "listable", false),
		},
		"storage_object": {srec("storage_object", "gcs|acme-dev/x", true, "bucket", "gcs|acme-dev", "public", true)},
	})
	f := file(t, "storage-unattributed.csv")
	if !slices.Equal(f.Columns, []string{"provider", "name", "url", "exists", "public", "listable", "object_count", "first_keys", "generated_from", "severity"}) {
		t.Errorf("columns = %v", f.Columns)
	}
	byName := map[string]map[string]string{}
	for _, r := range f.Rows(snap) {
		m := cellMap(f, r)
		byName[m["name"]] = m
	}
	// acme-assets is referenced, example-gone does not exist, and no input guesses unrelated-backup.
	if len(byName) != 3 || byName["acme-assets"] != nil || byName["example-gone"] != nil || byName["unrelated-backup"] != nil {
		t.Fatalf("rows = %v", byName)
	}
	b := byName["example-backup"]
	if b["url"] != "https://s3.amazonaws.com/example-backup" || b["listable"] != "true" || b["object_count"] != "1000+" || b["first_keys"] != "a;b" ||
		b["generated_from"] != "example.com" || b["severity"] != "low" || b["public"] != "unknown" || b["exists"] != "true" {
		t.Errorf("listable = %v", b)
	}
	if d := byName["acme-dev"]; d["public"] != "yes" || d["severity"] != "low" || d["generated_from"] != "Acme" {
		t.Errorf("public = %v", d)
	}
	// A private bucket is listed, but is not a finding.
	if p := byName["example"]; p == nil || p["severity"] != "" || p["url"] != "https://example.blob.core.windows.net/media" {
		t.Errorf("private azure = %v", p)
	}
}

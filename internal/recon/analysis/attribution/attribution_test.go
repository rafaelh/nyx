package attribution_test

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/analysis/attribution"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
	fx "github.com/rafaelh/nyx/internal/testkit/fixture"
)

func rec(kind, key string, current bool, kv ...any) store.Record {
	a := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		a[kv[i].(string)] = kv[i+1]
	}
	return store.Record{Kind: kind, Key: key, Current: current, Attrs: a}
}

// storageRef is a current reference from a page of www.example.com.
func storageRef(page, url, provider, name, container string) store.Record {
	return rec("storage_ref", page+"|"+url, true, "provider", provider, "name", name, "container", container,
		"page", page, "page_host", "www.example.com", "via", "asset")
}

// world is example.com with acme.com as a second root and Acme as an organisation:
// static.example.com's CNAME names an S3 bucket, and an in-scope page loads an Azure container.
func world(t *testing.T, recs ...store.Record) *attribution.Storage {
	t.Helper()
	hosts := []inventory.Host{{Name: "static.example.com"}, {Name: "www.example.com"}, {Name: "files.example.com"}}
	res := []inventory.Resolution{
		{Name: "static.example.com", Type: "CNAME", Value: "acme-assets.s3.amazonaws.com"},
		{Name: "files.example.com", Type: "CNAME", Value: "acme-assets.s3.amazonaws.com"},
	}
	inv := inventory.New(inventory.Data{Hosts: hosts, Resolutions: res, Roots: []string{"example.com"}}, provider.Default())
	sc := fx.Scope(t, "example.com").Inventory(inv).Build()
	byKind := map[string][]store.Record{}
	for _, r := range recs {
		byKind[r.Kind] = append(byKind[r.Kind], r)
	}
	return attribution.New(attribution.Input{Scope: sc, Inv: inv,
		Records: func(k kinds.Named) []store.Record { return byKind[k.Name()] },
		Roots:   []string{"example.com", "acme.com"}, Orgs: []string{"Acme"}, MaxNames: 50})
}

// References come from in-scope CNAMEs and current page references, sorted and unique; a
// reference that is no longer current is left out.
func TestReferences(t *testing.T) {
	t.Parallel()
	page := "https://www.example.com/"
	ref := storageRef(page, "https://acctone.blob.core.windows.net/media/a.png", cloudstorage.Azure, "acctone", "media")
	gone := storageRef(page, "https://old.s3.amazonaws.com/x", cloudstorage.S3, "old", "")
	gone.Current = false
	s := world(t, ref, ref, gone)
	var got []string
	for _, r := range s.References() {
		got = append(got, r.Provider+"|"+r.Name+"|"+r.Container+"|"+r.Via+"|"+r.From)
	}
	want := []string{
		"azure|acctone|media|asset|" + page,
		"s3|acme-assets||cname|files.example.com",
		"s3|acme-assets||cname|static.example.com",
	}
	if !slices.Equal(got, want) {
		t.Errorf("references = %q, want %q", got, want)
	}
}

// A reference attributes a bucket, and an Azure container's reference its whole account.
func TestAttributed(t *testing.T) {
	t.Parallel()
	s := world(t, storageRef("https://www.example.com/", "https://acctone.blob.core.windows.net/media/a.png",
		cloudstorage.Azure, "acctone", "media"))
	if by := s.ReferencedBy(cloudstorage.S3, "acme-assets"); !slices.Equal(by, []string{"files.example.com", "static.example.com"}) {
		t.Errorf("acme-assets is referenced by %q", by)
	}
	for _, c := range []struct {
		provider, name string
		want           bool
	}{
		{cloudstorage.S3, "acme-assets", true},
		{cloudstorage.Azure, "acctone", true},
		{cloudstorage.S3, "example-backup", false},
		{cloudstorage.GCS, "acme-assets", false}, // the reference names an S3 bucket
	} {
		if got := s.Attributed(c.provider, c.name); got != c.want {
			t.Errorf("Attributed(%s, %s) = %v, want %v", c.provider, c.name, got, c.want)
		}
	}
}

// GeneratedFrom names each input whose guesses reach the bucket, roots before organisations.
func TestGeneratedFrom(t *testing.T) {
	t.Parallel()
	s := world(t)
	for _, c := range []struct {
		provider, name string
		want           []string
	}{
		{cloudstorage.S3, "example-backup", []string{"example.com"}},
		{cloudstorage.S3, "acme-backup", []string{"acme.com", "Acme"}},
		{cloudstorage.S3, "unrelated-backup", nil},
	} {
		if got := s.GeneratedFrom(c.provider, c.name); !slices.Equal(got, c.want) {
			t.Errorf("GeneratedFrom(%s, %s) = %q, want %q", c.provider, c.name, got, c.want)
		}
	}
	none := attribution.New(attribution.Input{Scope: fx.Scope(t, "example.com").Build(),
		Inv:     inventory.New(inventory.Data{}, provider.Default()),
		Records: func(kinds.Named) []store.Record { return nil }, Roots: []string{"example.com"}})
	if got := none.GeneratedFrom(cloudstorage.S3, "example"); got != nil {
		t.Errorf("with no names allowed, GeneratedFrom = %q", got)
	}
}

// Public is yes when any current object HEAD succeeded, no when all were refused, and unknown
// without one.
func TestPublic(t *testing.T) {
	t.Parallel()
	obj := func(bucket, key string, public, current bool) store.Record {
		return rec("storage_object", bucket+"/"+key, current, "bucket", bucket, "public", public)
	}
	s := world(t,
		obj("s3|open", "a", false, true), obj("s3|open", "b", true, true),
		obj("s3|shut", "a", false, true),
		obj("s3|stale", "a", true, false))
	for key, want := range map[string]string{"s3|open": "yes", "s3|shut": "no", "s3|stale": "unknown", "s3|none": "unknown"} {
		if got := s.Public(key); got != want {
			t.Errorf("Public(%s) = %s, want %s", key, got, want)
		}
	}
}

// PublicObjects are the objects that decide Public: the ones that answered when any did, every
// current one when none did, and none without one.
func TestPublicObjects(t *testing.T) {
	t.Parallel()
	obj := func(bucket, key string, public, current bool) store.Record {
		return rec("storage_object", bucket+"/"+key, current, "bucket", bucket, "public", public)
	}
	s := world(t,
		obj("s3|open", "a", false, true), obj("s3|open", "b", true, true),
		obj("s3|shut", "a", false, true), obj("s3|shut", "b", false, true),
		obj("s3|stale", "a", true, false))
	for key, want := range map[string][]string{
		"s3|open": {"s3|open/b"}, "s3|shut": {"s3|shut/a", "s3|shut/b"}, "s3|stale": nil, "s3|none": nil,
	} {
		if got := s.PublicObjects(key); !slices.Equal(got, want) {
			t.Errorf("PublicObjects(%s) = %v, want %v", key, got, want)
		}
	}
}

func TestExposure(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		listable   bool
		public     string
		attributed bool
		want       string
	}{
		{true, "no", false, "listable"},
		{false, "yes", false, "public"},
		{false, "unknown", true, "exists"},
		{false, "no", false, ""},
	} {
		if got := attribution.Exposure(c.listable, c.public, c.attributed); got != c.want {
			t.Errorf("Exposure(%v, %s, %v) = %q, want %q", c.listable, c.public, c.attributed, got, c.want)
		}
	}
}

package kinds_test

import (
	"maps"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// The public code-mention kind replaces the legacy one, which keeps its stored name, and the two
// share every label and attribute name.
func TestCodeMention_TheLegacyKindIsSuperseded(t *testing.T) {
	t.Parallel()
	if got := kinds.CodeMention.Name(); got != "public_code_mention" {
		t.Errorf("CodeMention is stored as %q, want public_code_mention", got)
	}
	if got := kinds.LegacyCodeMention.Name(); got != "code_mention" {
		t.Errorf("LegacyCodeMention is stored as %q, want code_mention", got)
	}
	legacy, ok := kinds.Get("code_mention")
	if !ok {
		t.Fatal("code_mention is not a registered kind")
	}
	public, ok := kinds.Get("public_code_mention")
	if !ok {
		t.Fatal("public_code_mention is not a registered kind")
	}
	if legacy.SupersededBy != "public_code_mention" || public.SupersededBy != "" {
		t.Errorf("SupersededBy: legacy %q, public %q", legacy.SupersededBy, public.SupersededBy)
	}
	if legacy.Singular != public.Singular || legacy.Category != public.Category || legacy.Change != public.Change || legacy.HostAttr != public.HostAttr {
		t.Errorf("labels differ: legacy %+v, public %+v", legacy, public)
	}
	if public.Category != "code mentions" || public.Change != "code mention" || public.HostAttr != "root" {
		t.Errorf("public kind = %+v", public)
	}
	a := kinds.CodeMentionAttrs{Root: "example.com", Repository: "acme/infra", Path: "a.yml", Hostnames: ""}
	pub := slices.Sorted(maps.Keys(kinds.CodeMention.Obs("u", a).Attrs))
	old := slices.Sorted(maps.Keys(kinds.LegacyCodeMention.Obs("u", a).Attrs))
	if want := []string{"hostnames", "path", "repository", "root"}; !slices.Equal(pub, want) || !slices.Equal(old, want) {
		t.Errorf("attribute names: public %v, legacy %v, want %v", pub, old, want)
	}
}

// A legacy mention is shown only while current.
func TestCodeMention_LegacyShownOnlyWhileCurrent(t *testing.T) {
	t.Parallel()
	v := world(t)
	cur := rec("https://github.com/acme/a/blob/main/x", "root", "example.com")
	if !v.Shown(kinds.LegacyCodeMention, cur) {
		t.Error("a current legacy mention of an in-scope root is not shown")
	}
	gone := store.Record{Key: "https://github.com/acme/a/blob/main/x"}
	if v.Shown(kinds.LegacyCodeMention, gone) {
		t.Error("a legacy mention no longer current is shown")
	}
}

// Totals count a URL recorded by both kinds once, never count a legacy mention that is no longer
// current, and keep the root's scope rule for both kinds.
func TestTotals_CodeMentionsOfBothKinds(t *testing.T) {
	t.Parallel()
	u := func(s string) string { return "https://github.com/acme/" + s + "/blob/main/f" }
	stale := func(key string) store.Record { return store.Record{Key: key} }
	got := world(t).Totals(map[string][]store.Record{
		"code_mention": {
			rec(u("legacy-only"), "root", "example.com"),
			rec(u("both"), "root", "example.com"),
			rec(u("public-gone-too"), "root", "example.com"),
			stale(u("legacy-gone")),
			rec(u("legacy-out-of-scope"), "root", "other.org"),
		},
		"public_code_mention": {
			rec(u("both"), "root", "example.com"),
			rec(u("public-only"), "root", "example.com"),
			stale(u("public-gone")),
			stale(u("public-gone-too")), // a public record settles its URL even when it is not current
		},
	})
	if n := got["code mentions"]; n != 3 {
		t.Errorf("code mentions = %d, want 3: legacy-only, both (once) and public-only; a current legacy record whose key a non-current public record holds is not counted", n)
	}
}

// A merge of a superseded kind keeps a legacy record only while it is current and no replacing
// record holds its key, and gives a key both hold the earlier first_seen, in key order. Each record
// keeps the kind it was read under.
func TestMergeSuperseded(t *testing.T) {
	t.Parallel()
	r := func(kind, key string, current bool, first string) store.Record {
		return store.Record{Kind: kind, Key: key, Current: current, FirstSeen: first}
	}
	got := kinds.MergeSuperseded([]store.Record{
		r("old", "d-legacy-gone", false, "2026-01-01"),
		r("old", "c-both", true, "2026-02-01"),
		r("old", "b-held-gone", true, "2026-03-01"),
		r("old", "a-legacy", true, "2026-04-01"),
	}, []store.Record{
		r("new", "c-both", true, "2026-05-01"),
		r("new", "b-held-gone", false, "2026-06-01"),
		r("new", "e-new", false, "2026-07-01"),
	})
	type row struct{ key, kind, first string }
	var rows []row
	for _, rec := range got {
		rows = append(rows, row{rec.Key, rec.Kind, rec.FirstSeen})
	}
	want := []row{
		{"a-legacy", "old", "2026-04-01"},
		{"b-held-gone", "new", "2026-03-01"},
		{"c-both", "new", "2026-02-01"},
		{"e-new", "new", "2026-07-01"},
	}
	if !slices.Equal(rows, want) {
		t.Errorf("merged = %v, want %v", rows, want)
	}
}

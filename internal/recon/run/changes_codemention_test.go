package run

import (
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/scope"
)

const cmKey = "https://github.com/acme/infra/blob/main/hosts.yml"

// codeMentionChanges compares a baseline that showed cmKey with the code-mention records now.
func codeMentionChanges(t *testing.T, recs map[string][]store.Record) (changes map[string]bool, shown []store.ShownRow) {
	t.Helper()
	sc := scope.New(scope.Config{Roots: []string{"a.com"}})
	inv := inventory.New(inventory.Data{}, provider.Default())
	es := entriesOf(snapshot(t, sc, inv, recs))
	b := newBaseline([]store.ShownRow{{Kind: "code mention", Key: cmKey, Scope: "in-scope", Producers: []string{"github"}}}, nil)
	changes = map[string]bool{}
	for _, c := range diff(b, es, false) {
		changes[c.Change+" "+c.Kind+" "+c.Key] = true
	}
	return changes, shownRows(es)
}

func cmCurrent(kind string) store.Record {
	return rec(kind, cmKey, true, map[string]any{"root": "a.com"}, "github")
}

func cmNotCurrent(kind string) store.Record { return rec(kind, cmKey, false, nil) }

// A URL held only by legacy records that are no longer current leaves silently: no gone change,
// and no row in the next baseline.
func TestDiff_LegacyCodeMentionLeavesSilently(t *testing.T) {
	t.Parallel()
	changes, shown := codeMentionChanges(t, map[string][]store.Record{"code_mention": {cmNotCurrent("code_mention")}})
	if len(changes) != 0 {
		t.Errorf("changes = %v, want none for a legacy mention no longer current", changes)
	}
	for _, r := range shown {
		if r.Key == cmKey {
			t.Errorf("the next baseline holds %+v", r)
		}
	}
}

// Every other way a shown mention stops being shown is still gone, and a URL either kind holds
// while current is unchanged.
func TestDiff_CodeMentionOfEitherKind(t *testing.T) {
	t.Parallel()
	gone := "gone code mention " + cmKey
	for _, c := range []struct {
		name     string
		recs     map[string][]store.Record
		wantGone bool
	}{
		{"public, no longer current", map[string][]store.Record{"public_code_mention": {cmNotCurrent("public_code_mention")}}, true},
		{"both kinds, neither current", map[string][]store.Record{
			"code_mention": {cmNotCurrent("code_mention")}, "public_code_mention": {cmNotCurrent("public_code_mention")}}, true},
		{"public current, legacy not", map[string][]store.Record{
			"code_mention": {cmNotCurrent("code_mention")}, "public_code_mention": {cmCurrent("public_code_mention")}}, false},
		{"both current", map[string][]store.Record{
			"code_mention": {cmCurrent("code_mention")}, "public_code_mention": {cmCurrent("public_code_mention")}}, false},
		{"legacy current", map[string][]store.Record{"code_mention": {cmCurrent("code_mention")}}, false},
	} {
		changes, shown := codeMentionChanges(t, c.recs)
		if changes[gone] != c.wantGone || len(changes) > 1 || len(changes) == 1 && !changes[gone] {
			t.Errorf("%s: changes = %v, want gone %v and nothing else", c.name, changes, c.wantGone)
		}
		n := 0
		for _, r := range shown {
			if r.Key == cmKey {
				n++
			}
		}
		if want := map[bool]int{true: 0, false: 1}[c.wantGone]; n != want {
			t.Errorf("%s: %d baseline rows for the URL, want %d", c.name, n, want)
		}
	}
}

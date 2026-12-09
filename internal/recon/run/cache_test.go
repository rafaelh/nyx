package run

import (
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// The runner's record and observer caches, read again only for the records changed since, keep
// matching a full read through jobs, Puts, a retirement and a redo, and never change a slice or
// map they handed out before.
func TestCaches_MatchAFullReadAfterEachWrite(t *testing.T) {
	t.Parallel()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	r := &Runner{cfg: Config{Emitter: &events{}}, st: st, order: []string{"a", "b"},
		recs: map[string]recordsCache{}, observing: map[string]observersCache{}}
	kind := kinds.Hostname.Name()
	ob := func(key string, attrs map[string]any) store.Obs { return store.Obs{Kind: kind, Key: key, Attrs: attrs} }

	var held []store.Record // a slice the cache handed out, and a copy of it
	var heldCopy []store.Record
	var heldObs map[string][]store.Observer
	var heldObsCopy map[string][]store.Observer
	check := func(step string) {
		t.Helper()
		if err := st.Flush(); err != nil {
			t.Fatal(err)
		}
		if held != nil && !reflect.DeepEqual(held, heldCopy) {
			t.Fatalf("%s: a re-read changed records handed out before", step)
		}
		if heldObs != nil && !reflect.DeepEqual(heldObs, heldObsCopy) {
			t.Fatalf("%s: a re-read changed observers handed out before", step)
		}
		want, err := st.Records(kind, r.order)
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.records(kind)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: cached records\n%v\nwant\n%v", step, got, want)
		}
		curr, err := r.currentRecords(kinds.Hostname)
		if err != nil {
			t.Fatal(err)
		}
		wantCurr := slices.DeleteFunc(slices.Clone(want), func(r store.Record) bool { return !r.Current })
		if !reflect.DeepEqual(curr, wantCurr) {
			t.Fatalf("%s: cached current records\n%v\nwant\n%v", step, curr, wantCurr)
		}
		wantObs, err := st.Observers(kind)
		if err != nil {
			t.Fatal(err)
		}
		gotObs, err := r.observers(kind)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(gotObs, wantObs) {
			t.Fatalf("%s: cached observers\n%v\nwant\n%v", step, gotObs, wantObs)
		}
		held, heldCopy = got, slices.Clone(got)
		heldObs, heldObsCopy = gotObs, map[string][]store.Observer{}
		for k, v := range gotObs {
			heldObsCopy[k] = slices.Clone(v)
		}
	}

	check("empty")
	st.Complete("a", "j1", []store.Obs{ob("m.example.com", map[string]any{"n": 1}), ob("c.example.com", nil)})
	st.Complete("b", "j1", []store.Obs{ob("m.example.com", map[string]any{"n": 2})})
	check("first jobs")
	st.Complete("a", "j2", []store.Obs{ob("a.example.com", nil), ob("z.example.com", nil)})
	check("new records before and after")
	st.Complete("a", "j1", []store.Obs{ob("c.example.com", map[string]any{"x": "y"})}) // drops m from a/j1
	check("a job that drops a record")
	st.Put(AnalysisFindings, "", []store.Obs{ob("m.example.com", map[string]any{"from": "put"})})
	check("a Put")
	if _, err := st.Retire("b", map[string]struct{}{}); err != nil {
		t.Fatal(err)
	}
	check("a retirement")
	if err := st.Redo("a"); err != nil {
		t.Fatal(err)
	}
	check("a redo")
	st.Complete("a", "j2", []store.Obs{ob("b.example.com", nil)})
	check("a job after the redo")
}

func TestPatchRecords(t *testing.T) {
	t.Parallel()
	recs := func(keys ...string) []store.Record {
		var out []store.Record
		for _, k := range keys {
			out = append(out, store.Record{Key: k, LastSeen: "old"})
		}
		return out
	}
	fresh := func(keys ...string) []store.Record {
		out := recs(keys...)
		for i := range out {
			out[i].LastSeen = "new"
		}
		return out
	}
	for _, tc := range []struct {
		name        string
		old         []store.Record
		keys        []string
		fresh, want []store.Record
	}{
		{"nothing changed", recs("a", "b"), nil, nil, recs("a", "b")},
		{"into nothing", nil, []string{"a", "b"}, fresh("a", "b"), fresh("a", "b")},
		{"replaced", recs("a", "b", "c"), []string{"b"}, fresh("b"),
			[]store.Record{{Key: "a", LastSeen: "old"}, {Key: "b", LastSeen: "new"}, {Key: "c", LastSeen: "old"}}},
		{"added around", recs("b", "d"), []string{"a", "c", "e"}, fresh("a", "c", "e"),
			[]store.Record{{Key: "a", LastSeen: "new"}, {Key: "b", LastSeen: "old"}, {Key: "c", LastSeen: "new"},
				{Key: "d", LastSeen: "old"}, {Key: "e", LastSeen: "new"}}},
		{"dropped", recs("a", "b", "c"), []string{"a", "c", "x"}, nil, recs("b")},
	} {
		if got := patchRecords(tc.old, tc.keys, tc.fresh); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

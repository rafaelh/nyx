package store_test

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/recon/store"
)

// changes returns the keys of kind changed since version since, failing unless they are named.
func changes(t *testing.T, s *store.Store, kind string, since uint64) []string {
	t.Helper()
	ver, keys, ok := s.Changes(kind, since)
	if !ok {
		t.Fatalf("changes of %s since %d were not named", kind, since)
	}
	if ver != s.KindVersion(kind) {
		t.Fatalf("Changes version %d, KindVersion %d", ver, s.KindVersion(kind))
	}
	return keys
}

// Changes names the records each write changed since a version: a job's every record, a Put's
// changed ones, and a retired job's swept ones. A redo names none, so every record is read again.
func TestChanges_NamesTheRecordsWrittenSince(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	obs := func(keys ...string) []store.Obs {
		var out []store.Obs
		for _, k := range keys {
			out = append(out, store.Obs{Kind: "x", Key: k})
		}
		return out
	}
	if got := changes(t, s, "x", 0); got != nil {
		t.Errorf("an unwritten kind changed %v", got)
	}
	s.Complete("st", "j1", obs("a", "b"))
	mustFlush(t, s)
	v1 := s.KindVersion("x")
	s.Complete("st", "j2", obs("c", "b"))
	s.Put("findings", "", obs("d"))
	mustFlush(t, s)
	if got := changes(t, s, "x", v1); !slices.Equal(got, []string{"b", "c", "d"}) {
		t.Errorf("changes since v1 = %v, want [b c d]", got)
	}
	if got := changes(t, s, "x", 0); !slices.Equal(got, []string{"a", "b", "c", "d"}) {
		t.Errorf("changes since 0 = %v, want [a b c d]", got)
	}
	if got := changes(t, s, "x", s.KindVersion("x")); got != nil {
		t.Errorf("changes since the current version = %v, want none", got)
	}

	v2 := s.KindVersion("x")
	s.Put("findings", "", obs("d")) // unchanged
	mustFlush(t, s)
	if got := changes(t, s, "x", v2); got != nil {
		t.Errorf("an unchanged Put changed %v", got)
	}
	if _, err := s.Retire("st", map[string]struct{}{s.JobKey("j2"): {}}); err != nil {
		t.Fatal(err)
	}
	if got := changes(t, s, "x", v2); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("retiring j1 changed %v, want [a b]", got)
	}

	v3 := s.KindVersion("x")
	if err := s.Redo("st"); err != nil {
		t.Fatal(err)
	}
	if ver, keys, ok := s.Changes("x", v3); ok || keys != nil || ver == v3 {
		t.Errorf("after a redo Changes = %d, %v, %v; want a new version and no keys", ver, keys, ok)
	}
	v4 := s.KindVersion("x")
	s.Complete("st", "j2", obs("c"))
	mustFlush(t, s)
	if got := changes(t, s, "x", v4); !slices.Equal(got, []string{"b", "c"}) {
		t.Errorf("changes after the redo = %v, want [b c]", got)
	}
}

// RecordsOf and ObserversOf read the same records and observers as Records and Observers, for
// only the keys asked for: more than one batch of them, any bytes in a key, and keys with no
// record.
func TestRecordsOfAndObserversOf_MatchTheFullReads(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	var keys []string
	for i := range 1200 {
		keys = append(keys, fmt.Sprintf("k%04d", i))
	}
	keys = append(keys, "bad\xff\xfeutf8", "quote\"'%_")
	for i, k := range keys {
		s.Complete("st", fmt.Sprintf("j%d", i), []store.Obs{{Kind: "x", Key: k, Attrs: map[string]any{"n": i}}})
		if i%3 == 0 {
			s.Put("findings", "", []store.Obs{{Kind: "x", Key: k, Attrs: map[string]any{"from": "put"}}})
		}
	}
	s.Complete("other", "j", []store.Obs{{Kind: "x", Key: "k0001", Attrs: map[string]any{"n": "other"}}})
	mustFlush(t, s)
	valid := map[string]struct{}{}
	for i := range keys {
		if i != 5 { // k0005 is left non-current
			valid[s.JobKey(fmt.Sprintf("j%d", i))] = struct{}{}
		}
	}
	if _, err := s.Retire("st", valid); err != nil {
		t.Fatal(err)
	}
	s.Complete("st", "j1", nil) // k0001 is still observed, by another procedure
	mustFlush(t, s)
	order := []string{"st", "other"}
	all, err := s.Records("x", order)
	if err != nil {
		t.Fatal(err)
	}
	allObs, err := s.Observers("x")
	if err != nil {
		t.Fatal(err)
	}

	var ask []string
	var want []store.Record
	wantObs := map[string][]store.Observer{}
	for i, r := range all {
		if i%2 == 1 || r.Key[0] != 'k' {
			ask = append(ask, r.Key)
			want = append(want, r)
			if o, ok := allObs[r.Key]; ok {
				wantObs[r.Key] = o
			}
		}
	}
	ask = append(ask, "absent")
	slices.Reverse(ask) // any order
	got, err := s.RecordsOf("x", ask, order)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("RecordsOf read %d records unlike Records' %d", len(got), len(want))
	}
	gotObs, err := s.ObserversOf("x", ask)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotObs, wantObs) {
		t.Errorf("ObserversOf read %d records' observers unlike Observers' %d", len(gotObs), len(wantObs))
	}
}

// PutNow reports whether its Put changed what is stored: a first Put, a changed attribute, a
// dropped record and a new day do; a repeat does not.
func TestPutNow_ReportsAChange(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, _ := open(t, c, nil)
	put := func(want bool, obs ...store.Obs) {
		t.Helper()
		got, err := s.PutNow("findings", "", obs)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("PutNow(%v) changed = %v, want %v", obs, got, want)
		}
	}
	low := store.Obs{Kind: "finding", Key: "f1", Attrs: map[string]any{"severity": "low"}}
	high := store.Obs{Kind: "finding", Key: "f1", Attrs: map[string]any{"severity": "high"}}
	f2 := store.Obs{Kind: "finding", Key: "f2"}
	put(true, low, f2)
	put(false, low, f2)
	put(true, high, f2)
	put(true, high)
	put(false, high)
	c.advance(24 * time.Hour)
	put(true, high)
	if r := rec(t, s, "finding", "f1"); r.Str("severity") != "high" || r.LastSeen != "2026-11-02" {
		t.Errorf("f1 = %v seen %s, want high seen 2026-11-02", r.Attrs, r.LastSeen)
	}
	if rec(t, s, "finding", "f2").Current {
		t.Error("f2 must no longer be current")
	}
}

// A Put writes again what it repeats once something else changed its stored observations: a
// sweep of its producer, or a job completed under its key.
func TestPut_RewritesWhatAnotherWriteChanged(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	a := store.Obs{Kind: "x", Key: "a"}
	b := store.Obs{Kind: "x", Key: "b"}
	s.Put("p", "", []store.Obs{a})
	mustFlush(t, s)
	if _, err := s.Retire("p", nil); err != nil {
		t.Fatal(err)
	}
	if rec(t, s, "x", "a").Current {
		t.Fatal("the sweep must drop the Put's observation")
	}
	s.Put("p", "", []store.Obs{a})
	mustFlush(t, s)
	if !rec(t, s, "x", "a").Current {
		t.Error("the Put after the sweep must store a again")
	}

	s.Complete("p", "", []store.Obs{b})
	s.Put("p", "", []store.Obs{a})
	mustFlush(t, s)
	if !rec(t, s, "x", "a").Current || rec(t, s, "x", "b").Current {
		t.Error("the Put after the job must store a again and drop the job's b")
	}
}

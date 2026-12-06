package store_test

import (
	"database/sql"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/recon/store"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func open(t *testing.T, c *clock, r *config.Redactor) (*store.Store, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state.db")
	s, err := store.Open(p, store.Options{Clock: c.now, Redactor: r})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, p
}

// reopen opens the closed store at p again, closed when the test ends.
func reopen(t *testing.T, c *clock, p string) *store.Store {
	t.Helper()
	s, err := store.Open(p, store.Options{Clock: c.now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func newClock() *clock { return &clock{t: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)} }

func mustFlush(t *testing.T, s *store.Store) {
	t.Helper()
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
}

func rec(t *testing.T, s *store.Store, kind, key string) store.Record {
	t.Helper()
	rs, err := s.Records(kind, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Key == key {
			return r
		}
	}
	t.Fatalf("record %s/%s not found in %v", kind, key, rs)
	return store.Record{}
}

// Re-observation updates attrs and last_seen, keeps first_seen.
func TestReobservation(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, _ := open(t, c, nil)
	s.Complete("dns", "a", []store.Obs{{Kind: "host", Key: "h1", Attrs: map[string]any{"ip": "1.1.1.1"}}})
	mustFlush(t, s)
	r := rec(t, s, "host", "h1")
	if r.FirstSeen != "2026-11-01" || r.LastSeen != "2026-11-01" || !r.Current {
		t.Fatalf("first observation: %+v", r)
	}

	c.advance(48 * time.Hour)
	s.Complete("dns", "b", []store.Obs{{Kind: "host", Key: "h1", Attrs: map[string]any{"ip": "2.2.2.2"}}})
	mustFlush(t, s)
	r = rec(t, s, "host", "h1")
	if r.FirstSeen != "2026-11-01" || r.LastSeen != "2026-11-03" {
		t.Errorf("dates: %+v", r)
	}
}

// Two procedures observing one record keep both procedures' attrs; later procedures in order win.
func TestTwoProceduresAttrs(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, _ := open(t, c, nil)
	s.Complete("ct", "c1", []store.Obs{{Kind: "host", Key: "h", Attrs: map[string]any{"src": "ct", "only_ct": 1}}})
	s.Complete("archive", "a1", []store.Obs{{Kind: "host", Key: "h", Attrs: map[string]any{"src": "archive", "only_ar": 2}}})
	mustFlush(t, s)

	rs, _ := s.Records("host", []string{"ct", "archive"})
	r := rs[0]
	if r.Attrs["src"] != "archive" || r.Attrs["only_ct"] == nil || r.Attrs["only_ar"] == nil {
		t.Errorf("merged attrs = %v", r.Attrs)
	}
	rs, _ = s.Records("host", []string{"archive", "ct"})
	if rs[0].Attrs["src"] != "ct" {
		t.Errorf("order must decide: %v", rs[0].Attrs)
	}
	if strings.Join(rs[0].Producers, ",") != "archive,ct" {
		t.Errorf("producers = %v", rs[0].Producers)
	}

	// Redo of ct (job re-performed, no longer observed) leaves archive's attrs and currency.
	if err := s.Redo("ct"); err != nil {
		t.Fatal(err)
	}
	s.Complete("ct", "c1", nil)
	mustFlush(t, s)
	r = rec(t, s, "host", "h")
	if !r.Current || r.Attrs["src"] != "archive" || r.Attrs["only_ct"] != nil {
		t.Errorf("after ct redo: %+v", r)
	}
	// And when the last observer drops it, it goes not-current but stays.
	s.Complete("archive", "a1", nil)
	mustFlush(t, s)
	if r = rec(t, s, "host", "h"); r.Current {
		t.Errorf("should be not current: %+v", r)
	}
}

// Completed lists a procedure's completed jobs, and only that procedure's.
func TestCompleted(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, _ := open(t, c, nil)
	s.Complete("s", "k1", nil)
	s.Complete("other", "k2", nil)
	mustFlush(t, s)
	done, err := s.Completed("s")
	if err != nil || len(done) != 1 || !hasKey(done, "k1") {
		t.Fatalf("completed = %v, %v", done, err)
	}
}

func hasKey(m map[string]struct{}, k string) bool { _, ok := m[k]; return ok }

// Redo semantics.
func TestRedoSweepsOrphans(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, _ := open(t, c, nil)
	s.Complete("st", "ip1", []store.Obs{{Kind: "x", Key: "a"}})
	s.Complete("st", "ip2", []store.Obs{{Kind: "x", Key: "b"}})
	mustFlush(t, s)

	if err := s.Redo("st"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.PendingRedo(); len(got) != 1 || got[0] != "st" {
		t.Fatalf("pending redo = %v", got)
	}
	if done, _ := s.Completed("st"); len(done) != 0 {
		t.Fatalf("redo must clear jobs: %v", done)
	}
	// ip1 is re-performed; ip2 is no longer produced by the procedure.
	s.Complete("st", "ip1", []store.Obs{{Kind: "x", Key: "a"}})
	mustFlush(t, s)
	if _, err := s.FinishRedo("st", map[string]struct{}{"ip1": {}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.PendingRedo(); len(got) != 0 {
		t.Errorf("marker not cleared: %v", got)
	}
	if !rec(t, s, "x", "a").Current || rec(t, s, "x", "b").Current {
		t.Error("orphaned observation should have been swept, making b not-current")
	}
}

// Retire forgets the jobs a procedure no longer yields, with their observations,
// and leaves the other procedures and the still-valid jobs alone.
func TestRetireUnlistedJobs(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, _ := open(t, c, nil)
	s.Complete("st", "svc|fp=old", []store.Obs{{Kind: "x", Key: "a"}, {Kind: "x", Key: "shared"}})
	s.Complete("st", "svc|fp=new", []store.Obs{{Kind: "x", Key: "b"}})
	s.Complete("other", "svc|fp=old", []store.Obs{{Kind: "x", Key: "shared"}})
	mustFlush(t, s)
	before := s.KindVersion("x")
	if _, err := s.Retire("st", map[string]struct{}{"svc|fp=new": {}}); err != nil {
		t.Fatal(err)
	}
	if rec(t, s, "x", "a").Current || !rec(t, s, "x", "b").Current {
		t.Error("the retired job's observation must stop being current; the valid one stays")
	}
	if !rec(t, s, "x", "shared").Current {
		t.Error("another procedure's observation of the same record keeps it current")
	}
	if done, _ := s.Completed("st"); len(done) != 1 {
		t.Errorf("completed = %v, want only the valid job", done)
	}
	if done, _ := s.Completed("other"); len(done) != 1 {
		t.Errorf("another procedure's jobs were retired: %v", done)
	}
	if s.KindVersion("x") == before {
		t.Error("retiring must bump the version of the kinds it changed")
	}
}

// A job a redo forgot that has not completed again (it failed, say) keeps its
// old observations while it is still yielded.
func TestRedoFailedJobKeepsObservations(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, _ := open(t, c, nil)
	s.Complete("st", "k", []store.Obs{{Kind: "x", Key: "a"}})
	mustFlush(t, s)
	if err := s.Redo("st"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FinishRedo("st", map[string]struct{}{"k": {}}); err != nil {
		t.Fatal(err)
	}
	if !rec(t, s, "x", "a").Current {
		t.Error("a failed job keeps its old observations")
	}
}

// Batching commits and survives reopen; OnNew fires once per new record.
func TestBatchingAndOnNew(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, p := open(t, c, nil)
	var mu sync.Mutex
	var news []string
	s.OnNew(func(kind, key string, attrs map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		news = append(news, kind+"/"+key)
	})
	for i := range 500 {
		s.Complete("st", fmt.Sprintf("k%03d", i), []store.Obs{{Kind: "x", Key: fmt.Sprintf("r%03d", i%250)}})
	}
	mustFlush(t, s)
	if len(news) != 250 {
		t.Errorf("OnNew fired %d times, want 250", len(news))
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := reopen(t, c, p)
	done, _ := s2.Completed("st")
	if len(done) != 500 {
		t.Errorf("completed after reopen = %d", len(done))
	}
	rs, _ := s2.Records("x", nil)
	if len(rs) != 250 {
		t.Errorf("records = %d", len(rs))
	}
}

// Redaction at the writer sink.
func TestRedactionInStore(t *testing.T) {
	t.Parallel()
	c := newClock()
	r := config.NewRedactor("TOPSECRET")
	s, p := open(t, c, r)
	s.Complete("st", "https://x/?k=TOPSECRET", []store.Obs{{Kind: "x", Key: "TOPSECRET-key", Attrs: map[string]any{"a": "v TOPSECRET", "n": []any{"TOPSECRET"}}}})
	mustFlush(t, s)
	s.Close()
	s2 := reopen(t, c, p)
	rs, _ := s2.Records("x", nil)
	for _, r := range rs {
		if strings.Contains(fmt.Sprint(r), "TOPSECRET") {
			t.Errorf("leaked: %v", r)
		}
	}
}

// A job key containing a key value is matched in its stored (redacted) form.
func TestRedactedJobKeyMatches(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), config.NewRedactor("123"))
	s.Complete("st", "AS4123", nil)
	mustFlush(t, s)
	done, err := s.Completed("st")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := done[s.JobKey("AS4123")]; !ok || len(done) != 1 {
		t.Errorf("completed = %v, JobKey = %q", done, s.JobKey("AS4123"))
	}
}

// A key the redactor knows never reaches the state database: the job key is stored redacted,
// and a job completed with the unredacted key is found under the redacted one.
func TestRedactedJobKeyHidesTheSecret(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), config.NewRedactor("123"))
	s.Complete("st", "AS4123", nil)
	s.Put("analysis", "AS4123", nil)
	mustFlush(t, s)
	done, err := s.Completed("st")
	if err != nil {
		t.Fatal(err)
	}
	if len(done) != 1 {
		t.Fatalf("completed = %v, want one job", done)
	}
	for k := range done {
		if strings.Contains(k, "123") {
			t.Errorf("the stored job key %q holds the secret", k)
		}
	}
	if got := s.JobKey("AS4123"); strings.Contains(got, "123") {
		t.Errorf("JobKey = %q holds the secret", got)
	}
}

// URI metacharacters in the directory are part of the filename.
func TestOpenPathWithURIMetacharacters(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "client#1 ?50%", "state.db")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(p, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta("k", "v"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Errorf("database not at %s: %v", p, err)
	}
}

// Sends racing Close are dropped, never a send on a closed channel.
func TestSendDuringClose(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 200 {
				s.Complete("st", fmt.Sprintf("%d-%d", i, j), nil)
				s.Flush()
			}
		})
	}
	s.Close()
	wg.Wait()
}

func TestInputsAndMeta(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, _ := open(t, c, nil)
	for _, v := range []string{"example.com", "example.com"} { // a duplicate is not added again
		if err := s.AddInput("root", v); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddInput("cidr", "10.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	in, _ := s.Inputs()
	if len(in) != 2 || in[0].Kind != "cidr" || in[1].Value != "example.com" || in[1].AddedAt != "2026-11-01" {
		t.Errorf("inputs = %+v", in)
	}
	if v, ok, err := s.Meta("ack_at"); err != nil || ok || v != "" {
		t.Errorf("unset meta = %q %v %v, want absent without error", v, ok, err)
	}
	if err := s.SetMeta("ack_at", "2026-11-01"); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := s.Meta("ack_at"); err != nil || !ok || v != "2026-11-01" {
		t.Errorf("meta = %q %v %v", v, ok, err)
	}
}

// A failed read is reported as an error, not as an absent key.
func TestMetaReadError(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	if err := s.SetMeta("ack_at", "2026-11-01"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := s.Meta("ack_at"); err == nil || ok || v != "" {
		t.Errorf("meta on a closed store = %q %v %v, want an error", v, ok, err)
	}
}

func TestObservationsOf(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, _ := open(t, c, nil)
	s.Complete("asn", "AS1", []store.Obs{{Kind: "netblock", Key: "10.0.0.0/24"}})
	s.Complete("other", "x", []store.Obs{{Kind: "netblock", Key: "10.9.0.0/24"}})
	mustFlush(t, s)
	obs, err := s.Observations("netblock", "asn")
	if err != nil || len(obs) != 1 || obs[0].Key != "10.0.0.0/24" || obs[0].JobKey != "AS1" {
		t.Errorf("%v %v", obs, err)
	}
}

func TestOpenRejectsForeignDB(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "state.db")
	if err := writeGarbage(p); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(p, store.Options{}); err == nil {
		t.Fatal("garbage file must not open")
	}
}

// KindVersion moves when a kind's records change, including when a redo drops
// them, and not for other kinds' writes.
func TestKindVersion(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	if s.KindVersion("x") != 0 {
		t.Fatal("fresh store")
	}
	s.Complete("st", "c1", []store.Obs{{Kind: "x", Key: "a"}})
	mustFlush(t, s)
	v1 := s.KindVersion("x")
	if v1 == 0 {
		t.Fatal("a new record must change the version")
	}
	s.Complete("st", "c2", []store.Obs{{Kind: "y", Key: "b"}})
	mustFlush(t, s)
	if s.KindVersion("x") != v1 {
		t.Error("another kind's write must not change the version")
	}
	s.Complete("st", "c1", nil) // c1 no longer produces a
	mustFlush(t, s)
	v2 := s.KindVersion("x")
	if v2 == v1 {
		t.Error("a dropped observation must change the version")
	}
	s.Complete("st", "c3", []store.Obs{{Kind: "x", Key: "c"}})
	mustFlush(t, s)
	if err := s.Redo("st"); err != nil {
		t.Fatal(err)
	}
	v3 := s.KindVersion("x")
	if _, err := s.FinishRedo("st", map[string]struct{}{}); err != nil {
		t.Fatal(err)
	}
	if s.KindVersion("x") == v3 {
		t.Error("a redo sweep must change the version")
	}
}

// Redo invalidates observer caches only for kinds the procedure supports.
func TestRedoBumpsTheKindsTheProcedureObserves(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	s.Complete("st", "c1", []store.Obs{{Kind: "x", Key: "a"}})
	s.Complete("other", "c2", []store.Obs{{Kind: "y", Key: "b"}})
	mustFlush(t, s)
	x, y := s.KindVersion("x"), s.KindVersion("y")
	if err := s.Redo("st"); err != nil {
		t.Fatal(err)
	}
	if s.KindVersion("x") == x {
		t.Error("the redone procedure's kind must change version")
	}
	if s.KindVersion("y") != y {
		t.Error("another procedure's kind must not")
	}
}

// SetBy names only the producers whose own observation sets the attribute, though the record's
// merged attributes carry it whoever set it.
func TestSetBy(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	u := func(key string, attrs map[string]any) []store.Obs {
		return []store.Obs{{Kind: "url", Key: key, Attrs: attrs}}
	}
	s.Complete("crawl", "c", append(u("http://a/x", map[string]any{"url": "http://a/x"}), u("http://a/y", map[string]any{"status": 200})...))
	s.Complete("archived-pages", "http://a/x", u("http://a/x", map[string]any{"status": 200}))
	s.Complete("wayback", "w", u("http://a/z", map[string]any{"url": "http://a/z"}))
	s.Complete("crtsh", "k", []store.Obs{{Kind: "hostname", Key: "a", Attrs: map[string]any{"status": 1}}})
	mustFlush(t, s)

	if r := rec(t, s, "url", "http://a/x"); r.Attrs["status"] == nil {
		t.Fatalf("merged attributes of http://a/x lack the status: %v", r.Attrs)
	}
	got, err := s.SetBy("url", "status")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"http://a/x": {"archived-pages"}, "http://a/y": {"crawl"}}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("SetBy = %v, want %v", got, want)
	}
}

// Observers excludes forgotten and retired jobs even if stale observations remain stored.
func TestObservers(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	obs := func(kind string, keys ...string) []store.Obs {
		var out []store.Obs
		for _, k := range keys {
			out = append(out, store.Obs{Kind: kind, Key: k})
		}
		return out
	}
	s.Complete("whoisxml", "Acme", obs("root", "x.org", "y.org"))
	s.Complete("crtsh", "k1", obs("root", "x.org"))
	s.Complete("crtsh", "k2", obs("hostname", "x.org"))
	mustFlush(t, s)

	want := func(got map[string][]store.Observer, key string, pairs ...string) {
		t.Helper()
		var have []string
		for _, o := range got[key] {
			have = append(have, o.Procedure+"/"+o.JobKey)
		}
		if strings.Join(have, ",") != strings.Join(pairs, ",") {
			t.Errorf("observers of %s = %v, want %v", key, have, pairs)
		}
	}
	got, err := s.Observers("root")
	if err != nil {
		t.Fatal(err)
	}
	want(got, "x.org", "crtsh/k1", "whoisxml/Acme") // by procedure, then job
	want(got, "y.org", "whoisxml/Acme")
	if len(got) != 2 {
		t.Errorf("only the kind's own records: %v", got)
	}

	// A job that no longer produces a record stops observing it.
	s.Complete("crtsh", "k1", nil)
	mustFlush(t, s)
	got, _ = s.Observers("root")
	want(got, "x.org", "whoisxml/Acme")

	// A redo forgets the procedure's completed jobs: until one completes again it
	// observes nothing, even though its stale observations are still stored.
	if err := s.Redo("whoisxml"); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Observers("root")
	if len(got) != 0 {
		t.Errorf("after a redo, before the jobs run again: %v", got)
	}
	// Observed still lists the stale observations a redo has unmarked.
	got, err = s.Observed("root")
	if err != nil {
		t.Fatal(err)
	}
	want(got, "x.org", "whoisxml/Acme")
	want(got, "y.org", "whoisxml/Acme")
	s.Complete("whoisxml", "Acme", obs("root", "x.org")) // y.org is no longer found
	mustFlush(t, s)
	if _, err := s.FinishRedo("whoisxml", map[string]struct{}{"Acme": {}}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Observers("root")
	want(got, "x.org", "whoisxml/Acme")
	want(got, "y.org")

	// A retired job no longer observes.
	s.Complete("st", "svc|fp=old", obs("root", "z.org"))
	s.Complete("st", "svc|fp=new", obs("root", "z.org"))
	mustFlush(t, s)
	got, _ = s.Observers("root")
	want(got, "z.org", "st/svc|fp=new", "st/svc|fp=old")
	if _, err := s.Retire("st", map[string]struct{}{"svc|fp=new": {}}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Observers("root")
	want(got, "z.org", "st/svc|fp=new")
}

// viewRecords reads the records of a kind in one View of ro.
func viewRecords(t *testing.T, ro *store.ReadOnly, kind string) []store.Record {
	t.Helper()
	var recs []store.Record
	if err := ro.View(func(r store.Reader) (err error) { recs, err = r.Records(kind, nil); return err }); err != nil {
		t.Fatal(err)
	}
	return recs
}

// A read-only open reads what a run committed while the run still has it open.
func TestOpenReadOnlyReads(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, p := open(t, c, nil)
	s.Complete("disc", "k", []store.Obs{{Kind: "hostname", Key: "a.example.com"}})
	if err := s.AddInput("root", "example.com"); err != nil {
		t.Fatal(err)
	}
	mustFlush(t, s)

	// The writer still has the database open, so a log file exists.
	if _, err := os.Stat(p + "-wal"); err != nil {
		t.Fatalf("expected a write-ahead log while the store is open: %v", err)
	}
	ro, err := store.OpenReadOnly(p)
	if err != nil {
		t.Fatal(err)
	}
	if recs := viewRecords(t, ro, "hostname"); len(recs) != 1 || recs[0].Key != "a.example.com" || !recs[0].Current {
		t.Fatalf("records = %v", recs)
	}
	err = ro.View(func(r store.Reader) error {
		if in, err := r.Inputs(); err != nil || len(in) != 1 {
			t.Fatalf("inputs = %v, %v", in, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ro.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
}

// With no run there is no log file, and opening must not create one.
func TestOpenReadOnlyCreatesNothing(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, p := open(t, c, nil)
	s.Complete("disc", "k", []store.Obs{{Kind: "hostname", Key: "a.example.com"}})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	snap := func() map[string]string {
		m := map[string]string{}
		entries, _ := os.ReadDir(filepath.Dir(p))
		for _, e := range entries {
			b, _ := os.ReadFile(filepath.Join(filepath.Dir(p), e.Name()))
			m[e.Name()] = string(b)
		}
		return m
	}
	before := snap()
	ro, err := store.OpenReadOnly(p)
	if err != nil {
		t.Fatal(err)
	}
	if recs := viewRecords(t, ro, "hostname"); len(recs) != 1 {
		t.Fatalf("records = %v", recs)
	}
	if err := ro.Close(); err != nil {
		t.Fatal(err)
	}
	if after := snap(); !maps.Equal(before, after) {
		t.Errorf("the directory changed: %v -> %v", slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
	}
}

// If a run starts during an immutable read, retry through WAL to avoid returning data read
// across file changes.
func TestViewRereadsWhenARunStarts(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, p := open(t, c, nil)
	s.Complete("disc", "k", []store.Obs{{Kind: "hostname", Key: "a.example.com"}})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	ro, err := store.OpenReadOnly(p)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()

	var calls, last int
	err = ro.View(func(r store.Reader) error {
		calls++
		if calls == 1 {
			w, err := store.Open(p, store.Options{Clock: c.now})
			if err != nil {
				return err
			}
			t.Cleanup(func() { w.Close() })
			w.Complete("disc", "k2", []store.Obs{{Kind: "hostname", Key: "b.example.com"}})
			if err := w.Flush(); err != nil {
				return err
			}
		}
		recs, err := r.Records("hostname", nil)
		last = len(recs)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || last != 2 {
		t.Errorf("read %d times, last seeing %d records; want a second read that sees the run's commit", calls, last)
	}
}

func TestOpenReadOnlyRefusesWhatIsNotAStateDatabase(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := store.OpenReadOnly(filepath.Join(dir, "missing.db")); err == nil {
		t.Error("a missing file was opened")
	}
	if _, err := os.Stat(filepath.Join(dir, "missing.db")); err == nil {
		t.Error("a missing file was created")
	}
	junk := filepath.Join(dir, "junk.db")
	if err := writeGarbage(junk); err != nil {
		t.Fatal(err)
	}
	if _, err := store.OpenReadOnly(junk); err == nil {
		t.Error("a junk file was opened")
	}
	empty := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.OpenReadOnly(empty); err == nil {
		t.Error("an empty file was opened")
	}
	if fi, _ := os.Stat(empty); fi.Size() != 0 {
		t.Error("the empty file was given a schema")
	}
}

// Everything read in one View is one snapshot, whatever is committed meanwhile.
func TestViewIsOneSnapshot(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, p := open(t, c, nil)
	s.Complete("disc", "k", []store.Obs{{Kind: "hostname", Key: "a.example.com"}})
	mustFlush(t, s)
	ro, err := store.OpenReadOnly(p)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()

	err = ro.View(func(r store.Reader) error {
		first, err := r.Records("hostname", nil)
		if err != nil {
			return err
		}
		s.Complete("disc", "k2", []store.Obs{{Kind: "hostname", Key: "b.example.com"}})
		if err := s.Flush(); err != nil {
			return err
		}
		second, err := r.Records("hostname", nil)
		if err != nil {
			return err
		}
		if len(first) != 1 || len(second) != 1 {
			t.Errorf("the snapshot moved: %d records, then %d", len(first), len(second))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if recs := viewRecords(t, ro, "hostname"); len(recs) != 2 {
		t.Errorf("a later read does not see the commit: %v", recs)
	}
}

// A panic in the writer, here in the new-record callback, sets the sticky
// error, and Flush returns it instead of waiting for ever.
func TestWriterPanicSetsTheStickyError(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	s.OnNew(func(kind, key string, attrs map[string]any) { panic("callback boom") })
	s.Complete("st", "c1", []store.Obs{{Kind: "hostname", Key: "a.example.com"}})
	done := make(chan error, 1)
	go func() { done <- s.Flush() }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "callback boom") {
			t.Errorf("Flush = %v, want the panic", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Flush hung after a panic in the writer")
	}
	// Later writes fail with the same error rather than hang.
	s.Complete("st", "c2", nil)
	if err := s.Flush(); err == nil {
		t.Error("the sticky error was cleared")
	}
}

// jobRows lists the jobs table of the state database at p as "procedure|key".
func jobRows(t *testing.T, p string) []string {
	t.Helper()
	return dbStrings(t, p, "SELECT procedure||'|'||key FROM jobs")
}

// dbStrings runs a one-column query on the state database at p, through a connection of its own,
// and returns the sorted values.
func dbStrings(t *testing.T, p, q string, args ...any) []string {
	t.Helper()
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

// Put stores an analysis's or the guard's observations without a jobs row; Complete still
// writes one.
func TestPut_LeavesNoJobsRow(t *testing.T) {
	t.Parallel()
	s, p := open(t, newClock(), nil)
	s.Put("findings", "", []store.Obs{{Kind: "finding", Key: "f1", Attrs: map[string]any{"severity": "high"}}})
	s.Put("guard", "192.0.2.9", []store.Obs{{Kind: "excluded", Key: "192.0.2.9", Attrs: map[string]any{"reason": "excluded"}}})
	s.Complete("crtsh", "k1", []store.Obs{{Kind: "hostname", Key: "a.example.com"}})
	mustFlush(t, s)

	if got := dbStrings(t, p, "SELECT producer||'|'||job_key FROM observations"); !slices.Equal(got, []string{"crtsh|k1", "findings|", "guard|192.0.2.9"}) {
		t.Errorf("observations = %q, want crtsh's, findings' and guard's", got)
	}
	if got := jobRows(t, p); !slices.Equal(got, []string{"crtsh|k1"}) {
		t.Errorf("jobs = %q, want only the completed job crtsh|k1", got)
	}

	// A later Put for the same producer adds no jobs row either.
	s.Put("findings", "", []store.Obs{{Kind: "finding", Key: "f2"}})
	mustFlush(t, s)
	if got := jobRows(t, p); !slices.Equal(got, []string{"crtsh|k1"}) {
		t.Errorf("jobs after a second Put = %q", got)
	}
}

// Put's records are current, are dated like Complete's, and merge with a procedure's
// observations field by field.
func TestPut_RecordsAreCurrentAndMerge(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, _ := open(t, c, nil)
	s.Put("thirdparty-cname", "", []store.Obs{{Kind: "third_party", Key: "only-put"}})
	mustFlush(t, s)
	r := rec(t, s, "third_party", "only-put")
	if !r.Current || r.FirstSeen != "2026-11-01" || r.LastSeen != "2026-11-01" ||
		!slices.Equal(r.Producers, []string{"thirdparty-cname"}) {
		t.Errorf("a record only Put writes = %+v, want current, dated today, produced by thirdparty-cname", r)
	}

	c.advance(48 * time.Hour)
	s.Complete("spf", "a.com", []store.Obs{{Kind: "third_party", Key: "tp", Attrs: map[string]any{"src": "spf", "only_spf": "1"}}})
	s.Put("thirdparty-cname", "", []store.Obs{
		{Kind: "third_party", Key: "only-put"},
		{Kind: "third_party", Key: "tp", Attrs: map[string]any{"src": "cname", "only_cname": "2"}},
	})
	mustFlush(t, s)
	if r := rec(t, s, "third_party", "only-put"); !r.Current || r.FirstSeen != "2026-11-01" || r.LastSeen != "2026-11-03" {
		t.Errorf("a record Put again = %+v, want first_seen kept and last_seen moved", r)
	}

	rs, err := s.Records("third_party", []string{"spf", "thirdparty-cname"})
	if err != nil {
		t.Fatal(err)
	}
	var tp store.Record
	for _, r := range rs {
		if r.Key == "tp" {
			tp = r
		}
	}
	if !tp.Current || tp.Attrs["src"] != "cname" || tp.Attrs["only_spf"] != "1" || tp.Attrs["only_cname"] != "2" {
		t.Errorf("merged with thirdparty-cname last = %+v", tp)
	}
	if !slices.Equal(tp.Producers, []string{"spf", "thirdparty-cname"}) {
		t.Errorf("producers = %v, want spf and thirdparty-cname", tp.Producers)
	}
	rs, _ = s.Records("third_party", []string{"thirdparty-cname", "spf"})
	for _, r := range rs {
		if r.Key == "tp" && r.Attrs["src"] != "spf" {
			t.Errorf("merged with spf last = %v, the order must decide", r.Attrs)
		}
	}
}

// A second Put for the same producer and key drops what it no longer produces: the dropped
// records stop being current unless another producer still observes them. A Put under another
// key of the same producer leaves the first key's observations alone.
func TestPut_DropsWhatItNoLongerProduces(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	s.Put("findings", "", []store.Obs{{Kind: "x", Key: "a"}, {Kind: "x", Key: "b"}, {Kind: "x", Key: "shared"}})
	s.Complete("st", "k", []store.Obs{{Kind: "x", Key: "shared"}})
	mustFlush(t, s)
	for _, k := range []string{"a", "b", "shared"} {
		if !rec(t, s, "x", k).Current {
			t.Fatalf("x/%s should be current after the first Put", k)
		}
	}
	before := s.KindVersion("x")

	s.Put("findings", "", []store.Obs{{Kind: "x", Key: "a"}})
	mustFlush(t, s)
	if !rec(t, s, "x", "a").Current {
		t.Error("a record still produced must stay current")
	}
	if rec(t, s, "x", "b").Current {
		t.Error("a record the producer dropped must stop being current")
	}
	if !rec(t, s, "x", "shared").Current {
		t.Error("a dropped record a procedure still observes must stay current")
	}
	obs, err := s.Observations("x", "findings")
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Key != "a" {
		t.Errorf("findings' observations = %v, want only a", obs)
	}
	if s.KindVersion("x") == before {
		t.Error("a dropped observation must change the kind version")
	}

	// The guard keeps one key per address: a Put under another key keeps the first one's.
	s.Put("guard", "192.0.2.9", []store.Obs{{Kind: "excluded", Key: "192.0.2.9"}})
	s.Put("guard", "192.0.2.10", []store.Obs{{Kind: "excluded", Key: "192.0.2.10"}})
	mustFlush(t, s)
	for _, k := range []string{"192.0.2.9", "192.0.2.10"} {
		if !rec(t, s, "excluded", k).Current {
			t.Errorf("excluded %s should be current: one key's Put must not drop another's", k)
		}
	}
	// Dropping everything leaves the record on file, not current.
	s.Put("guard", "192.0.2.9", nil)
	mustFlush(t, s)
	if r := rec(t, s, "excluded", "192.0.2.9"); r.Current {
		t.Errorf("an empty Put must leave its record not current: %+v", r)
	}
}

// Observers lists only completed jobs, so it never returns an analysis or the guard, even for a
// record they also produce.
func TestPut_ObserversNeverReturnAnAnalysisOrTheGuard(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	s.Put("findings", "", []store.Obs{{Kind: "root", Key: "x.org"}, {Kind: "root", Key: "y.org"}})
	s.Put("candidate-rank", "", []store.Obs{{Kind: "root", Key: "x.org"}})
	s.Put("guard", "192.0.2.9", []store.Obs{{Kind: "root", Key: "x.org"}})
	s.Complete("crtsh", "k1", []store.Obs{{Kind: "root", Key: "x.org"}})
	mustFlush(t, s)

	// The Put observations are stored and keep their records current.
	if !rec(t, s, "root", "y.org").Current {
		t.Error("y.org, which only an analysis produces, should be current")
	}
	if r := rec(t, s, "root", "x.org"); !slices.Equal(r.Producers, []string{"candidate-rank", "crtsh", "findings", "guard"}) {
		t.Errorf("x.org producers = %v", r.Producers)
	}

	got, err := s.Observers("root")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got["x.org"]) != 1 || got["x.org"][0] != (store.Observer{Procedure: "crtsh", JobKey: "k1"}) {
		t.Errorf("observers = %v, want only crtsh/k1 observing x.org", got)
	}
}

// A Put that changes no record leaves its kind's version alone, so re-deriving the same records
// on the same day invalidates no cache. A changed attribute, a record that returns, and a new day
// (which moves last_seen) each move it.
func TestPut_UnchangedRecordsKeepTheVersion(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, _ := open(t, c, nil)
	put := func(obs ...store.Obs) uint64 {
		t.Helper()
		s.Put("findings", "", obs)
		mustFlush(t, s)
		return s.KindVersion("finding")
	}
	f1 := store.Obs{Kind: "finding", Key: "f1", Attrs: map[string]any{"severity": "low"}}
	v := put(f1)
	if got := put(f1); got != v {
		t.Errorf("the same records on the same day moved the version from %d to %d", v, got)
	}
	v = put(store.Obs{Kind: "finding", Key: "f1", Attrs: map[string]any{"severity": "high"}})
	if r := rec(t, s, "finding", "f1"); r.Str("severity") != "high" {
		t.Fatalf("changed attrs not stored: %v", r.Attrs)
	}
	if got := put(f1); got == v {
		t.Error("a changed attribute must move the version")
	}
	v = put() // f1 is no longer derived
	if got := put(f1); got == v || !rec(t, s, "finding", "f1").Current {
		t.Error("a record derived again must be current and move the version")
	}
	v = s.KindVersion("finding")
	c.advance(24 * time.Hour)
	if got := put(f1); got == v {
		t.Error("a new day must move the version")
	}
	if r := rec(t, s, "finding", "f1"); r.LastSeen != "2026-11-02" || r.FirstSeen != "2026-11-01" {
		t.Errorf("seen = %s..%s, want 2026-11-01..2026-11-02", r.FirstSeen, r.LastSeen)
	}
}

// Completing a job always moves the versions of its kinds, even with unchanged observations,
// because the job's completion changes who observes its records.
func TestComplete_AlwaysMovesTheVersion(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	a := store.Obs{Kind: "x", Key: "a", Attrs: map[string]any{"n": 1}}
	s.Complete("st", "c1", []store.Obs{a})
	mustFlush(t, s)
	v := s.KindVersion("x")
	s.Complete("st", "c1", []store.Obs{a})
	mustFlush(t, s)
	if s.KindVersion("x") == v {
		t.Error("a completed job must move its kinds' versions")
	}
}

// Put bumps the versions of the kinds it writes, and adds nothing to any completed list.
func TestPut_BumpsKindVersionAndCompletesNothing(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	v0 := s.KindVersion("finding")
	s.Put("findings", "", []store.Obs{{Kind: "finding", Key: "f1"}})
	mustFlush(t, s)
	v1 := s.KindVersion("finding")
	if v1 == v0 {
		t.Error("a Put must change the version of the kind it writes")
	}
	if s.KindVersion("excluded") != 0 {
		t.Error("a Put must not change another kind's version")
	}
	s.Put("guard", "192.0.2.9", []store.Obs{{Kind: "excluded", Key: "192.0.2.9"}})
	mustFlush(t, s)
	if s.KindVersion("excluded") == 0 {
		t.Error("the guard's Put must change the excluded kind's version")
	}

	for _, name := range []string{"findings", "guard"} {
		done, err := s.Completed(name)
		if err != nil || len(done) != 0 {
			t.Errorf("Completed(%q) = %v, %v; want nothing", name, done, err)
		}
	}
	if obs, _ := s.Observations("finding", "findings"); len(obs) != 1 {
		t.Errorf("findings' observations = %v, want f1", obs)
	}
}

// CompleteKeeping keeps what the job observed before and did not observe again, and a
// provisional observation never replaces the job's earlier one; one the job never made is stored.
func TestCompleteKeeping(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, _ := open(t, c, nil)
	s.Complete("crawl", "j", []store.Obs{
		{Kind: "url", Key: "/", Attrs: map[string]any{"status": 200, "title": "Home"}},
		{Kind: "url", Key: "/contact", Attrs: map[string]any{"status": 200}},
	})
	mustFlush(t, s)

	c.advance(48 * time.Hour)
	s.CompleteKeeping("crawl", "j", []store.Obs{
		{Kind: "url", Key: "/", Attrs: map[string]any{"status": 202, "challenge": "SiteGround"}, Provisional: true},
		{Kind: "url", Key: "/new", Attrs: map[string]any{"status": 202, "challenge": "SiteGround"}, Provisional: true},
		{Kind: "url", Key: "/fresh", Attrs: map[string]any{"status": 200}},
	})
	mustFlush(t, s)
	if r := rec(t, s, "url", "/"); !r.Current || r.Attrs["title"] != "Home" || r.Attrs["challenge"] != nil || r.LastSeen != "2026-11-01" {
		t.Errorf("a provisional observation replaced the earlier one: %+v", r)
	}
	if r := rec(t, s, "url", "/contact"); !r.Current {
		t.Errorf("an observation the job did not make again was dropped: %+v", r)
	}
	if r := rec(t, s, "url", "/new"); !r.Current || r.Attrs["challenge"] != "SiteGround" {
		t.Errorf("a provisional observation new to the job was not stored: %+v", r)
	}
	if r := rec(t, s, "url", "/fresh"); !r.Current || r.LastSeen != "2026-11-03" {
		t.Errorf("an ordinary observation was not stored: %+v", r)
	}
	if done, err := s.Completed("crawl"); err != nil || !hasKey(done, "j") {
		t.Errorf("job not completed: %v %v", done, err)
	}

	// A later answer replaces them all as usual.
	s.Complete("crawl", "j", []store.Obs{{Kind: "url", Key: "/", Attrs: map[string]any{"status": 200, "title": "Home"}}})
	mustFlush(t, s)
	for _, key := range []string{"/contact", "/new", "/fresh"} {
		if r := rec(t, s, "url", key); r.Current {
			t.Errorf("%s still current after a full answer: %+v", key, r)
		}
	}
}

// Completing a job moves its kinds' versions even when its observations stand or are kept, so
// a support cache sees the job observing them again after a redo.
func TestCompleteKeeping_MovesTheVersionAfterRedo(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	s.Complete("crawl", "j", []store.Obs{{Kind: "url", Key: "/"}, {Kind: "page", Key: "/a"}})
	mustFlush(t, s)
	if err := s.Redo("crawl"); err != nil {
		t.Fatal(err)
	}
	u, p := s.KindVersion("url"), s.KindVersion("page")
	s.CompleteKeeping("crawl", "j", []store.Obs{{Kind: "url", Key: "/", Provisional: true}})
	mustFlush(t, s)
	if s.KindVersion("url") == u {
		t.Error("a standing provisional observation must still move its kind's version")
	}
	if s.KindVersion("page") == p {
		t.Error("a kept observation must still move its kind's version")
	}
	if obs, err := s.Observers("page"); err != nil || len(obs["/a"]) != 1 {
		t.Errorf("Observers(page) = %v, %v; want the job", obs, err)
	}
}

// A provisional duplicate within one job never replaces the job's ordinary observation.
func TestComplete_ProvisionalDuplicateDoesNotReplaceOrdinary(t *testing.T) {
	t.Parallel()
	s, _ := open(t, newClock(), nil)
	s.Complete("crawl", "j", []store.Obs{{Kind: "url", Key: "/", Attrs: map[string]any{"title": "Old"}}})
	mustFlush(t, s)
	s.Complete("crawl", "j", []store.Obs{
		{Kind: "url", Key: "/", Attrs: map[string]any{"title": "New"}},
		{Kind: "url", Key: "/", Attrs: map[string]any{"challenge": "x"}, Provisional: true},
	})
	mustFlush(t, s)
	if r := rec(t, s, "url", "/"); r.Attrs["title"] != "New" || r.Attrs["challenge"] != nil {
		t.Errorf("record = %+v, want the ordinary observation", r)
	}
}

// A Flush with nothing queued takes no write lock, so another connection holding it cannot
// leave the store with a persistent error.
func TestFlush_NothingQueuedTakesNoWriteLock(t *testing.T) {
	t.Parallel()
	s, p := open(t, newClock(), nil)
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(t.Context(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Flush() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Flush() = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Flush waited for another connection's write lock")
	}
	if _, err := conn.ExecContext(t.Context(), "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	s.Complete("crawl", "j", []store.Obs{{Kind: "url", Key: "/"}})
	mustFlush(t, s)
}

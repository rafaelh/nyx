package store_test

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// request is a recorded third-party request named id, sent at the given second past the clock's
// start.
func request(id string, second int) egress.RequestRecord {
	at := time.Date(2026, 11, 1, 10, 0, second, 123456789, time.UTC)
	return egress.RequestRecord{ID: id, Type: "source", Host: "api.example.net", Port: 443,
		URL: "https://api.example.net/v1/lookup?q=" + id, Route: "direct", Local: "192.0.2.50:40000",
		OpenedAt: at, SentAt: at.Add(time.Millisecond)}
}

// references reads Reader.References for refs through a read-only view of the database at p.
func references(t *testing.T, p string, refs ...store.Ref) (reqs []egress.RequestRecord, unreferenced bool) {
	t.Helper()
	ro, err := store.OpenReadOnly(p)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	err = ro.View(func(r store.Reader) (err error) {
		reqs, unreferenced, err = r.References(refs)
		return err
	})
	if err != nil {
		t.Fatalf("References(%v): %v", refs, err)
	}
	return reqs, unreferenced
}

// evidenceOf reads Reader.Evidence for kind through a read-only view of the database at p.
func evidenceOf(t *testing.T, p, kind string) map[string][]store.Ref {
	t.Helper()
	ro, err := store.OpenReadOnly(p)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	var ev map[string][]store.Ref
	if err := ro.View(func(r store.Reader) (err error) { ev, err = r.Evidence(kind); return err }); err != nil {
		t.Fatalf("Evidence(%s): %v", kind, err)
	}
	return ev
}

// requestIDs lists the IDs of reqs in order, so a request listed twice shows twice.
func requestIDs(reqs []egress.RequestRecord) []string {
	ids := make([]string, len(reqs))
	for i, r := range reqs {
		ids[i] = r.ID
	}
	slices.Sort(ids)
	return ids
}

// wantRequests fails the test unless reqs are exactly want, each once and with every field as
// recorded, in any order.
func wantRequests(t *testing.T, what string, reqs []egress.RequestRecord, want ...egress.RequestRecord) {
	t.Helper()
	enc := func(rs []egress.RequestRecord) []string {
		out := make([]string, len(rs))
		for i, r := range rs {
			b, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			out[i] = string(b)
		}
		slices.Sort(out)
		return out
	}
	if got, w := enc(reqs), enc(want); !slices.Equal(got, w) {
		t.Errorf("%s: requests = %v, want %v\n got  %q\n want %q", what, requestIDs(reqs), requestIDs(want), got, w)
	}
}

// query runs a one-column query on the database at p, as dbStrings does, but reports a failed
// query, such as one of a table or column the database lacks, as a test error and returns nil.
func query(t *testing.T, p, q string, args ...any) []string {
	t.Helper()
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	out, err := func() ([]string, error) {
		rows, err := db.Query(q, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, rows.Err()
	}()
	if err != nil {
		t.Errorf("%s: %v", q, err)
		return nil
	}
	slices.Sort(out)
	return out
}

// attemptOf returns the stored attempt of producer's observation of kind/key under job, "NULL"
// if it has none, or "unknown" if it cannot be read.
func attemptOf(t *testing.T, p, kind, key, producer, job string) string {
	t.Helper()
	got := query(t, p, "SELECT ifnull(attempt,'NULL') FROM observations WHERE kind=? AND key=? AND producer=? AND job_key=?",
		kind, key, producer, job)
	if len(got) != 1 {
		t.Errorf("attempt of the observation %s/%s by %s/%s: read %d rows, want 1", kind, key, producer, job, len(got))
		return "unknown"
	}
	return got[0]
}

// attemptCount counts the stored attempts, or returns "unknown" if they cannot be read.
func attemptCount(t *testing.T, p string) string {
	t.Helper()
	if got := query(t, p, "SELECT count(*) FROM attempts"); len(got) == 1 {
		return got[0]
	}
	return "unknown"
}

// A job that writes observations stores one attempt with its requests, shared by every
// observation it wrote; a job that writes none stores no attempt.
func TestComplete_StoresAnAttemptOnlyWithObservations(t *testing.T) {
	t.Parallel()
	s, p := open(t, newClock(), nil)
	r1, r2, r3 := request("r1", 1), request("r2", 2), request("r3", 3)
	s.Complete("crtsh", "example.com", []store.Obs{{Kind: "hostname", Key: "a.example.com"}, {Kind: "hostname", Key: "b.example.com"}}, r1, r2)
	s.Complete("rdap", "192.0.2.1", nil, r3)
	mustFlush(t, s)

	if got := attemptCount(t, p); got != "1" {
		t.Errorf("attempts = %s, want 1: the job with observations stores one and the job without stores none", got)
	}
	a := attemptOf(t, p, "hostname", "a.example.com", "crtsh", "example.com")
	b := attemptOf(t, p, "hostname", "b.example.com", "crtsh", "example.com")
	if a == "NULL" || a != b {
		t.Errorf("attempts of the job's observations = %s and %s, want the same stored attempt", a, b)
	}
	reqs, unref := references(t, p, store.Ref{Kind: "hostname", Key: "a.example.com"}, store.Ref{Kind: "hostname", Key: "b.example.com"})
	wantRequests(t, "two observations of one attempt", reqs, r1, r2)
	if unref {
		t.Error("observations with a recorded attempt are reported unreferenced")
	}
}

// A stored request keeps every field, with its times at full precision.
func TestReferences_KeepEveryField(t *testing.T) {
	t.Parallel()
	s, p := open(t, newClock(), nil)
	opened := time.Date(2026, 11, 1, 10, 0, 0, 123456789, time.UTC)
	full := egress.RequestRecord{ID: "full", Type: "http", Address: "192.0.2.10", Host: "www.example.com", Port: 8443,
		URL: "https://www.example.com:8443/login?next=%2F", ServerName: "www.example.com", Transport: "tcp",
		Name: "www.example.com", RecordType: "A", Route: "relay-broker", BrokerURL: "https://broker.example.net/fetch?u=x",
		Local: "[2001:db8::5]:51234", OpenedAt: opened, SentAt: opened.Add(987654321), Outcome: "no-answer",
		RequestID: "0123456789abcdef0123456789abcdef"}
	s.Complete("web", "https://www.example.com:8443/", []store.Obs{{Kind: "web_service", Key: "https://www.example.com:8443/"}}, full)
	mustFlush(t, s)
	reqs, _ := references(t, p, store.Ref{Kind: "web_service", Key: "https://www.example.com:8443/"})
	wantRequests(t, "a request with every field", reqs, full)
}

// Evidence reported by two procedures references the requests of both, and a request behind
// several pieces of evidence, such as a pooled connection's DNS query, is listed once.
func TestReferences_MergeRequestsByID(t *testing.T) {
	t.Parallel()
	s, p := open(t, newClock(), nil)
	shared := request("dns-shared", 0)
	r1, r2, r3 := request("r1", 1), request("r2", 2), request("r3", 3)
	s.Complete("crtsh", "example.com", []store.Obs{{Kind: "hostname", Key: "a.example.com"}}, shared, r1)
	s.Complete("archive", "example.com", []store.Obs{{Kind: "hostname", Key: "a.example.com"}}, shared, r2)
	s.Complete("web", "https://a.example.com/", []store.Obs{{Kind: "web_service", Key: "https://a.example.com/"}}, r3, shared)
	s.Complete("web", "https://b.example.com/", []store.Obs{{Kind: "web_service", Key: "https://b.example.com/"}}, request("other", 4))
	mustFlush(t, s)

	reqs, unref := references(t, p, store.Ref{Kind: "hostname", Key: "a.example.com"})
	wantRequests(t, "a record two procedures observed", reqs, shared, r1, r2)
	if unref {
		t.Error("a record two procedures observed with recorded attempts is reported unreferenced")
	}
	reqs, _ = references(t, p, store.Ref{Kind: "hostname", Key: "a.example.com"}, store.Ref{Kind: "web_service", Key: "https://a.example.com/"})
	wantRequests(t, "two records sharing a request", reqs, shared, r1, r2, r3)
}

// An analysis's observation of a record is not a piece of its evidence: it neither adds requests
// nor makes the record unreferenced, and the analysis's Put stores no attempt.
func TestReferences_SkipAnalysisObservations(t *testing.T) {
	t.Parallel()
	s, p := open(t, newClock(), nil)
	r1 := request("r1", 1)
	ws := store.Obs{Kind: "web_service", Key: "https://a.example.com/", Attrs: map[string]any{"status": 200}}
	s.Complete("web", "https://a.example.com/", []store.Obs{ws}, r1)
	s.Put("attribution", "", []store.Obs{{Kind: "web_service", Key: "https://a.example.com/", Attrs: map[string]any{"provider": "x"}}})
	s.Put("findings", "", []store.Obs{{Kind: "finding", Key: "f1", Evidence: []store.Ref{{Kind: "web_service", Key: "https://a.example.com/"}}}})
	mustFlush(t, s)

	if got := attemptOf(t, p, "web_service", "https://a.example.com/", "attribution", ""); got != "NULL" {
		t.Errorf("an analysis's observation has attempt %s, want none", got)
	}
	if got := attemptOf(t, p, "finding", "f1", "findings", ""); got != "NULL" {
		t.Errorf("a finding has attempt %s, want none", got)
	}
	reqs, unref := references(t, p, store.Ref{Kind: "web_service", Key: "https://a.example.com/"})
	wantRequests(t, "a record a procedure and an analysis observe", reqs, r1)
	if unref {
		t.Error("an analysis's observation made the record unreferenced")
	}
}

// A same-day re-run that changes nothing still takes the new attempt, so the evidence references
// the latest requests; a changed observation does too.
func TestComplete_UnchangedObservationTakesTheNewAttempt(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, p := open(t, c, nil)
	ob := store.Obs{Kind: "open_port", Key: "192.0.2.1:443", Attrs: map[string]any{"port": 443}}
	ref := store.Ref{Kind: "open_port", Key: "192.0.2.1:443"}
	s.Complete("ports", "192.0.2.1", []store.Obs{ob}, request("first", 1))
	mustFlush(t, s)
	first := attemptOf(t, p, "open_port", "192.0.2.1:443", "ports", "192.0.2.1")

	second := request("second", 2)
	s.Complete("ports", "192.0.2.1", []store.Obs{ob}, second)
	mustFlush(t, s)
	if got := attemptOf(t, p, "open_port", "192.0.2.1:443", "ports", "192.0.2.1"); got == first || got == "NULL" {
		t.Errorf("attempt after an unchanged re-run = %s, want a new one (was %s)", got, first)
	}
	reqs, _ := references(t, p, ref)
	wantRequests(t, "after an unchanged re-run", reqs, second)

	c.advance(24 * time.Hour)
	third := request("third", 3)
	s.Complete("ports", "192.0.2.1", []store.Obs{{Kind: "open_port", Key: "192.0.2.1:443", Attrs: map[string]any{"port": 443, "tls": true}}}, third)
	mustFlush(t, s)
	reqs, _ = references(t, p, ref)
	wantRequests(t, "after a changed re-run", reqs, third)
}

// A provisional observation that stands keeps the attempt of the observation it stands for, and
// so does one CompleteKeeping keeps; what the job wrote takes the new attempt. A job whose
// observations all stand or are kept writes no attempt.
func TestCompleteKeeping_KeptObservationsKeepTheirAttempt(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, p := open(t, c, nil)
	first := request("first", 1)
	s.Complete("crawl", "j", []store.Obs{
		{Kind: "url", Key: "/", Attrs: map[string]any{"status": 200, "title": "Home"}},
		{Kind: "url", Key: "/contact", Attrs: map[string]any{"status": 200}},
	}, first)
	mustFlush(t, s)

	c.advance(48 * time.Hour)
	second := request("second", 2)
	s.CompleteKeeping("crawl", "j", []store.Obs{
		{Kind: "url", Key: "/", Attrs: map[string]any{"status": 202, "challenge": "SiteGround"}, Provisional: true},
		{Kind: "url", Key: "/new", Attrs: map[string]any{"status": 202, "challenge": "SiteGround"}, Provisional: true},
		{Kind: "url", Key: "/fresh", Attrs: map[string]any{"status": 200}},
	}, second)
	mustFlush(t, s)
	for _, k := range []string{"/", "/contact"} {
		reqs, unref := references(t, p, store.Ref{Kind: "url", Key: k})
		wantRequests(t, k+", which stands or is kept", reqs, first)
		if unref {
			t.Errorf("%s, which stands or is kept, is reported unreferenced", k)
		}
	}
	for _, k := range []string{"/new", "/fresh"} {
		reqs, _ := references(t, p, store.Ref{Kind: "url", Key: k})
		wantRequests(t, k+", which the job wrote", reqs, second)
	}

	n := attemptCount(t, p)
	c.advance(24 * time.Hour)
	s.CompleteKeeping("crawl", "j", []store.Obs{{Kind: "url", Key: "/", Attrs: map[string]any{"challenge": "x"}, Provisional: true}}, request("third", 3))
	mustFlush(t, s)
	if got := attemptCount(t, p); got != n {
		t.Errorf("attempts = %s after a job whose observations all stood or were kept, want %s", got, n)
	}
	for _, k := range []string{"/", "/contact"} {
		reqs, _ := references(t, p, store.Ref{Kind: "url", Key: k})
		wantRequests(t, k+" after a second challenge", reqs, first)
	}
}

// wantNoOrphans fails the test unless every stored attempt is some observation's, and every
// observation's attempt is stored.
func wantNoOrphans(t *testing.T, p, after string) {
	t.Helper()
	stored := query(t, p, "SELECT id FROM attempts")
	used := query(t, p, "SELECT DISTINCT attempt FROM observations WHERE attempt IS NOT NULL")
	if len(stored) == 0 || !slices.Equal(stored, used) {
		t.Errorf("after %s: stored attempts %v, attempts observations use %v; want the same", after, stored, used)
	}
}

// orphanSetup completes jobs j and k of procedure st and then repeats j unchanged with new
// requests, leaving j's first attempt to no observation. It returns j's latest and k's requests.
func orphanSetup(t *testing.T, s *store.Store) (j, k egress.RequestRecord) {
	t.Helper()
	j, k = request("j2", 3), request("k1", 2)
	a := store.Obs{Kind: "x", Key: "a", Attrs: map[string]any{"n": 1}}
	s.Complete("st", "j", []store.Obs{a}, request("j1", 1))
	s.Complete("st", "k", []store.Obs{{Kind: "x", Key: "b"}}, k)
	s.Complete("st", "gone", []store.Obs{{Kind: "x", Key: "c"}}, request("gone1", 4))
	s.Put("findings", "", []store.Obs{{Kind: "finding", Key: "f", Evidence: []store.Ref{{Kind: "x", Key: "a"}}}})
	mustFlush(t, s)
	s.Complete("st", "j", []store.Obs{a}, j)
	s.Complete("st", "gone", nil) // no longer observes c
	mustFlush(t, s)
	return j, k
}

// The sweeps at the end of a run, of a redo and of retiring jobs delete the attempts no
// observation has, and only those. A job that failed in a redo keeps its attempt.
func TestSweeps_DeleteOnlyUnreferencedAttempts(t *testing.T) {
	t.Parallel()
	sweeps := []struct {
		name  string
		sweep func(*store.Store) error
		kGone bool // whether the sweep drops k's observation
	}{
		{"FinishRun", func(s *store.Store) error { return s.FinishRun(nil) }, false},
		{"FinishRedo", func(s *store.Store) error {
			if err := s.Redo("st"); err != nil {
				return err
			}
			// j runs again unchanged; k fails, and is still a valid job.
			s.Complete("st", "j", []store.Obs{{Kind: "x", Key: "a", Attrs: map[string]any{"n": 1}}}, request("j3", 5))
			_, err := s.FinishRedo("st", map[string]struct{}{"j": {}, "k": {}})
			return err
		}, false},
		{"Retire", func(s *store.Store) error {
			_, err := s.Retire("st", map[string]struct{}{"j": {}, "gone": {}})
			return err
		}, true},
	}
	for _, sw := range sweeps {
		t.Run(sw.name, func(t *testing.T) {
			t.Parallel()
			s, p := open(t, newClock(), nil)
			j, k := orphanSetup(t, s)
			if err := sw.sweep(s); err != nil {
				t.Fatal(err)
			}
			mustFlush(t, s)
			wantNoOrphans(t, p, sw.name)
			want := "2"
			if sw.kGone {
				want = "1"
			}
			if got := attemptCount(t, p); got != want {
				t.Errorf("attempts after %s = %s, want %s", sw.name, got, want)
			}
			if sw.name == "FinishRedo" {
				j = request("j3", 5)
			}
			reqs, _ := references(t, p, store.Ref{Kind: "x", Key: "a"})
			wantRequests(t, "j's record after "+sw.name, reqs, j)
			if !sw.kGone {
				reqs, _ = references(t, p, store.Ref{Kind: "x", Key: "b"})
				wantRequests(t, "k's record after "+sw.name, reqs, k)
			}
			if got := dbStrings(t, p, "SELECT key FROM observations WHERE kind='finding'"); !slices.Equal(got, []string{"f"}) {
				t.Errorf("findings after %s = %v, want the analysis's finding untouched", sw.name, got)
			}
		})
	}
}

// The store removes a configured key from the requests it stores, whatever field holds it.
func TestComplete_RedactsKeysFromStoredRequests(t *testing.T) {
	t.Parallel()
	const key = "TOPSECRETKEY"
	s, p := open(t, newClock(), config.NewRedactor(key))
	r := request("r1", 1)
	r.URL = "https://api.example.net/v1/lookup?q=example.com&key=" + key
	r.BrokerURL = "https://broker.example.net/fetch?u=" + key
	r.Name = key + ".example.net"
	s.Complete("shodan", "192.0.2.1", []store.Obs{{Kind: "reported_port", Key: "192.0.2.1:22"}}, r)
	mustFlush(t, s)

	reqs, _ := references(t, p, store.Ref{Kind: "reported_port", Key: "192.0.2.1:22"})
	if len(reqs) != 1 {
		t.Fatalf("requests = %v, want the one recorded", requestIDs(reqs))
	}
	if b, _ := json.Marshal(reqs[0]); strings.Contains(string(b), key) {
		t.Errorf("the stored request holds the key: %s", b)
	}
	if !strings.HasPrefix(reqs[0].URL, "https://api.example.net/v1/lookup?q=example.com&key=") {
		t.Errorf("url = %q, want the URL with only the key removed", reqs[0].URL)
	}
	if got := query(t, p, "SELECT requests FROM attempts"); len(got) != 1 || strings.Contains(got[0], key) {
		t.Errorf("stored attempts = %q, want one without the key", got)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{p, p + "-wal", p + "-shm"} {
		b, err := os.ReadFile(f)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if strings.Contains(string(b), key) {
			t.Errorf("%s holds the key", filepath.Base(f))
		}
	}
}

// An analysis's observations carry their evidence, sorted and unique, and Evidence reads it for
// the current observations of a kind; an observation stored without evidence has none.
func TestPut_StoresEvidence(t *testing.T) {
	t.Parallel()
	s, p := open(t, newClock(), nil)
	port := store.Ref{Kind: "open_port", Key: "192.0.2.1:22"}
	web := store.Ref{Kind: "web_service", Key: "https://a.example.com/"}
	s.Put("findings", "", []store.Obs{
		{Kind: "finding", Key: "f1", Attrs: map[string]any{"severity": "high"}, Evidence: []store.Ref{web, port, web}},
		{Kind: "finding", Key: "f2", Evidence: []store.Ref{port}},
		{Kind: "finding", Key: "f3"},
	})
	s.Put("attribution", "", []store.Obs{{Kind: "third_party", Key: "t1", Evidence: []store.Ref{web}}})
	mustFlush(t, s)

	ev := evidenceOf(t, p, "finding")
	if got := ev["f1"]; !slices.Equal(got, []store.Ref{port, web}) {
		t.Errorf("f1 evidence = %v, want %v sorted and unique", got, []store.Ref{port, web})
	}
	if got := ev["f2"]; !slices.Equal(got, []store.Ref{port}) {
		t.Errorf("f2 evidence = %v, want %v", got, []store.Ref{port})
	}
	if got, ok := ev["f3"]; ok {
		t.Errorf("f3, stored without evidence, has evidence %v", got)
	}
	if _, ok := ev["t1"]; ok || len(ev) != 2 {
		t.Errorf("evidence = %v, want only f1's and f2's", ev)
	}
	if got := evidenceOf(t, p, "third_party")["t1"]; !slices.Equal(got, []store.Ref{web}) {
		t.Errorf("t1 evidence = %v, want %v", got, []store.Ref{web})
	}

	s.Put("findings", "", []store.Obs{{Kind: "finding", Key: "f1", Attrs: map[string]any{"severity": "high"}, Evidence: []store.Ref{port, web}}})
	mustFlush(t, s)
	if ev := evidenceOf(t, p, "finding"); len(ev) != 1 || ev["f2"] != nil {
		t.Errorf("evidence = %v, want only f1's once f2 is no longer derived", ev)
	}
}

// A Put whose evidence changed rewrites the observation, even with the same attributes on the
// same day; one with the same evidence, in any order, does not. This holds both for a Store that
// knows what it last stored and for one that must compare with the database.
func TestPut_RewritesOnlyChangedEvidence(t *testing.T) {
	t.Parallel()
	c := newClock()
	s, p := open(t, c, nil)
	port := store.Ref{Kind: "open_port", Key: "192.0.2.1:22"}
	web := store.Ref{Kind: "web_service", Key: "https://a.example.com/"}
	finding := func(ev ...store.Ref) store.Obs {
		return store.Obs{Kind: "finding", Key: "f1", Attrs: map[string]any{"severity": "high"}, Evidence: ev}
	}
	put := func(s *store.Store, want bool, what string, ob store.Obs) {
		t.Helper()
		v := s.KindVersion("finding")
		got, err := s.PutNow("findings", "", []store.Obs{ob})
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: PutNow changed = %v, want %v", what, got, want)
		}
		if moved := s.KindVersion("finding") != v; moved != want {
			t.Errorf("%s: the kind's version moved = %v, want %v", what, moved, want)
		}
	}
	wantEvidence := func(what string, want ...store.Ref) {
		t.Helper()
		if got := evidenceOf(t, p, "finding")["f1"]; !slices.Equal(got, want) {
			t.Errorf("%s: evidence = %v, want %v", what, got, want)
		}
	}

	put(s, true, "the first Put", finding(port))
	put(s, false, "the same evidence", finding(port))
	put(s, true, "added evidence", finding(port, web))
	wantEvidence("added evidence", port, web)
	put(s, false, "the same evidence in another order", finding(web, port))

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := reopen(t, c, p)
	put(s2, false, "the same evidence after reopening", finding(web, port))
	put(s2, true, "changed evidence after reopening", finding(web))
	wantEvidence("changed evidence after reopening", web)
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	s3 := reopen(t, c, p)
	put(s3, true, "evidence dropped after reopening", finding())
	if ev, ok := evidenceOf(t, p, "finding")["f1"]; ok {
		t.Errorf("evidence after a Put without any = %v, want none", ev)
	}
}

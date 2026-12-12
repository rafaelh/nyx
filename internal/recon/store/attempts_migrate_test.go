package store_test

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/store"
)

// v1Schema is the state database schema nyx wrote at version 1, with the shown table it added
// to it.
const v1Schema = `
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE inputs(kind TEXT NOT NULL, value TEXT NOT NULL, added_at TEXT NOT NULL, PRIMARY KEY(kind, value));
CREATE TABLE jobs(procedure TEXT NOT NULL, key TEXT NOT NULL, completed_at TEXT NOT NULL, PRIMARY KEY(procedure, key));
CREATE TABLE records(kind TEXT NOT NULL, key TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                     current INTEGER NOT NULL, PRIMARY KEY(kind, key));
CREATE TABLE observations(kind TEXT NOT NULL, key TEXT NOT NULL, producer TEXT NOT NULL, job_key TEXT NOT NULL,
                          attrs TEXT NOT NULL, seen TEXT NOT NULL, PRIMARY KEY(kind, key, producer, job_key));
CREATE INDEX observations_job ON observations(producer, job_key);
CREATE TABLE shown(kind TEXT NOT NULL, key TEXT NOT NULL, producers TEXT NOT NULL,
                  scope TEXT NOT NULL, severity TEXT NOT NULL, PRIMARY KEY(kind, key));
PRAGMA application_id=1380270897;
PRAGMA user_version=1;
`

// v1Rows is an engagement a version 1 nyx stored: procedures' and analyses' observations, a record
// no longer current, a pending redo and a saved baseline. The newest observations were made on
// the test clock's day.
const v1Rows = `
INSERT INTO meta VALUES('run_unfinished','2026-11-01'),('redo:crawl','2026-10-30'),('shown_saved','2026-10-30'),
  ('run_started_at','2026-11-01T09:00:00Z'),('run_settings','{"ports":[22,443],"skip":[]}');
INSERT INTO inputs VALUES('root','example.com','2026-10-01'),('exclude','192.0.2.9','2026-10-02');
INSERT INTO jobs VALUES('crtsh','example.com','2026-10-01'),('archive','example.com','2026-10-01'),
  ('ports','192.0.2.1','2026-11-01'),('web','https://a.example.com/','2026-11-01');
INSERT INTO records VALUES('hostname','a.example.com','2026-10-01','2026-11-01',1),
  ('hostname','gone.example.com','2026-09-01','2026-09-02',0),
  ('open_port','192.0.2.1:443','2026-10-02','2026-11-01',1),
  ('web_service','https://a.example.com/','2026-10-03','2026-11-01',1),
  ('url','https://a.example.com/old','2026-10-03','2026-10-03',1),
  ('finding','open-port|192.0.2.1:443','2026-10-02','2026-11-01',1);
INSERT INTO observations VALUES
  ('hostname','a.example.com','crtsh','example.com','{"names":["a.example.com","b"],"source":"crtsh"}','2026-11-01'),
  ('hostname','a.example.com','archive','example.com','{"source":"archive"}','2026-10-20'),
  ('open_port','192.0.2.1:443','ports','192.0.2.1','{"port":443}','2026-11-01'),
  ('web_service','https://a.example.com/','web','https://a.example.com/','{"status":200,"title":"Ünïcode ☃ ''quoted''"}','2026-11-01'),
  ('web_service','https://a.example.com/','attribution','','{"provider":"x"}','2026-11-01'),
  ('url','https://a.example.com/old','crawl','https://a.example.com/','{}','2026-10-03'),
  ('finding','open-port|192.0.2.1:443','findings','','{"severity":"high","title":"Open port"}','2026-11-01');
INSERT INTO shown VALUES('finding','open-port|192.0.2.1:443','findings','in','high');
`

// v1Columns lists each version 1 table with its columns.
var v1Columns = map[string][]string{
	"meta":         {"key", "value"},
	"inputs":       {"kind", "value", "added_at"},
	"jobs":         {"procedure", "key", "completed_at"},
	"records":      {"kind", "key", "first_seen", "last_seen", "current"},
	"observations": {"kind", "key", "producer", "job_key", "attrs", "seen"},
	"shown":        {"kind", "key", "producers", "scope", "severity"},
}

// writeV1 creates a version 1 state database at p holding v1Rows.
func writeV1(t *testing.T, p string) {
	t.Helper()
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{v1Schema, v1Rows, "PRAGMA journal_mode=WAL"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// v1Contents returns every row of every version 1 table of the database at p, each value quoted
// as SQL, so a changed type or a NULL shows too.
func v1Contents(t *testing.T, p string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for table, cols := range v1Columns {
		quoted := make([]string, len(cols))
		for i, c := range cols {
			quoted[i] = "quote(" + c + ")"
		}
		out[table] = dbStrings(t, p, "SELECT "+strings.Join(quoted, "||','||")+" FROM "+table)
	}
	return out
}

// pragmaInt reads an integer pragma of the database at p.
func pragmaInt(t *testing.T, p, pragma string) string {
	t.Helper()
	return dbStrings(t, p, "PRAGMA "+pragma)[0]
}

// columns lists a table's columns of the database at p as "name type notnull pk".
func columns(t *testing.T, p, table string) []string {
	t.Helper()
	return dbStrings(t, p, `SELECT name||' '||type||' '||"notnull"||' '||pk FROM pragma_table_info(?)`, table)
}

// Opening a version 1 database migrates it to version 2 and leaves every row it held unchanged:
// its observations have no recorded attempt or evidence, and it stores no attempt.
func TestOpen_MigratesAVersion1Database(t *testing.T) {
	t.Parallel()
	c := newClock()
	p := filepath.Join(t.TempDir(), "state.db")
	writeV1(t, p)
	before := v1Contents(t, p)
	for table, rows := range before {
		if len(rows) == 0 {
			t.Fatalf("the version 1 fixture has no %s rows", table)
		}
	}
	recsBefore := map[string][]store.Record{}
	ro, err := store.OpenReadOnly(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"hostname", "open_port", "web_service", "url", "finding"} {
		recsBefore[kind] = viewRecords(t, ro, kind)
	}
	ro.Close()

	s := reopen(t, c, p)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if got := pragmaInt(t, p, "user_version"); got != "2" {
		t.Errorf("user_version after migration = %s, want 2", got)
	}
	if got := pragmaInt(t, p, "application_id"); got != "1380270897" {
		t.Errorf("application_id after migration = %s, want nyx's", got)
	}
	after := v1Contents(t, p)
	for table := range v1Columns {
		if !slices.Equal(before[table], after[table]) {
			t.Errorf("%s rows changed by migration:\n before %q\n after  %q", table, before[table], after[table])
		}
	}
	if got := query(t, p, "SELECT count(*) FROM observations WHERE attempt IS NULL AND evidence IS NULL"); !slices.Equal(got, []string{"7"}) {
		t.Errorf("migrated observations with neither an attempt nor evidence = %v, want all 7", got)
	}
	if got := attemptCount(t, p); got != "0" {
		t.Errorf("attempts after migration = %s, want none", got)
	}

	// Opening it again changes nothing, and the records read as they did.
	s = reopen(t, c, p)
	for kind, want := range recsBefore {
		got, err := s.Records(kind, nil)
		if err != nil {
			t.Fatal(err)
		}
		if g, w := recordStrings(got), recordStrings(want); !slices.Equal(g, w) {
			t.Errorf("%s records after migration:\n got  %q\n want %q", kind, g, w)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if got := v1Contents(t, p); !mapsEqual(got, before) {
		t.Errorf("a second open changed the rows: %q", got)
	}
	if got := pragmaInt(t, p, "user_version"); got != "2" {
		t.Errorf("user_version after a second open = %s, want 2", got)
	}
}

// A new database is created at version 2, with the schema a migrated version 1 database has.
func TestOpen_CreatesANewDatabaseAtVersion2(t *testing.T) {
	t.Parallel()
	c := newClock()
	p := filepath.Join(t.TempDir(), "state.db")
	writeV1(t, p)
	if err := reopen(t, c, p).Close(); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(t.TempDir(), "state.db")
	ns, err := store.Open(fresh, store.Options{Clock: c.now})
	if err != nil {
		t.Fatal(err)
	}
	if err := ns.Close(); err != nil {
		t.Fatal(err)
	}
	if got := pragmaInt(t, fresh, "user_version"); got != "2" {
		t.Errorf("user_version of a new database = %s, want 2", got)
	}
	for _, table := range []string{"observations", "attempts"} {
		if got, want := columns(t, p, table), columns(t, fresh, table); len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s columns: migrated %q, new %q; want the same", table, got, want)
		}
	}
	for _, col := range []string{"attempt INTEGER 0 0", "evidence TEXT 0 0"} {
		if !slices.Contains(columns(t, fresh, "observations"), col) {
			t.Errorf("observations columns of a new database = %q, want %q", columns(t, fresh, "observations"), col)
		}
	}

}

func recordStrings(rs []store.Record) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = strings.Join([]string{r.Kind, r.Key, r.FirstSeen, r.LastSeen, boolString(r.Current),
			strings.Join(r.Producers, ","), mustJSON(r.Attrs)}, "|")
	}
	return out
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return err.Error()
	}
	return string(b)
}

func boolString(b bool) string {
	if b {
		return "current"
	}
	return "not current"
}

func mapsEqual(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !slices.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

// A version 1 database read without opening it for writing stays at version 1, reads as before,
// and has no evidence and no references.
func TestOpenReadOnly_ReadsAVersion1Database(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "state.db")
	writeV1(t, p)
	ro, err := store.OpenReadOnly(p)
	if err != nil {
		t.Fatalf("a version 1 database was refused: %v", err)
	}
	defer ro.Close()
	if recs := viewRecords(t, ro, "hostname"); len(recs) != 2 {
		t.Errorf("hostname records = %v, want 2", recs)
	}
	err = ro.View(func(r store.Reader) error {
		ev, err := r.Evidence("finding")
		if err != nil {
			return err
		}
		if len(ev) != 0 {
			t.Errorf("evidence = %v, want none", ev)
		}
		reqs, _, err := r.References([]store.Ref{{Kind: "hostname", Key: "a.example.com"}, {Kind: "open_port", Key: "192.0.2.1:443"}})
		if err != nil {
			return err
		}
		if len(reqs) != 0 {
			t.Errorf("references = %v, want none", requestIDs(reqs))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := pragmaInt(t, p, "user_version"); got != "1" {
		t.Errorf("user_version after a read = %s, want 1", got)
	}
}

// A migrated observation has no recorded attempt, so its record is unreferenced, in part when
// another procedure's observation has one. Re-running its job on the same day with the same
// result gives it the new attempt.
func TestReferences_MigratedObservationsUntilTheirJobRunsAgain(t *testing.T) {
	t.Parallel()
	c := newClock()
	p := filepath.Join(t.TempDir(), "state.db")
	writeV1(t, p)
	s := reopen(t, c, p)
	port := store.Ref{Kind: "open_port", Key: "192.0.2.1:443"}
	host := store.Ref{Kind: "hostname", Key: "a.example.com"}
	ws := store.Ref{Kind: "web_service", Key: "https://a.example.com/"}

	reqs, unref := references(t, p, port)
	if len(reqs) != 0 || !unref {
		t.Errorf("a migrated observation: requests %v, unreferenced %v; want none, and unreferenced", requestIDs(reqs), unref)
	}

	r1, r2 := request("r1", 1), request("r2", 2)
	s.Complete("ports", "192.0.2.1", []store.Obs{{Kind: "open_port", Key: "192.0.2.1:443", Attrs: map[string]any{"port": 443}}}, r1)
	s.Complete("crtsh", "example.com", []store.Obs{{Kind: "hostname", Key: "a.example.com",
		Attrs: map[string]any{"names": []any{"a.example.com", "b"}, "source": "crtsh"}}}, r2)
	mustFlush(t, s)

	reqs, unref = references(t, p, port)
	wantRequests(t, "a migrated observation whose job ran again unchanged", reqs, r1)
	if unref {
		t.Error("a migrated observation whose job ran again unchanged is still unreferenced")
	}
	reqs, unref = references(t, p, host)
	wantRequests(t, "a record one of whose procedures ran again", reqs, r2)
	if !unref {
		t.Error("a record whose other procedure has not run again is not reported in part unreferenced")
	}
	// The web service's procedure observation has no attempt yet, whatever the analysis beside it.
	reqs, unref = references(t, p, ws)
	if len(reqs) != 0 || !unref {
		t.Errorf("a migrated web service: requests %v, unreferenced %v; want none, and unreferenced", requestIDs(reqs), unref)
	}
}

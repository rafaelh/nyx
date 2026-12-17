package recon_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// The JSON that the query tests read. The envelope's data and meta, meta's keys, meta.run's
// started, ended and status, and the settings values come from the spec (D12, D14). The rest is
// invented here, in this one place, for the code to follow: the list entry's fields, its reuse of
// run, the status values and the timestamp format (RFC 3339).
const (
	listQStatusCompleted  = "completed"
	listQStatusUnfinished = "did-not-finish"
	listQStatusUnknown    = "unknown"

	listQSettingsRecorded = "recorded"
	listQSettingsCurrent  = "current"
)

// listQMetaKeys are the keys of a scope, asset or findings envelope's meta (D14).
var listQMetaKeys = []string{"count", "engagement", "errors", "files", "recorded_through", "run", "settings"}

// listQEnvelope is a query's one JSON object.
type listQEnvelope struct {
	Data json.RawMessage            `json:"data"`
	Meta map[string]json.RawMessage `json:"meta"`
}

// listQEntry is one engagement of `nyx recon list --json`.
type listQEntry struct {
	Name       string          `json:"name"`
	Inputs     json.RawMessage `json:"inputs"`
	Exclusions json.RawMessage `json:"exclusions"`
	Run        *listQRun       `json:"run"`
	Files      *listQFiles     `json:"files"`
	Findings   map[string]int  `json:"findings"` // counts by severity: high, medium, low
	Error      string          `json:"error"`    // set only for an engagement whose database can't be read
}

// listQRun is the last run's recorded times and status, as list entries and meta.run hold it.
// A time never recorded is null.
type listQRun struct {
	ID      *int64  `json:"id"`
	Started *string `json:"started"`
	Ended   *string `json:"ended"`
	Status  string  `json:"status"`
}

// listQFiles is the run that last wrote the output files, as list entries and meta.files hold it.
type listQFiles struct {
	Run     int64  `json:"run"`
	Started string `json:"started"`
	Written string `json:"written"`
	Behind  bool   `json:"behind"`
}

// The engagements of a listQWorld, one per last-run status.
const (
	listQDone        = "done"        // completed, with findings, inputs and exclusions
	listQInterrupted = "interrupted" // interrupted by a signal
	listQDeadline    = "deadline"    // stopped at its --timeout
	listQCrashed     = "crashed"     // started and never ended: run_unfinished set, run_ended_at unset
	listQOld         = "old"         // recorded before run info existed: none of the run keys
)

// listQWorld is an output directory of engagements whose last runs ended in each way. Each
// engagement is recorded by a harness of its own; h runs only the queries, so its network
// canaries see only what the queries do.
type listQWorld struct {
	h  *clitest.Harness
	at map[string]time.Time // the clock of each engagement's last run
}

func newListQWorld(t *testing.T) *listQWorld {
	t.Helper()
	h := clitest.New(t)
	out := h.OutputDir
	w := &listQWorld{h: h, at: map[string]time.Time{}}
	base := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)

	w.at[listQDone] = base
	listQRecordDone(t, out, base)

	w.at[listQInterrupted] = base.Add(25 * time.Hour)
	var hi *clitest.Harness
	blocker := &testkit.Procedure{ProcedureName: "blocker", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("b", 1) },
		RunFn: func(ctx context.Context, _ run.Job, _ egress.Clients) ([]run.Observation, error) {
			hi.Signals <- os.Interrupt
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	hi = listQHarness(t, out, w.at[listQInterrupted], blocker)
	hi.Signals = make(chan os.Signal, 1)
	if code := hi.Recon("-e", listQInterrupted, "b.com"); code != 130 {
		t.Fatalf("interrupted run: exit %d, want 130: %s", code, hi.Stderr.String())
	}

	w.at[listQDeadline] = base.Add(50 * time.Hour)
	hd := listQHarness(t, out, w.at[listQDeadline], testkit.Blocking("slow", 1, 1))
	if code := hd.Recon("-e", listQDeadline, "c.com", "--timeout", "200ms"); code != 7 {
		t.Fatalf("deadline run: exit %d, want 7: %s", code, hd.Stderr.String())
	}

	w.at[listQCrashed] = base.Add(75 * time.Hour)
	hc := listQHarness(t, out, w.at[listQCrashed], testkit.Finder("seed", testkit.Obs("hostname", "www.d.com")))
	if code := hc.Recon("-e", listQCrashed, "d.com"); code != 0 {
		t.Fatalf("crashed run: exit %d: %s", code, hc.Stderr.String())
	}
	// A crash leaves the run unfinished and its end unrecorded.
	listQExec(t, out, listQCrashed,
		"INSERT OR REPLACE INTO meta(key, value) VALUES('run_unfinished', '2026-11-04')",
		"DELETE FROM meta WHERE key='run_ended_at'")

	w.at[listQOld] = base.Add(100 * time.Hour)
	ho := listQHarness(t, out, w.at[listQOld], testkit.Finder("seed", testkit.Obs("hostname", "www.e.com")))
	if code := ho.Recon("-e", listQOld, "e.com"); code != 0 {
		t.Fatalf("old run: exit %d: %s", code, ho.Stderr.String())
	}
	listQMakeOld(t, out, listQOld)

	// The interrupt and the deadline leave the run unfinished today; the run info adds to that.
	for _, name := range []string{listQInterrupted, listQDeadline, listQCrashed} {
		if _, ok := listQMeta(t, out, name, "run_unfinished"); !ok {
			t.Fatalf("precondition: %s's last run is not marked unfinished", name)
		}
	}
	for _, name := range []string{listQDone, listQOld} {
		if _, ok := listQMeta(t, out, name, "run_unfinished"); ok {
			t.Fatalf("precondition: %s's last run is marked unfinished", name)
		}
	}
	return w
}

// listQHarness is a harness with its own clock and procedures that records into out.
func listQHarness(t *testing.T, out string, now time.Time, procedures ...run.Procedure) *clitest.Harness {
	t.Helper()
	h := clitest.New(t, procedures...)
	h.OutputDir = out
	h.Now = now
	return h
}

// listQRecordDone records the engagement "done" in out with a completed run at now: root a.com,
// organisation Acme Corp, netblock 198.51.100.0/24 and two exclusions. An open RDP port in the
// netblock gives a medium finding and a service without HSTS a low one.
func listQRecordDone(t *testing.T, out string, now time.Time) {
	t.Helper()
	seed := testkit.Finder("seed",
		testkit.Obs("hostname", "www.a.com"),
		testkit.Obs("ip", "198.51.100.5"),
		testkit.Obs("open_port", "198.51.100.5:3389", "ip", "198.51.100.5", "port", 3389, "banner", ""),
		testkit.Obs("web_service", "https://www.a.com", "url", "https://www.a.com", "host", "www.a.com", "port", float64(443), "title", "Welcome"),
		testkit.Obs("web_posture", "https://www.a.com", "host", "www.a.com", "hsts", false))
	h := listQHarness(t, out, now, seed)
	if code := h.Recon("-e", listQDone, "a.com", "--org", "Acme Corp", "--cidr", "198.51.100.0/24",
		"-x", "admin.a.com", "-x", "192.0.2.0/24"); code != 0 {
		t.Fatalf("done run: exit %d: %s", code, h.Stderr.String())
	}
	counts := listQFindingCounts(t, out, listQDone)
	if counts["medium"] == 0 || counts["low"] == 0 {
		t.Fatalf("precondition: done has findings %v, want a medium and a low one", counts)
	}
}

// listQMakeOld turns a recorded engagement into one from before run info was recorded: no run
// keys, no record of which run wrote the files, no logged runs and no .nyx/running.
func listQMakeOld(t *testing.T, out, name string) {
	t.Helper()
	listQExec(t, out, name, "DELETE FROM meta WHERE key IN ('run_started_at', 'run_ended_at', 'run_settings', 'run_unfinished', 'output')",
		"DELETE FROM runs")
	if err := os.Remove(filepath.Join(out, name, ".nyx", "running")); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

// listQStatePath is the engagement's state database.
func listQStatePath(out, name string) string { return filepath.Join(out, name, ".nyx", "state.db") }

// listQWith opens the engagement's state database, calls fn and closes it again, so no
// connection is left open to keep a -wal or -shm file in place.
func listQWith(t *testing.T, out, name string, fn func(*sql.DB)) {
	t.Helper()
	db, err := sql.Open("sqlite", listQStatePath(out, name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	fn(db)
}

// listQExec runs each statement on the engagement's state database.
func listQExec(t *testing.T, out, name string, stmts ...string) {
	t.Helper()
	listQWith(t, out, name, func(db *sql.DB) {
		for _, s := range stmts {
			if _, err := db.Exec(s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
	})
}

// listQMeta reads one meta key of the engagement.
func listQMeta(t *testing.T, out, name, key string) (string, bool) {
	t.Helper()
	var v []string
	listQWith(t, out, name, func(db *sql.DB) { v = clitest.QueryStrings(t, db, "SELECT value FROM meta WHERE key=?", key) })
	if len(v) == 0 {
		return "", false
	}
	return v[0], true
}

// listQFindingCounts counts the engagement's current findings by severity.
func listQFindingCounts(t *testing.T, out, name string) map[string]int {
	t.Helper()
	var sev []string
	listQWith(t, out, name, func(db *sql.DB) {
		sev = clitest.QueryStrings(t, db, `SELECT r.key||'|'||json_extract(o.attrs, '$.severity') FROM records r
			JOIN observations o ON o.kind=r.kind AND o.key=r.key WHERE r.kind='finding' AND r.current=1`)
	})
	counts := map[string]int{}
	for _, s := range slices.Compact(sev) {
		counts[s[strings.LastIndex(s, "|")+1:]]++
	}
	return counts
}

// listQRecordedThrough is the latest last_seen of the engagement's current records.
func listQRecordedThrough(t *testing.T, out, name string) string {
	t.Helper()
	var v []string
	listQWith(t, out, name, func(db *sql.DB) {
		v = clitest.QueryStrings(t, db, "SELECT max(last_seen) FROM records WHERE current=1")
	})
	if len(v) != 1 || v[0] == "" {
		t.Fatalf("precondition: %s has no current record", name)
	}
	return v[0]
}

// listQList runs `nyx recon list` on dir.
func listQList(h *clitest.Harness, dir string, jsonMode bool) int {
	h.T.Helper()
	return h.Run(clitest.JSONArgs(jsonMode, "recon", "list", "--output-dir", dir)...)
}

// listQQuery runs `nyx recon <command> --output-dir <h.OutputDir> <args>`.
func listQQuery(h *clitest.Harness, jsonMode bool, command string, args ...string) int {
	h.T.Helper()
	return h.Run(clitest.JSONArgs(jsonMode, append([]string{"recon", command, "--output-dir", h.OutputDir}, args...)...)...)
}

// listQEnvelopeOf decodes stdout as exactly one JSON object with the keys data and meta.
func listQEnvelopeOf(t *testing.T, stdout string) listQEnvelope {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(stdout))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		t.Fatalf("stdout is not a JSON object: %v\n%q", err, stdout)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		t.Fatalf("stdout holds more than one JSON value: %q", stdout)
	}
	if !strings.HasSuffix(stdout, "}\n") {
		t.Errorf("stdout does not end with the object and a newline: %q", stdout)
	}
	var keys []string
	for k := range top {
		keys = append(keys, k)
	}
	if slices.Sort(keys); !slices.Equal(keys, []string{"data", "meta"}) {
		t.Fatalf("envelope keys = %v, want data and meta", keys)
	}
	var env listQEnvelope
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatalf("meta is not an object: %v\n%s", err, stdout)
	}
	return env
}

// listQEntries decodes a list envelope's data, by engagement name.
func listQEntries(t *testing.T, env listQEnvelope) map[string]listQEntry {
	t.Helper()
	var list []listQEntry
	if err := json.Unmarshal(env.Data, &list); err != nil || list == nil {
		t.Fatalf("data is not a list of engagements: %v\n%s", err, env.Data)
	}
	out := map[string]listQEntry{}
	for _, e := range list {
		if _, dup := out[e.Name]; dup {
			t.Errorf("engagement %q is listed twice", e.Name)
		}
		out[e.Name] = e
	}
	return out
}

// listQMetaCount is meta.count, failing when it is not a number.
func listQMetaCount(t *testing.T, env listQEnvelope) int {
	t.Helper()
	var n *int
	if err := json.Unmarshal(env.Meta["count"], &n); err != nil || n == nil {
		t.Fatalf("meta.count = %s, want a number", env.Meta["count"])
	}
	return *n
}

// listQMetaErrorsIsList fails unless meta.errors is a JSON list.
func listQMetaErrorsIsList(t *testing.T, env listQEnvelope) {
	t.Helper()
	var errs []json.RawMessage
	if err := json.Unmarshal(env.Meta["errors"], &errs); err != nil || errs == nil {
		t.Errorf("meta.errors = %s, want a list", env.Meta["errors"])
	}
}

// listQCheckTime fails unless got is an RFC 3339 time equal to want.
func listQCheckTime(t *testing.T, what string, got *string, want time.Time) {
	t.Helper()
	if got == nil {
		t.Errorf("%s is null, want %s", what, want.Format(time.RFC3339))
		return
	}
	at, err := time.Parse(time.RFC3339, *got)
	if err != nil || !at.Equal(want) {
		t.Errorf("%s = %q, want the RFC 3339 time %s", what, *got, want.Format(time.RFC3339))
	}
}

// listQContainsAll fails for each of want that s lacks.
func listQContainsAll(t *testing.T, what, s string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("%s lacks %q:\n%s", what, w, s)
		}
	}
}

// listQNoControls fails if out holds a terminal control character, raw or JSON-escaped.
func listQNoControls(t *testing.T, what, out string) {
	t.Helper()
	for _, bad := range []string{"\x1b", "\x07", "\x00", "\u202e", `\u001b`, `\u0007`, `\u0000`, `\u202e`} {
		if strings.Contains(out, bad) {
			t.Errorf("%s holds %q", what, bad)
		}
	}
}

// listQNonEmpty fails unless the call printed a result.
func listQNonEmpty(t *testing.T, what string, h *clitest.Harness) {
	t.Helper()
	if len(bytes.TrimSpace(h.Stdout.Bytes())) == 0 {
		t.Errorf("%s printed nothing on stdout (stderr %q)", what, h.Stderr.String())
	}
}

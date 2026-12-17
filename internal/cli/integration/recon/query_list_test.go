package recon_test

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
)

// nyx recon list shows each engagement's inputs and exclusions, its last run's start, end and
// status, and its current finding counts by severity; a time or status never recorded is unknown.
func TestQueryList_Statuses(t *testing.T) {
	t.Parallel()
	w := newListQWorld(t)
	h, out := w.h, w.h.OutputDir

	if code := listQList(h, out, true); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	env := listQEnvelopeOf(t, h.Stdout.String())
	entries := listQEntries(t, env)
	names := slices.Sorted(maps.Keys(entries))
	want := []string{listQCrashed, listQDeadline, listQDone, listQInterrupted, listQOld}
	if !slices.Equal(names, want) {
		t.Fatalf("listed %v, want %v", names, want)
	}
	if n := listQMetaCount(t, env); n != len(want) {
		t.Errorf("meta.count = %d, want %d", n, len(want))
	}
	listQMetaErrorsIsList(t, env)

	for _, c := range []struct {
		name, status string
		ended        bool // whether the end time is recorded
	}{
		{listQDone, listQStatusCompleted, true},
		{listQInterrupted, listQStatusUnfinished, true},
		{listQDeadline, listQStatusUnfinished, true},
		{listQCrashed, listQStatusUnfinished, false},
	} {
		e := entries[c.name]
		if e.Run == nil {
			t.Errorf("%s has no run", c.name)
			continue
		}
		if e.Run.Status != c.status {
			t.Errorf("%s: status = %q, want %q", c.name, e.Run.Status, c.status)
		}
		listQCheckTime(t, c.name+" started", e.Run.Started, w.at[c.name])
		if c.ended {
			listQCheckTime(t, c.name+" ended", e.Run.Ended, w.at[c.name])
		} else if e.Run.Ended != nil {
			t.Errorf("%s: ended = %q, want null: the run never recorded its end", c.name, *e.Run.Ended)
		}
		if e.Error != "" {
			t.Errorf("%s has an error: %s", c.name, e.Error)
		}
	}
	// An engagement from before run info was recorded.
	if old := entries[listQOld]; old.Run == nil || old.Run.Status != listQStatusUnknown || old.Run.Started != nil || old.Run.Ended != nil {
		t.Errorf("old: run = %+v, want status %q with no start or end", old.Run, listQStatusUnknown)
	}

	done := entries[listQDone]
	listQContainsAll(t, "done's inputs", string(done.Inputs), `"a.com"`, `"Acme Corp"`, `"198.51.100.0/24"`)
	listQContainsAll(t, "done's exclusions", string(done.Exclusions), `"admin.a.com"`, `"192.0.2.0/24"`)
	for _, s := range []string{"admin.a.com", "192.0.2.0/24"} {
		if strings.Contains(string(done.Inputs), s) {
			t.Errorf("done's inputs hold the exclusion %s: %s", s, done.Inputs)
		}
	}
	wantCounts := listQFindingCounts(t, out, listQDone)
	for _, sev := range []string{"high", "medium", "low"} {
		if done.Findings[sev] != wantCounts[sev] {
			t.Errorf("done: %s findings = %d, want %d (all %v)", sev, done.Findings[sev], wantCounts[sev], done.Findings)
		}
	}
	for _, name := range []string{listQInterrupted, listQDeadline, listQCrashed, listQOld} {
		for sev, n := range entries[name].Findings {
			if n != 0 {
				t.Errorf("%s: %d %s findings, want none", name, n, sev)
			}
		}
	}

	if code := listQList(h, out, false); code != 0 {
		t.Fatalf("text: exit %d: %s", code, h.Stderr.String())
	}
	listQContainsAll(t, "the text list", h.Stdout.String(), append(want,
		"a.com", "Acme Corp", "198.51.100.0/24", "admin.a.com", "192.0.2.0/24",
		"completed", "did not finish", "unknown")...)
	if h.Network() != 0 {
		t.Errorf("the list made %d network requests", h.Network())
	}
}

// An empty or missing output directory gives an empty list and exits 0, and a missing one is not
// created.
func TestQueryList_EmptyAndMissingDirectory(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	empty := t.TempDir()
	missing := filepath.Join(t.TempDir(), "nope")
	for _, dir := range []string{empty, missing} {
		for _, jsonMode := range []bool{false, true} {
			code := listQList(h, dir, jsonMode)
			if code != 0 {
				t.Errorf("%s json=%v: exit %d: %s", dir, jsonMode, code, h.Stderr.String())
				continue
			}
			if !jsonMode {
				continue
			}
			env := listQEnvelopeOf(t, h.Stdout.String())
			if got := strings.TrimSpace(string(env.Data)); got != "[]" {
				t.Errorf("%s: data = %s, want []", dir, got)
			}
			if n := listQMetaCount(t, env); n != 0 {
				t.Errorf("%s: meta.count = %d, want 0", dir, n)
			}
			listQMetaErrorsIsList(t, env)
		}
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the list created the missing directory: %v", err)
	}
	if entries, _ := os.ReadDir(empty); len(entries) != 0 {
		t.Errorf("the list wrote into the empty directory: %v", entries)
	}
	if h.Network() != 0 {
		t.Errorf("the list made %d network requests", h.Network())
	}
}

// Without --output-dir, the list reads the configured output directory.
func TestQueryList_ConfiguredOutputDirectory(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	listQRecordDone(t, h.OutputDir, h.Now)
	h.Set("output_dir", h.OutputDir)
	if code := h.Run("recon", "list", "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if names := slices.Sorted(maps.Keys(listQEntries(t, listQEnvelopeOf(t, h.Stdout.String())))); !slices.Equal(names, []string{listQDone}) {
		t.Errorf("listed %v, want the engagement in the configured directory", names)
	}
}

// An engagement whose database can't be read is listed with its error beside the others, and the
// call exits 7.
func TestQueryList_UnreadableDatabase(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Finder("seed", testkit.Obs("hostname", "www.a.com")))
	if code := h.Recon("a.com"); code != 0 {
		t.Fatalf("run exit %d: %s", code, h.Stderr.String())
	}
	if err := os.MkdirAll(filepath.Join(h.OutputDir, "broken", ".nyx"), 0o755); err != nil {
		t.Fatal(err)
	}
	clitest.WriteFile(t, filepath.Join(h.OutputDir, "broken", ".nyx"), "state.db", strings.Repeat("this is not a database\n", 50))

	for _, jsonMode := range []bool{false, true} {
		code := listQList(h, h.OutputDir, jsonMode)
		if code != 7 {
			t.Fatalf("json=%v: exit %d, want 7\nstdout %q\nstderr %q", jsonMode, code, h.Stdout.String(), h.Stderr.String())
		}
		if f := h.TheError(jsonMode); f.Code != "PARTIAL" {
			t.Errorf("json=%v: error %+v, want PARTIAL", jsonMode, f)
		}
		if !jsonMode {
			listQContainsAll(t, "the text list", h.Stdout.String(), "a.com", "broken")
			continue
		}
		entries := listQEntries(t, listQEnvelopeOf(t, h.Stdout.String()))
		if names := slices.Sorted(maps.Keys(entries)); !slices.Equal(names, []string{"a.com", "broken"}) {
			t.Fatalf("listed %v, want a.com and broken", names)
		}
		if e := entries["broken"]; e.Error == "" {
			t.Errorf("broken is listed without its error: %+v", e)
		}
		if e := entries["a.com"]; e.Error != "" || e.Run == nil || !strings.Contains(string(e.Inputs), `"a.com"`) {
			t.Errorf("a.com is not listed as readable: %+v", e)
		}
	}
}

// listQMetaCase is what a query's meta and text state for one engagement.
type listQMetaCase struct {
	name, host, status, settings string
	known                        bool   // whether the run's times were recorded
	through                      string // the latest last_seen, checked when the times are unknown
	text                         string // what the text must state, or ""
}

// Every query's JSON meta names the engagement and states when the data was recorded: the last
// run's start, end and status, whether the settings it answers from were recorded, and, when the
// run times are unknown, the latest last_seen of the current records. Its text states the same.
func TestQuery_MetaStatesWhenRecorded(t *testing.T) {
	t.Parallel()
	w := newListQWorld(t)
	h, out := w.h, w.h.OutputDir
	oldThrough := listQRecordedThrough(t, out, listQOld)
	for _, c := range []listQMetaCase{
		{name: listQDone, host: "www.a.com", status: listQStatusCompleted, settings: listQSettingsRecorded, known: true},
		{name: listQDeadline, host: "c.com", status: listQStatusUnfinished, settings: listQSettingsRecorded, known: true, text: "did not finish"},
		{name: listQCrashed, host: "www.d.com", status: listQStatusUnfinished, settings: listQSettingsRecorded, known: true, text: "did not finish"},
		{name: listQOld, host: "www.e.com", status: listQStatusUnknown, settings: listQSettingsCurrent, through: oldThrough, text: oldThrough},
	} {
		for _, q := range [][]string{{"scope", "-e", c.name, c.host}, {"asset", "-e", c.name, c.host}, {"findings", "-e", c.name}} {
			what := strings.Join(q, " ")
			if code := listQQuery(h, true, q[0], q[1:]...); code != 0 {
				t.Errorf("%s: exit %d: %s", what, code, h.Stderr.String())
			} else {
				w.checkMeta(t, what, listQEnvelopeOf(t, h.Stdout.String()), c)
			}
			if code := listQQuery(h, false, q[0], q[1:]...); code != 0 {
				t.Errorf("%s text: exit %d: %s", what, code, h.Stderr.String())
				continue
			}
			listQNonEmpty(t, what+" text", h)
			if c.text != "" {
				listQContainsAll(t, what+" text", h.Stdout.String(), c.text)
			}
		}
	}
	if h.Network() != 0 {
		t.Errorf("the queries made %d network requests", h.Network())
	}
}

// checkMeta checks a scope, asset or findings envelope's meta against c.
func (w *listQWorld) checkMeta(t *testing.T, what string, env listQEnvelope, c listQMetaCase) {
	t.Helper()
	if keys := slices.Sorted(maps.Keys(env.Meta)); !slices.Equal(keys, listQMetaKeys) {
		t.Errorf("%s: meta keys %v, want %v", what, keys, listQMetaKeys)
	}
	var m struct {
		Engagement      string      `json:"engagement"`
		Run             *listQRun   `json:"run"`
		Files           *listQFiles `json:"files"`
		RecordedThrough *string     `json:"recorded_through"`
		Settings        string      `json:"settings"`
	}
	raw, _ := json.Marshal(env.Meta)
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Errorf("%s: meta %s: %v", what, raw, err)
		return
	}
	if m.Engagement != c.name || m.Settings != c.settings || m.Run == nil || m.Run.Status != c.status {
		t.Errorf("%s: meta = %s, want engagement %q, settings %q and run status %q", what, raw, c.name, c.settings, c.status)
		return
	}
	if c.known {
		listQCheckTime(t, what+": meta.run.started", m.Run.Started, w.at[c.name])
		// The run wrote the files, so they are its own.
		if m.Run.ID == nil || m.Files == nil || m.Files.Run != *m.Run.ID || m.Files.Behind {
			t.Errorf("%s: meta.run %s and meta.files %+v, want files written by the last run", what, raw, m.Files)
		} else {
			listQCheckTime(t, what+": meta.files.started", &m.Files.Started, w.at[c.name])
			listQCheckTime(t, what+": meta.files.written", &m.Files.Written, w.at[c.name])
		}
	} else {
		if m.Run.Started != nil || m.Run.Ended != nil || m.Run.ID != nil {
			t.Errorf("%s: meta.run = %+v, want no id, start or end", what, m.Run)
		}
		if m.Files != nil {
			t.Errorf("%s: meta.files = %+v, want null when no run recorded writing the files", what, m.Files)
		}
		if m.RecordedThrough == nil || !strings.HasPrefix(*m.RecordedThrough, c.through) {
			t.Errorf("%s: recorded_through = %v, want the latest last_seen %s", what, m.RecordedThrough, c.through)
		}
	}
	listQMetaErrorsIsList(t, env)
	listQMetaCount(t, env)
}

// A run names itself as the writer of the output files: in run.txt beside them, and in meta.files
// and the text of a query and of the list. Once a later run has started and not yet written the
// files, they say the files are still the earlier run's and so behind it.
func TestQuery_FilesNameTheRunThatWroteThem(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	out := h.OutputDir
	at := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	listQRecordDone(t, out, at)
	first := at.Format(time.RFC3339)
	b, err := os.ReadFile(filepath.Join(out, listQDone, "run.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "run: 1\nstarted: " + first + "\nwritten: " + first + "\n"; string(b) != want {
		t.Errorf("run.txt = %q, want %q", b, want)
	}

	// A re-run has started and is still in its first pass, so it has not written the files.
	rerun := at.Add(7 * 24 * time.Hour).Format(time.RFC3339)
	listQExec(t, out, listQDone,
		"INSERT INTO runs(started_at, baseline) VALUES('"+rerun+"', 1)",
		"INSERT OR REPLACE INTO meta(key, value) VALUES('run_started_at', '"+rerun+"')",
		"DELETE FROM meta WHERE key='run_ended_at'")

	if code := listQQuery(h, true, "findings", "-e", listQDone); code != 0 {
		t.Fatalf("findings: exit %d: %s", code, h.Stderr.String())
	}
	env := listQEnvelopeOf(t, h.Stdout.String())
	var run listQRun
	var files *listQFiles
	if json.Unmarshal(env.Meta["run"], &run) != nil || json.Unmarshal(env.Meta["files"], &files) != nil {
		t.Fatalf("meta = %v, want run and files objects", env.Meta)
	}
	if run.ID == nil || *run.ID != 2 {
		t.Errorf("meta.run.id = %v, want 2", run.ID)
	}
	if want := (listQFiles{Run: 1, Started: first, Written: first, Behind: true}); files == nil || *files != want {
		t.Errorf("meta.files = %+v, want %+v", files, want)
	}

	if code := listQQuery(h, false, "findings", "-e", listQDone); code != 0 {
		t.Fatalf("findings text: exit %d: %s", code, h.Stderr.String())
	}
	listQContainsAll(t, "findings text", h.Stdout.String(),
		"Last run: run 2, ",
		"Output files: from run 1 (started "+first+"), written "+first,
		"Run 2 has not written the output files yet, so they do not show what it has recorded.")

	if code := listQList(h, out, false); code != 0 {
		t.Fatalf("list text: exit %d: %s", code, h.Stderr.String())
	}
	listQContainsAll(t, "list text", h.Stdout.String(),
		"  output files: from run 1 (started "+first+"), written "+first+"; run 2 has not written the output files yet")
	if code := listQList(h, out, true); code != 0 {
		t.Fatalf("list: exit %d: %s", code, h.Stderr.String())
	}
	if e := listQEntries(t, listQEnvelopeOf(t, h.Stdout.String()))[listQDone]; e.Files == nil || !e.Files.Behind || e.Files.Run != 1 {
		t.Errorf("list entry files = %+v, want run 1, behind", e.Files)
	}
}

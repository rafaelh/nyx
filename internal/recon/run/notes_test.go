package run_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/testkit"
)

// recorded keeps what a Runner emits, in order.
type recorded struct {
	mu  sync.Mutex
	got []report.Event
}

func (r *recorded) Emit(ev report.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, ev)
}

func (r *recorded) types() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, ev := range r.got {
		out = append(out, ev.Type)
	}
	return out
}

// runOnce runs cfg's procedures over a new engagement with the root example.com, emitting to
// a recorder and to a plain console at Info, and to cfg.Emitter if set. It returns the first two.
func runOnce(t *testing.T, cfg run.Config) (*recorded, string) {
	t.Helper()
	eng, err := engagement.Open(t.TempDir(), engagement.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	if err := eng.MergeInputs(input.Parsed{Roots: []string{"example.com"}}); err != nil {
		t.Fatal(err)
	}
	rec := &recorded{}
	var log bytes.Buffer
	clock := func() time.Time { return time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC) }
	console := report.NewConsole(report.ConsoleOptions{Log: &log, LogStream: layout.Stream{}, Min: report.Info, Clock: clock, Location: time.UTC})
	em := report.Tee(rec, console)
	if cfg.Emitter != nil {
		em = report.Tee(em, cfg.Emitter)
	}
	cfg.Engagement, cfg.Emitter, cfg.NoFsync, cfg.Clock = eng, em, true, clock
	cfg.Settings = config.Defaults()
	cfg.Egress = egress.New(egress.Options{})
	if _, err := run.New(cfg).Run(context.Background()); err != nil {
		t.Fatalf("run: %v", err)
	}
	return rec, log.String()
}

// passes is a procedure with one job, so the runner makes a second pass, and a count of the
// passes that asked it for jobs.
func passes() (*testkit.Procedure, *int) {
	n := new(int)
	var mu sync.Mutex
	return &testkit.Procedure{ProcedureName: "work", Kind: run.ThirdParty, JobsFn: func(run.View) []run.Job {
		mu.Lock()
		*n++
		mu.Unlock()
		return testkit.Keys("j", 1)
	}}, n
}

// StartNotes are emitted as note events straight after run_start, in order, once each however
// many passes the run makes, and the console prints each at Info.
func TestStartNotes_EmittedStraightAfterRunStart(t *testing.T) {
	t.Parallel()
	p, n := passes()
	notes := []string{"github: first note", "github: second note"}
	rec, log := runOnce(t, run.Config{Procedures: []run.Procedure{p}, StartNotes: notes})
	if *n < 2 {
		t.Fatalf("the run made %d passes, want at least 2", *n)
	}
	types := rec.types()
	i := slices.Index(types, "run_start")
	if i < 0 {
		t.Fatalf("no run_start event: %v", types)
	}
	if got := types[i+1:]; len(got) < 2 || got[0] != "note" || got[1] != "note" {
		t.Fatalf("events after run_start = %v, want the two notes first", got)
	}
	if c := strings.Count(strings.Join(types, ","), "note"); c != 2 {
		t.Errorf("%d note events, want 2: %v", c, types)
	}
	lines := strings.Split(strings.TrimRight(log, "\n"), "\n")
	start := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "| nyx ") })
	if start < 0 || start+2 >= len(lines) {
		t.Fatalf("console log has no run_start line followed by two more:\n%s", log)
	}
	for j, want := range notes {
		if l := lines[start+1+j]; !strings.Contains(l, "| INFO  | ") || !strings.HasSuffix(l, want) {
			t.Errorf("console line %d after the start = %q, want an INFO line ending %q", j+1, l, want)
		}
	}
	for _, want := range notes {
		if c := strings.Count(log, want); c != 1 {
			t.Errorf("%q printed %d times, want once", want, c)
		}
	}
}

// With no StartNotes the runner emits no note event.
func TestStartNotes_NoneByDefault(t *testing.T) {
	t.Parallel()
	p, _ := passes()
	rec, _ := runOnce(t, run.Config{Procedures: []run.Procedure{p}})
	if slices.Contains(rec.types(), "note") {
		t.Errorf("events = %v, want no note", rec.types())
	}
}

// View.KeyFrom answers from Config.KeyFrom, and is empty for a source it does not name or with
// no Config.KeyFrom at all.
func TestView_KeyFrom(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		keyFrom map[string]string
		github  string
	}{
		{"github from gh", map[string]string{"github": "gh"}, "gh"},
		{"no KeyFrom", nil, ""},
	} {
		var mu sync.Mutex
		got := map[string]string{}
		p := &testkit.Procedure{ProcedureName: "reader", Kind: run.ThirdParty, JobsFn: func(v run.View) []run.Job {
			mu.Lock()
			got["github"], got["shodan"] = v.KeyFrom("github"), v.KeyFrom("shodan")
			mu.Unlock()
			return nil
		}}
		runOnce(t, run.Config{Procedures: []run.Procedure{p}, KeyFrom: tc.keyFrom})
		mu.Lock()
		if got["github"] != tc.github || got["shodan"] != "" {
			t.Errorf("%s: KeyFrom = github %q, shodan %q; want %q and empty", tc.name, got["github"], got["shodan"], tc.github)
		}
		mu.Unlock()
	}
}

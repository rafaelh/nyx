package clitest

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/console"
	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

type Event map[string]any

func (e Event) StringValue(k string) string { s, _ := e[k].(string); return s }

func (e Event) Num(k string) int { f, _ := e[k].(float64); return int(f) }

// recorder JSON-round-trips events so tests see real consumer types, including float64 counts,
// rather than permissive in-memory maps.
type recorder struct {
	mu    sync.Mutex
	lines []string
	gen   int // bumped by every Emit and reset, so events knows when its parse is stale

	parsed    []Event // events' last parse of lines
	parsedGen int
	parsedOut int // the length of stdout parsed with it
	parsedOK  bool
}

func (r *recorder) Emit(ev console.Event) {
	m := map[string]any{"type": ev.Type}
	maps.Copy(m, ev.Fields)
	b, err := json.Marshal(m)
	if err != nil {
		b, _ = json.Marshal(map[string]any{"type": "warning", "message": "cannot encode " + ev.Type + " event"})
	}
	r.mu.Lock()
	r.lines = append(r.lines, string(b))
	r.gen++
	r.mu.Unlock()
}

func (r *recorder) reset() {
	r.mu.Lock()
	r.lines = nil
	r.gen++
	r.mu.Unlock()
}

// Events combines captured events with a synthetic summary from stdout. Parsing is cached until
// events/output change, and callers receive separate slices.
func (h *Harness) Events() []Event {
	h.T.Helper()
	r := &h.rec
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.parsedOK || r.parsedGen != r.gen || r.parsedOut != h.Stdout.Len() {
		evs := jsonLines(h.T, strings.Join(r.lines, "\n"))
		if env, ok := TryEnvelope(h.Stdout.String()); ok {
			evs = append(evs, summaryOf(env))
		}
		r.parsed, r.parsedGen, r.parsedOut, r.parsedOK = evs, r.gen, h.Stdout.Len(), true
	}
	return slices.Clone(r.parsed)
}

// TryEnvelope parses s as the one-line envelope of a recon --json run.
func TryEnvelope(s string) (report.Envelope, bool) {
	var env report.Envelope
	if !strings.HasPrefix(s, `{"data":`) || strings.Count(s, "\n") != 1 || json.Unmarshal([]byte(s), &env) != nil {
		return env, false
	}
	return env, true
}

// summaryOf adapts envelopes to existing event assertions, including name-keyed counts, joined
// sources and empty missing details.
func summaryOf(env report.Envelope) Event {
	d := env.Data
	totals, failed, deferred := map[string]any{}, map[string]any{}, map[string]any{}
	for _, c := range d.Counts {
		totals[c.Category] = float64(c.N)
	}
	for _, c := range d.FailedJobs {
		failed[c.Procedure] = float64(c.N)
	}
	for _, c := range d.Deferred {
		deferred[c.Procedure] = float64(c.N)
	}
	rows := func(fs []report.FindingRow) []any {
		out := []any{}
		for _, f := range fs {
			detail := ""
			if f.Detail != nil {
				detail = *f.Detail
			}
			out = append(out, map[string]any{"category": f.Category, "severity": f.Severity, "target": f.Target, "detail": detail})
		}
		return out
	}
	cands := []any{}
	for _, c := range d.Candidates {
		cands = append(cands, map[string]any{"kind": c.Kind, "value": c.Value, "sources": strings.Join(c.Sources, ";"),
			"evidence_count": float64(c.EvidenceCount), "confidence": c.Confidence, "promote": c.Promote})
	}
	notes := []any{}
	for _, n := range d.Notes {
		notes = append(notes, n)
	}
	sum := Event{"type": "summary", "totals": totals, "failed": failed, "deferred": deferred, "findings": rows(d.Findings),
		"candidates": cands, "unconfirmed_risky_ports": float64(d.UnconfirmedRiskyPorts), "notes": notes}
	if ch := d.Changes; ch != nil {
		counts := map[string]any{}
		for _, c := range ch.Counts {
			byChange, _ := counts[c.Kind].(map[string]any)
			if byChange == nil {
				byChange = map[string]any{}
				counts[c.Kind] = byChange
			}
			byChange[c.Change] = float64(c.N)
		}
		sum["changes"] = map[string]any{"counts": counts, "findings": rows(ch.Findings)}
	}
	return sum
}

// jsonLines parses s as JSON lines, failing on anything else.
func jsonLines(t *testing.T, s string) []Event {
	t.Helper()
	var out []Event
	for line := range strings.SplitSeq(strings.TrimSpace(s), "\n") {
		if line == "" {
			continue
		}
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("stdout line is not JSON: %q (%v)", line, err)
		}
		out = append(out, e)
	}
	return out
}

// LogLine is one line the run wrote to stderr in the plain layout.
type LogLine struct{ time, Level, Message string }

// LogLayout is the start of a plain log line: "HH:MM:SS | LEVEL | ".
var LogLayout = regexp.MustCompile(`^(\d\d:\d\d:\d\d) \| (DEBUG|INFO |WARN |ERROR|CRIT ) \| `)

// anyLogPrefix is the start of a log line in either layout, once escapes are removed: the plain
// "HH:MM:SS | LEVEL | " or the coloured "HH:MM:SS │  LEVEL  │ ", whose badge is padded.
var anyLogPrefix = regexp.MustCompile(`^(\d\d:\d\d:\d\d)(?: \| (DEBUG|INFO |WARN |ERROR|CRIT ) \| | │  (DEBUG|INFO |WARN |ERROR|CRIT )  │ )`)

// logPrefix parses the start of a log line in either layout, returning its time, its level and
// the message after it, with escapes removed.
func logPrefix(l string) (when, level, msg string, ok bool) {
	p := fixture.StripSGR(l)
	m := anyLogPrefix.FindStringSubmatch(p)
	if m == nil {
		return "", "", "", false
	}
	return m[1], strings.TrimSpace(m[2] + m[3]), p[len(m[0]):], true
}

// LogLines folds wrapped/multiline continuations into messages using the 19/21-cell message
// columns. It reads the plain and the coloured layout, removing escapes, and skips closing
// errors and hints.
func (h *Harness) LogLines() []LogLine {
	var out []LogLine
	last := false // the previous line was a log line or a continuation of one
	for l := range strings.SplitSeq(h.Stderr.String(), "\n") {
		if when, level, msg, ok := logPrefix(l); ok {
			out = append(out, LogLine{when, level, msg})
			last = true
			continue
		}
		if cont, ok := continuation(l); ok && last {
			out[len(out)-1].Message += " " + cont
			continue
		}
		last = false
	}
	return out
}

// continuation recognises plain/coloured message-column indentation after removing escapes.
func continuation(l string) (string, bool) {
	l = fixture.StripSGR(l)
	for _, indent := range []int{19, 21} {
		if rest, ok := strings.CutPrefix(l, strings.Repeat(" ", indent)); ok && rest != "" && rest[0] != ' ' {
			return rest, true
		}
	}
	return "", false
}

// LogMsgs filters parsed messages by level.
func (h *Harness) LogMsgs(level string) []string {
	var out []string
	for _, l := range h.LogLines() {
		if l.Level == level {
			out = append(out, l.Message)
		}
	}
	return out
}

// DebugLines are the messages of the DEBUG lines on stderr.
func (h *Harness) DebugLines() []string { return h.LogMsgs("DEBUG") }

// JobFailure parses the runner's debug text for one failed procedure/job.
type JobFailure struct{ procedure, Key, Err string }

// FailedJobs are the jobs of a procedure (of every procedure for "") that the last
// call's run failed.
func (h *Harness) FailedJobs(procedure string) []JobFailure {
	var out []JobFailure
	for _, m := range h.Messages("debug", " failed: ") {
		st, rest, ok := strings.Cut(m, " job ")
		key, err, ok2 := strings.Cut(rest, " failed: ")
		if ok && ok2 && (procedure == "" || st == procedure) {
			out = append(out, JobFailure{st, key, err})
		}
	}
	return out
}

// Lines are the lines of an engagement output file, none for a missing or empty file.
func (h *Harness) Lines(eng, name string) []string {
	s := strings.TrimSpace(h.ReadOut(eng, name))
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// Table parses an engagement's CSV file into rows keyed by column name: nil when
// the file is absent or has only its header.
func (h *Harness) Table(eng, name string) []map[string]string {
	h.T.Helper()
	recs := CSVRows(h.T, h.ReadOut(eng, name))
	if len(recs) == 0 {
		return nil
	}
	var out []map[string]string
	for _, r := range recs[1:] {
		m := map[string]string{}
		for i, c := range recs[0] {
			m[c] = r[i]
		}
		out = append(out, m)
	}
	return out
}

// SummaryEvent is the run's one summary event.
func (h *Harness) SummaryEvent() Event {
	h.T.Helper()
	sums := OfType(h.Events(), "summary")
	if len(sums) != 1 {
		h.T.Fatalf("want one summary event, got %d\n%s", len(sums), h.Stdout.String())
	}
	return sums[0]
}

// Total is the run's summary total for a category, 0 when it has none.
func (h *Harness) Total(category string) int {
	h.T.Helper()
	totals, _ := h.SummaryEvent()["totals"].(map[string]any)
	n, _ := totals[category].(float64)
	return int(n)
}

func OfType(evs []Event, typ string) []Event {
	var out []Event
	for _, e := range evs {
		if e.StringValue("type") == typ {
			out = append(out, e)
		}
	}
	return out
}

func ProcedureEvents(evs []Event, name string) []Event {
	var out []Event
	for _, e := range OfType(evs, "procedure") {
		if e.StringValue("name") == name {
			out = append(out, e)
		}
	}
	return out
}

func LastState(evs []Event, name string) Event {
	se := ProcedureEvents(evs, name)
	if len(se) == 0 {
		return nil
	}
	return se[len(se)-1]
}

// DeferredOf is the summary event's count of deferred work for a procedure.
func DeferredOf(t *testing.T, h *Harness, procedure string) int {
	t.Helper()
	sum := h.SummaryEvent()
	m, ok := sum["deferred"].(map[string]any)
	if !ok {
		t.Fatalf("summary has no deferred object: %v", sum)
	}
	n, _ := m[procedure].(float64)
	return int(n)
}

// DeferredBlock is the console summary's "Deferred to the next run" block.
func DeferredBlock(t *testing.T, out string) string {
	t.Helper()
	i := strings.Index(out, "Deferred to the next run")
	if i < 0 {
		t.Fatalf("the console summary has no deferred block:\n%s", out)
	}
	return out[i:]
}

// Messages returns the message of each event of type typ, from the last run,
// that contains containing.
func (h *Harness) Messages(typ, containing string) []string {
	var out []string
	for _, e := range OfType(h.Events(), typ) {
		if m := e.StringValue("message"); strings.Contains(m, containing) {
			out = append(out, m)
		}
	}
	return out
}

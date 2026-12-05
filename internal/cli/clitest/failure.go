package clitest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Failure is the one error a failed call writes to stderr, in either mode.
type Failure struct {
	Message, Code string
	Hint          string // "" when there is none
	Input         any    // nil when there is none
	Transient     bool
	Targets       []string // in human mode, a partial result's "<input>: <message> (<CODE>)" lines
}

// HumanErrorLine is the error line of human mode: "error: <message> (<CODE>)".
var HumanErrorLine = regexp.MustCompile(`^error: (.*) \(([A-Z_]+)\)$`)

// Failed verifies status, empty stdout and one stderr error. Human errors follow logs; JSON
// errors retain ordered keys and allow only debug lines alongside them.
func (h *Harness) Failed(code, want int, jsonMode bool) Failure {
	h.T.Helper()
	if code != want {
		h.T.Fatalf("exit %d, want %d\nstdout %q\nstderr %q", code, want, h.Stdout.String(), h.Stderr.String())
	}
	if h.Stdout.Len() != 0 {
		h.T.Errorf("stdout is not empty on exit %d: %q", code, h.Stdout.String())
	}
	return h.TheError(jsonMode)
}

// TheError is the one error on stderr (see Failed), with no check of stdout.
func (h *Harness) TheError(jsonMode bool) Failure {
	h.T.Helper()
	lines, problems := errorLines(h.Stderr.String(), jsonMode)
	for _, p := range problems {
		h.T.Error(p)
	}
	if !jsonMode {
		var f Failure
		n := 0
		for _, l := range lines {
			switch {
			case strings.HasPrefix(l, "error: ") && n == 1 && f.Code == "PARTIAL":
				// A partial result's per-target lines follow its error.
				if !HumanErrorLine.MatchString(l) {
					h.T.Fatalf("target line %q is not \"error: <input>: <message> (<CODE>)\"", l)
				}
				f.Targets = append(f.Targets, strings.TrimPrefix(l, "error: "))
			case strings.HasPrefix(l, "error: "):
				n++
				m := HumanErrorLine.FindStringSubmatch(l)
				if m == nil {
					h.T.Fatalf("error line %q is not \"error: <message> (<CODE>)\"", l)
				}
				f.Message, f.Code = m[1], m[2]
			case strings.HasPrefix(l, "hint: ") && n == 1 && f.Targets == nil:
				f.Hint = strings.TrimPrefix(l, "hint: ")
			case l == "retry: may succeed after a wait" && n == 1 && f.Targets == nil:
				f.Transient = true
			default:
				h.T.Errorf("stderr holds a line that is not part of the error: %q", l)
			}
		}
		if n != 1 {
			h.T.Fatalf("stderr holds %d errors, want 1:\n%s", n, h.Stderr.String())
		}
		return f
	}
	if len(lines) != 1 {
		h.T.Fatalf("stderr holds %d lines, want the one JSON error:\n%s", len(lines), h.Stderr.String())
	}
	var e struct {
		Error     *string `json:"error"`
		Code      *string `json:"code"`
		Hint      *string `json:"hint"`
		Input     any     `json:"input"`
		Transient *bool   `json:"transient"`
	}
	dec := json.NewDecoder(strings.NewReader(lines[0]))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil || e.Error == nil || e.Code == nil || e.Transient == nil {
		h.T.Fatalf("stderr is not the JSON error: %q (%v)", lines[0], err)
	}
	// Encoded again, the error is the same line only when it was compact and
	// held its keys once each, in the struct's order.
	var again bytes.Buffer
	enc := json.NewEncoder(&again)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil || strings.TrimSuffix(again.String(), "\n") != lines[0] {
		h.T.Errorf("JSON error is not compact with the keys error,code,hint,input,transient in order: %s", lines[0])
	}
	f := Failure{Message: *e.Error, Code: *e.Code, Input: e.Input, Transient: *e.Transient}
	if e.Hint != nil {
		f.Hint = *e.Hint
	}
	return f
}

// errorLines are the lines of stderr that are not log lines. A log line takes the continuations
// of a multi-line message with it. In JSON mode only DEBUG lines may accompany the error, and in
// human mode no log line may follow it; problems describes each line that breaks those rules.
func errorLines(stderr string, jsonMode bool) (lines, problems []string) {
	inLog := false
	for l := range strings.SplitSeq(strings.TrimRight(stderr, "\n"), "\n") {
		if m := LogLayout.FindStringSubmatch(l); m != nil {
			if jsonMode && m[2] != "DEBUG" {
				problems = append(problems, fmt.Sprintf("stderr holds a %s log line beside the JSON error: %q", strings.TrimSpace(m[2]), l))
			}
			if !jsonMode && len(lines) != 0 {
				problems = append(problems, fmt.Sprintf("a log line follows the error on stderr: %q", l))
			}
			inLog = true
			continue
		}
		if _, ok := continuation(l); ok && inLog {
			continue
		}
		inLog = false
		lines = append(lines, l)
	}
	return lines, problems
}

// InputOf is the list of failing values the error's input holds for name.
func (f Failure) InputOf(name string) []string {
	m, _ := f.Input.(map[string]any)
	list, _ := m[name].([]any)
	out := []string{}
	for _, v := range list {
		s, _ := v.(string)
		out = append(out, s)
	}
	return out
}

// HasInput reports whether the error's input names the argument at all.
func (f Failure) HasInput(name string) bool {
	m, _ := f.Input.(map[string]any)
	_, ok := m[name]
	return ok
}

// Partial verifies exit 7 after output and returns its PARTIAL error.
func (h *Harness) Partial(code int, jsonMode bool) Failure {
	h.T.Helper()
	return h.PartialOf(code, jsonMode, nil, true)
}

// PartialOf checks failed-input metadata and handles empty-record human/JSON output
// conventions.
func (h *Harness) PartialOf(code int, jsonMode bool, ids []string, records bool) Failure {
	h.T.Helper()
	if code != 7 {
		h.T.Fatalf("exit %d, want 7\nstdout %q\nstderr %q", code, h.Stdout.String(), h.Stderr.String())
	}
	if empty := h.Stdout.Len() == 0; empty != (!records && !jsonMode) {
		h.T.Errorf("stdout is empty %v on exit 7 (records %v, json %v): %q", empty, records, jsonMode, h.Stdout.String())
	}
	f := h.TheError(jsonMode)
	if f.Code != "PARTIAL" {
		h.T.Errorf("code = %s, want PARTIAL: %+v", f.Code, f)
	}
	switch {
	case ids == nil && f.Input != nil:
		h.T.Errorf("input = %v, want null", f.Input)
	case ids != nil && jsonMode && !slices.Equal(f.InputOf("id"), ids):
		h.T.Errorf("input = %v, want the IDs %v", f.Input, ids)
	case ids != nil && !jsonMode && !targetsAre(f.Targets, ids):
		h.T.Errorf("targets = %q, want one per ID %q", f.Targets, ids)
	}
	return f
}

// targetsAre reports whether a partial result's human target lines name the IDs, in order.
func targetsAre(targets, ids []string) bool {
	if len(targets) != len(ids) {
		return false
	}
	for i, t := range targets {
		if !strings.HasPrefix(t, ids[i]+": ") {
			return false
		}
	}
	return true
}

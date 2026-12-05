package clitest

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// Plain-output goldens pin bytes consumed by scripts and saved logs. Each capture runs with
// default and colour-rich environments, which must agree off-terminal. Update intentional
// changes with go test ./internal/cli/... -run 'TestPlain_' -update-plain.
var updatePlain = flag.Bool("update-plain", false, "rewrite the files under testdata/plain instead of comparing with them")

// outPlaceholder stands for the harness's temporary output directory in a golden file.
const outPlaceholder = "<OUTPUT-DIR>"

// colourVariants compares normal output with an environment requesting the richest terminal
// colour.
var colourVariants = []struct {
	name string
	env  map[string]string
}{
	{"the harness's environment", nil},
	{"COLORTERM=truecolor and TERM=xterm-256color", map[string]string{"COLORTERM": "truecolor", "TERM": "xterm-256color"}},
}

// GoldenPlain compares both colour environments with one golden file, normalising
// machine-specific output paths. capture builds its own harness and applies tune before
// running; -update-plain rewrites expectations.
func GoldenPlain(t *testing.T, name string, capture func(tune func(*Harness)) (*Harness, string)) {
	t.Helper()
	var want string
	for i, v := range colourVariants {
		var tuned *Harness
		h, got := capture(func(h *Harness) {
			tuned = h
			for k, val := range v.env {
				h.SetEnv(k, val)
			}
		})
		if tuned == nil || tuned != h {
			t.Fatalf("%s: capture did not apply tune to the harness it returned, so %s was not checked", name, v.name)
		}
		if h.StdoutTTY || h.StderrTTY {
			t.Fatal("a plain capture must not be on a terminal")
		}
		got = strings.ReplaceAll(got, h.OutputDir, outPlaceholder)
		if i == 0 {
			want = got
			continue
		}
		if got != want {
			t.Errorf("%s: output with %s differs from the harness's environment\n got: %q\nwant: %q", name, v.name, got, want)
		}
	}
	path := fixture.RepoPath(t, "internal/cli/testdata/plain/"+name+".txt")
	if *updatePlain {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(want), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	golden, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update-plain to create it)", err)
	}
	if want != string(golden) {
		t.Errorf("%s differs from the recorded output\n got: %q\nwant: %q", path, want, golden)
	}
}

var (
	envelopeKeys = []string{"data", "meta"}
	dataKeys     = []string{"engagement", "directory", "counts", "failed_jobs", "deferred", "not_configured", "findings",
		"candidates", "candidates_total", "unconfirmed_risky_ports", "hosts_in_scope_by_address", "notes", "changes"}
	metaKeys = []string{"count", "deadline_exceeded", "jobs_completed", "jobs_cancelled", "warnings", "relay"}
)

// KeysOf are the keys of the JSON object at raw, in the order they are written.
func KeysOf(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not an object: %s", raw)
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, tok.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

// envelope parses one compact stdout line and verifies ordered interface keys.
func (h *Harness) Envelope() report.Envelope {
	h.T.Helper()
	line := h.Stdout.String()
	if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
		h.T.Fatalf("stdout is not one line:\n%s", line)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &top); err != nil {
		h.T.Fatalf("stdout is not JSON: %v\n%s", err, line)
	}
	if got := KeysOf(h.T, json.RawMessage(line)); !slices.Equal(got, envelopeKeys) {
		h.T.Fatalf("envelope keys = %v, want %v", got, envelopeKeys)
	}
	if got := KeysOf(h.T, top["data"]); !slices.Equal(got, dataKeys) {
		h.T.Fatalf("data keys = %v, want %v", got, dataKeys)
	}
	if got := KeysOf(h.T, top["meta"]); !slices.Equal(got, metaKeys) {
		h.T.Fatalf("meta keys = %v, want %v", got, metaKeys)
	}
	var env report.Envelope
	dec := json.NewDecoder(strings.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		h.T.Fatal(err)
	}
	return env
}

// Sorted is a sorted copy of s.
func Sorted(s []string) []string { return slices.Sorted(slices.Values(s)) }

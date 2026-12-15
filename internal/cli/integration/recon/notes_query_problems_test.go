package recon_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// notesQPartialJSON runs nyx recon <command> --json and checks D4's partial answer: exit 7, one
// envelope on stdout, and the PARTIAL error on stderr.
func notesQPartialJSON(t *testing.T, h *clitest.Harness, command string, args ...string) assetQResult {
	t.Helper()
	code := assetQRun(h, command, append([]string{"--json"}, args...)...)
	if code != 7 {
		t.Fatalf("nyx recon %s %q: exit %d, want 7 (PARTIAL)\nstdout %s\nstderr %s", command, args, code, h.Stdout.String(), h.Stderr.String())
	}
	var raw struct {
		Data any            `json:"data"`
		Meta map[string]any `json:"meta"`
	}
	dec := json.NewDecoder(bytes.NewReader(h.Stdout.Bytes()))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		t.Fatalf("nyx recon %s %q: stdout is not an envelope: %v\n%s", command, args, err, h.Stdout.String())
	}
	if f := h.TheError(true); f.Code != "PARTIAL" {
		t.Errorf("nyx recon %s %q: the error is %+v, want PARTIAL", command, args, f)
	}
	env := assetQResult{Any: raw.Data, Meta: raw.Meta}
	env.Data, _ = raw.Data.(map[string]any)
	return env
}

// notesQMetaErrors are meta.errors' entries.
func notesQMetaErrors(t *testing.T, env assetQResult) []map[string]any {
	t.Helper()
	list, ok := env.Meta["errors"].([]any)
	if !ok {
		t.Fatalf("meta.errors = %v, want a list", env.Meta["errors"])
	}
	var out []map[string]any
	for _, e := range list {
		m, _ := e.(map[string]any)
		out = append(out, m)
	}
	return out
}

// notesQSubsequence fails unless every non-blank line of want is in got, in order.
func notesQSubsequence(t *testing.T, what, got, want string) {
	t.Helper()
	lines := strings.Split(got, "\n")
	i := 0
	for w := range strings.SplitSeq(want, "\n") {
		if strings.TrimSpace(w) == "" {
			continue
		}
		for i < len(lines) && lines[i] != w {
			i++
		}
		if i == len(lines) {
			t.Errorf("%s lacks the line %q of the full answer:\n%s", what, w, got)
			return
		}
		i++
	}
}

// A problem in notes.md makes nyx recon asset and findings exit 7 (PARTIAL) with the full answer
// still printed, the readable notes in it, and the problem in meta.errors as INVALID_INPUT
// "notes.md line N: …". A notes.md that can't be read, here a directory, does the same. nyx recon
// scope doesn't read notes, so neither changes its exit (D4, D11).
func TestNotesQuery_ProblemInNotesFileIsPartial(t *testing.T) {
	t.Parallel()
	h := newNotesQWorld(t)
	good := notesQFile(notesQIPNote, notesQFindNote)
	bad := good + "## IP not-an-ip\nchanged: " + notesQChanged + "\n\nUnreadable.\n"
	badLine := strings.Count(good, "\n") + 1
	queries := [][]string{{"asset", "-e", notesQEng, notesQWWW}, {"findings", "-e", notesQEng}}

	// The full answers, from a notes.md without the problem.
	notesQWrite(t, h, notesQEng, good)
	full := map[string]assetQResult{}
	fullText := map[string]string{}
	for _, q := range queries {
		full[q[0]] = assetQJSON(t, h, q[0], q[1:]...)
		fullText[q[0]] = assetQText(t, h, q[0], q[1:]...)
	}

	notesQWrite(t, h, notesQEng, bad)
	for _, q := range queries {
		env := notesQPartialJSON(t, h, q[0], q[1:]...)
		if !reflect.DeepEqual(env.Any, full[q[0]].Any) {
			t.Errorf("%s: the partial answer's data differs from the full answer's:\n%s", q[0], h.Stdout.String())
		}
		if env.Meta["count"] != full[q[0]].Meta["count"] {
			t.Errorf("%s: meta.count = %v, want %v", q[0], env.Meta["count"], full[q[0]].Meta["count"])
		}
		errs := notesQMetaErrors(t, env)
		prefix := fmt.Sprintf("notes.md line %d: ", badLine)
		if len(errs) != 1 || errs[0]["code"] != "INVALID_INPUT" || !strings.HasPrefix(assetQStr(errs[0], "error"), prefix) {
			t.Errorf("%s: meta.errors = %v, want one INVALID_INPUT error %q…", q[0], errs, prefix)
		}

		code := assetQRun(h, q[0], q[1:]...)
		if code != 7 {
			t.Errorf("%s text: exit %d, want 7: %s", q[0], code, h.Stderr.String())
			continue
		}
		notesQSubsequence(t, q[0]+"'s partial text", h.Stdout.String(), fullText[q[0]])
		if !strings.Contains(h.Stdout.String()+h.Stderr.String(), fmt.Sprintf("notes.md line %d", badLine)) {
			t.Errorf("%s text: neither stdout nor stderr names notes.md line %d:\n%s%s", q[0], badLine, h.Stdout.String(), h.Stderr.String())
		}
		if f := h.TheError(false); f.Code != "PARTIAL" {
			t.Errorf("%s text: the error is %+v, want PARTIAL", q[0], f)
		}
	}
	assetQJSON(t, h, "scope", "-e", notesQEng, notesQWWW, notesQAddr)
	assetQText(t, h, "scope", "-e", notesQEng, notesQWWW, notesQAddr)

	// With no notes.md there are no notes and no problem; with a directory in its place, the answer
	// is the same but partial.
	path := filepath.Join(h.Engagement(notesQEng), "notes.md")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	none := map[string]assetQResult{}
	for _, q := range queries {
		none[q[0]] = assetQJSON(t, h, q[0], q[1:]...)
		if errs := notesQMetaErrors(t, none[q[0]]); len(errs) != 0 {
			t.Errorf("%s without notes.md: meta.errors = %v, want none", q[0], errs)
		}
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, q := range queries {
		env := notesQPartialJSON(t, h, q[0], q[1:]...)
		if !reflect.DeepEqual(env.Any, none[q[0]].Any) {
			t.Errorf("%s with a directory for notes.md: the data differs from the answer without notes.md:\n%s", q[0], h.Stdout.String())
		}
		if errs := notesQMetaErrors(t, env); len(errs) != 1 {
			t.Errorf("%s with a directory for notes.md: meta.errors = %v, want one entry", q[0], errs)
		}
		if code := assetQRun(h, q[0], q[1:]...); code != 7 {
			t.Errorf("%s text with a directory for notes.md: exit %d, want 7: %s", q[0], code, h.Stderr.String())
		}
	}
	assetQJSON(t, h, "scope", "-e", notesQEng, notesQWWW, notesQAddr)
}

// A configured API key in a note's text is masked in nyx recon asset and findings, text and
// JSON; terminal controls and bidi overrides are removed from it and its line breaks kept. Other
// strings still lose their line breaks (B7, D10).
func TestNotesQuery_NoteTextIsRedactedAndCleaned(t *testing.T) {
	t.Parallel()
	h := newNotesQWorld(t)
	raw := "Token " + listQSecret + " leaked.\n\x1b[31mred\x1b[0m alert\x07\nsecond \u202eline"
	clean := "Token **** leaked.\nred alert\nsecond line"
	ipNote := notesQEntry{"IP " + notesQAddr, notesQChanged, raw}
	findNote := notesQEntry{"finding " + notesQPortsNote, notesQChanged, raw}
	notesQWrite(t, h, notesQEng, notesQFile(ipNote, findNote))
	h.SetKey("shodan", listQSecret)
	ipClean, findClean := ipNote, findNote
	ipClean.text, findClean.text = clean, clean

	for _, q := range [][]string{{"asset", "-e", notesQEng, notesQWWW}, {"findings", "-e", notesQEng, "--ungrouped"}} {
		assetQJSON(t, h, q[0], q[1:]...)
		stdout := h.Stdout.String()
		if !strings.Contains(stdout, `"text":"`+strings.ReplaceAll(clean, "\n", `\n`)+`"`) {
			t.Errorf("%s JSON: no note's text is %q:\n%s", q[0], clean, stdout)
		}
		if strings.Contains(stdout, listQSecret) {
			t.Errorf("%s JSON shows the key:\n%s", q[0], stdout)
		}
		listQNoControls(t, q[0]+" JSON", stdout)
		notesQOnlyNoteTextsBreak(t, stdout)

		out := assetQText(t, h, q[0], q[1:]...)
		if strings.Contains(out, listQSecret) {
			t.Errorf("%s text shows the key:\n%s", q[0], out)
		}
		listQNoControls(t, q[0]+" text", out)
		notesQCheckNoteUnder(t, out, "Findings (", "ports risky-port", findClean)
		if q[0] == "asset" {
			notesQCheckNoteUnder(t, out, "Resolutions (", "resolutions.csv: ", ipClean)
		}
	}
}

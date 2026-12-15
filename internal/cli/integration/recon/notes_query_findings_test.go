package recon_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// notesQFindingGroups are nyx recon findings' two groups of findings.
var notesQFindingGroups = []string{assetQFieldFindings, assetQFieldStorage}

// notesQWantValue is the value that names an assetQWorld finding for a note (D5): the email
// finding's domain, the ports finding's IP:port, the web-posture finding's origin and the guessed
// bucket's URL.
func notesQWantValue(f map[string]any) string {
	switch assetQStr(f, assetQFieldCategory) {
	case "email":
		return "email " + assetQStr(f, assetQFieldHostname)
	case "ports":
		return "ports " + assetQStr(f, assetQFieldAddress) + ":" + assetQStr(f, assetQFieldPort)
	case "web-posture":
		return "web-posture " + assetQStr(f, assetQFieldURL)
	case "storage-unattributed":
		return "storage " + assetQStr(f, assetQFieldURL)
	}
	return ""
}

// notesQValueOf is the value of a finding's note_value, or "" when it has none.
func notesQValueOf(f map[string]any) string {
	m, _ := f[notesQFieldNoteValue].(map[string]any)
	return assetQStr(m, "value")
}

// notesQTextValues are the values of every "note value: finding <value>" line of the text.
func notesQTextValues(out string) []string {
	var vs []string
	for l := range strings.SplitSeq(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "note value: finding "); ok {
			vs = append(vs, v)
		}
	}
	return vs
}

// nyx recon findings gives each finding, the guessed buckets included, the value that names it
// for a note, and the finding's own note: one note on a finding covers every finding of that
// category on that asset, and matches ignoring case. A note on any other value isn't shown. The
// text prints each finding's note value and its note under its line (B6, D3, D5, D9).
func TestNotesQuery_FindingsShowNoteValueAndNote(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	portsNote := notesQEntry{"finding PORTS " + assetQAddr6 + ":3389", notesQChanged, "RDP on the old jump host."}
	emailNote := notesQEntry{"finding email A.COM", notesQChanged, "The client knows.\nTicket 42."}
	storageNote := notesQEntry{"finding storage " + assetQBucket, "", "Not the client's bucket."}
	ipNote := notesQEntry{"IP " + assetQAddr, notesQChanged, "An address note, not a finding's."}
	notesQWrite(t, h, assetQEng, notesQFile(portsNote, emailNote, storageNote, ipNote))

	env := assetQJSON(t, h, "findings", "-e", assetQEng)
	stdout := h.Stdout.String()
	n := 0
	for _, group := range notesQFindingGroups {
		for _, f := range assetQList(t, env.Data, group) {
			n++
			what := assetQFinding(f)
			notesQCheckNoteValue(t, what, f, notesQWantValue(f))
			var want []notesQEntry
			switch {
			case assetQStr(f, assetQFieldCategory) == "email":
				want = []notesQEntry{emailNote}
			case assetQStr(f, assetQFieldCategory) == "ports" && assetQStr(f, assetQFieldAddress) == assetQAddr6:
				want = []notesQEntry{portsNote}
			case assetQStr(f, assetQFieldCategory) == "storage-unattributed":
				want = []notesQEntry{storageNote}
			}
			notesQCheckNotes(t, what, f, want...)
		}
	}
	if n != len(assetQAllFindings)+1 {
		t.Fatalf("precondition: the findings list has %d findings, want %d", n, len(assetQAllFindings)+1)
	}
	for _, want := range []string{
		`"note_value":{"kind":"finding","value":"storage ` + assetQBucket + `"}`,
		`"note_value":{"kind":"finding","value":"ports ` + assetQAddr6 + `:3389"}`,
		`"changed":"` + notesQChanged + `","text":"The client knows.\nTicket 42."}`,
		`"changed":null,"text":"Not the client's bucket."}`,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("the findings JSON lacks %s:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "An address note") {
		t.Errorf("the findings JSON shows the note on an address, which is no finding's own value")
	}
	notesQOnlyNoteTextsBreak(t, stdout)

	out := assetQText(t, h, "findings", "-e", assetQEng, "--ungrouped")
	var jsonValues []string
	for _, group := range notesQFindingGroups {
		for _, f := range assetQList(t, env.Data, group) {
			jsonValues = append(jsonValues, notesQValueOf(f))
		}
	}
	if got := notesQTextValues(out); !slices.Equal(clitest.Sorted(got), clitest.Sorted(jsonValues)) {
		t.Errorf("the text's note values are\n %q\nthe JSON's\n %q", clitest.Sorted(got), clitest.Sorted(jsonValues))
	}
	notesQCheckNoteUnder(t, out, "Findings (", "ports risky-port on "+assetQAddr6+" port 3389", portsNote)
	notesQCheckNoteValueLine(t, out, "Findings (", "ports risky-port on "+assetQAddr6+" port 3389", "ports "+assetQAddr6+":3389")
	notesQCheckNoNoteUnder(t, out, "Findings (", "ports risky-port on a.a.com", portsNote)
	for _, typ := range []string{"spf-all-plus", "dmarc-missing", "no-mx-spf"} {
		notesQCheckNoteUnder(t, out, "Findings (", "email "+typ+" on", emailNote)
		notesQCheckNoteValueLine(t, out, "Findings (", "email "+typ+" on", "email "+assetQEng)
	}
	notesQCheckNoteUnder(t, out, "Guessed storage buckets", "storage-unattributed listable", storageNote)
	notesQCheckNoteValueLine(t, out, "Guessed storage buckets", "storage-unattributed listable", "storage "+assetQBucket)
	if strings.Contains(out, "An address note") {
		t.Errorf("the findings text shows the note on an address, which is no finding's own value:\n%s", out)
	}
}

// Every note value nyx recon findings gives, in JSON and in text, is accepted by nyx recon notes
// add as a finding, and the note then shows on that finding (B6).
func TestNotesQuery_FindingNoteValuesRoundTrip(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	env := assetQJSON(t, h, "findings", "-e", assetQEng)
	var fromJSON []string
	for _, group := range notesQFindingGroups {
		for _, f := range assetQList(t, env.Data, group) {
			if v := notesQValueOf(f); v != "" {
				fromJSON = append(fromJSON, v)
			}
		}
	}
	fromText := notesQTextValues(assetQText(t, h, "findings", "-e", assetQEng, "--ungrouped"))
	if len(fromJSON) != len(assetQAllFindings)+1 || len(fromText) != len(fromJSON) {
		t.Errorf("findings give %d note values in JSON and %d in text, want %d in each", len(fromJSON), len(fromText), len(assetQAllFindings)+1)
	}

	for _, c := range []struct {
		values []string
		text   string
	}{
		{slices.Compact(clitest.Sorted(fromJSON)), "Added from the JSON's value."},
		{slices.Compact(clitest.Sorted(fromText)), "Added from the text's value."},
	} {
		for _, v := range c.values {
			if code := h.Run("recon", "notes", "add", "--output-dir", h.OutputDir, "-e", assetQEng, "finding", v, c.text); code != 0 {
				t.Errorf("nyx recon notes add finding %q: exit %d: %s", v, code, h.Stderr.String())
			}
		}
	}

	notesQCheckRoundTrip(t, assetQJSON(t, h, "findings", "-e", assetQEng), "Added from the JSON's value.", "Added from the text's value.")
}

// notesQCheckRoundTrip fails unless every finding of env has one note, on its own note value,
// whose text holds each of texts.
func notesQCheckRoundTrip(t *testing.T, env assetQResult, texts ...string) {
	t.Helper()
	for _, group := range notesQFindingGroups {
		for _, f := range assetQList(t, env.Data, group) {
			what := assetQFinding(f)
			ns := notesQNotes(t, what, f)
			if len(ns) != 1 {
				t.Errorf("%s has %d notes after the adds, want 1: %v", what, len(ns), ns)
				continue
			}
			note := ns[0]
			if assetQStr(note, "kind") != "finding" || !strings.EqualFold(assetQStr(note, "value"), notesQValueOf(f)) {
				t.Errorf("%s: its note is on %s %s, want finding %s", what, assetQStr(note, "kind"), assetQStr(note, "value"), notesQValueOf(f))
			}
			for _, s := range texts {
				if !strings.Contains(assetQStr(note, "text"), s) {
					t.Errorf("%s: its note's text %q lacks %q", what, assetQStr(note, "text"), s)
				}
			}
		}
	}
}

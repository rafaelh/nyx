package recon_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The engagement the notes CLI tests write to, and the values its results hold.
const (
	notesCEng   = "a.com"
	notesCHost  = "www.a.com"
	notesCIP    = "198.51.100.5"
	notesCOther = "198.51.100.6" // an IP the results never mention
)

// The JSON keys of the notes commands (D9, D3).
var (
	notesCWriteDataKeys = []string{"action", "kind", "note", "value"}
	notesCWriteMetaKeys = []string{"engagement"}
	notesCListDataKeys  = []string{"notes"}
	notesCListMetaKeys  = []string{"count", "engagement", "errors"}
	notesCNoteKeys      = []string{"changed", "kind", "text", "value"}
)

// notesCWorld records the engagement a.com with a completed run whose results show www.a.com and
// notesCIP, with an open port on notesCIP.
func notesCWorld(t *testing.T) *clitest.Harness {
	t.Helper()
	seed := testkit.Finder("seed",
		testkit.Obs("hostname", notesCHost),
		testkit.Obs("ip", notesCIP),
		testkit.Obs("resolution", notesCHost+"|"+notesCIP, "host", notesCHost, "ip", notesCIP),
		testkit.Obs("open_port", notesCIP+":3389", "ip", notesCIP, "port", 3389, "banner", ""))
	h := clitest.New(t, seed)
	if code := h.Recon("-e", notesCEng, notesCEng); code != 0 {
		t.Fatalf("recording the engagement: exit %d: %s", code, h.Stderr.String())
	}
	return h
}

// notesCArgs is `nyx recon notes <verb> --output-dir <out> [--json] <args>`: --json comes before
// args, so that it is never read as text after a "--".
func notesCArgs(h *clitest.Harness, jsonMode bool, verb string, args ...string) []string {
	out := []string{"recon", "notes", verb, "--output-dir", h.OutputDir}
	if jsonMode {
		out = append(out, "--json")
	}
	return append(out, args...)
}

// notesCRun runs `nyx recon notes <verb>` on the harness's output directory.
func notesCRun(h *clitest.Harness, jsonMode bool, verb string, args ...string) int {
	h.T.Helper()
	return h.Run(notesCArgs(h, jsonMode, verb, args...)...)
}

// notesCNote is a note as the notes commands give it in JSON (D3).
type notesCNote struct {
	Kind    string  `json:"kind"`
	Value   string  `json:"value"`
	Changed *string `json:"changed"`
	Text    string  `json:"text"`
}

// notesCWritten is the data and meta of a write's --json answer.
type notesCWritten struct {
	Action, Kind, Value string
	Note                *notesCNote
	Engagement          string
}

// notesCListed is the data and meta of a list's --json answer.
type notesCListed struct {
	Notes      []notesCNote
	Engagement string
	Count      int
	Errors     []notesCErrorEntry
}

// notesCErrorEntry is one entry of meta.errors.
type notesCErrorEntry struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// notesCOK fails unless the call exited 0 with a result on stdout and nothing on stderr.
func notesCOK(t *testing.T, h *clitest.Harness, code int, what string) {
	t.Helper()
	if code != 0 {
		t.Fatalf("%s: exit %d\nstdout %q\nstderr %q", what, code, h.Stdout.String(), h.Stderr.String())
	}
	if h.Stderr.Len() != 0 {
		t.Errorf("%s wrote to stderr: %q", what, h.Stderr.String())
	}
	if strings.TrimSpace(h.Stdout.String()) == "" {
		t.Fatalf("%s printed nothing on stdout", what)
	}
}

// notesCEnvelope decodes stdout as one line holding one object of data and meta, and checks the
// keys of each.
func notesCEnvelope(t *testing.T, h *clitest.Harness, dataKeys, metaKeys []string) (data, meta map[string]json.RawMessage) {
	t.Helper()
	out := h.Stdout.String()
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("stdout is not one line:\n%s", out)
	}
	env := listQEnvelopeOf(t, out)
	if err := json.Unmarshal(env.Data, &data); err != nil || data == nil {
		t.Fatalf("data is not an object: %v\n%s", err, env.Data)
	}
	if got := clitest.Sorted(clitest.KeysOf(t, env.Data)); !slices.Equal(got, dataKeys) {
		t.Errorf("data keys = %v, want %v", got, dataKeys)
	}
	if got := clitest.Sorted(clitest.KeysOf(t, notesCRaw(t, env.Meta))); !slices.Equal(got, metaKeys) {
		t.Errorf("meta keys = %v, want %v", got, metaKeys)
	}
	return data, env.Meta
}

// notesCRaw encodes a decoded object again.
func notesCRaw(t *testing.T, m map[string]json.RawMessage) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// notesCDecodeNote decodes one note, checking its keys and that changed is null or RFC 3339.
func notesCDecodeNote(t *testing.T, raw json.RawMessage) notesCNote {
	t.Helper()
	if got := clitest.Sorted(clitest.KeysOf(t, raw)); !slices.Equal(got, notesCNoteKeys) {
		t.Errorf("note keys = %v, want %v: %s", got, notesCNoteKeys, raw)
	}
	var n notesCNote
	if err := json.Unmarshal(raw, &n); err != nil {
		t.Fatalf("not a note: %v\n%s", err, raw)
	}
	if n.Changed != nil {
		if _, err := time.Parse(time.RFC3339, *n.Changed); err != nil {
			t.Errorf("changed = %q, want an RFC 3339 time or null", *n.Changed)
		}
	}
	return n
}

// notesCWrite decodes a write's --json answer.
func notesCWrite(t *testing.T, h *clitest.Harness) notesCWritten {
	t.Helper()
	data, meta := notesCEnvelope(t, h, notesCWriteDataKeys, notesCWriteMetaKeys)
	var w notesCWritten
	for k, p := range map[string]*string{"action": &w.Action, "kind": &w.Kind, "value": &w.Value} {
		if err := json.Unmarshal(data[k], p); err != nil {
			t.Errorf("data.%s = %s, want a string", k, data[k])
		}
	}
	if raw := data["note"]; string(raw) != "null" {
		n := notesCDecodeNote(t, raw)
		w.Note = &n
	}
	if err := json.Unmarshal(meta["engagement"], &w.Engagement); err != nil {
		t.Errorf("meta.engagement = %s, want a string", meta["engagement"])
	}
	return w
}

// notesCList decodes a list's --json answer.
func notesCList(t *testing.T, h *clitest.Harness) notesCListed {
	t.Helper()
	data, meta := notesCEnvelope(t, h, notesCListDataKeys, notesCListMetaKeys)
	var raws []json.RawMessage
	if err := json.Unmarshal(data["notes"], &raws); err != nil || raws == nil {
		t.Fatalf("data.notes = %s, want a list", data["notes"])
	}
	l := notesCListed{Notes: []notesCNote{}}
	for _, r := range raws {
		l.Notes = append(l.Notes, notesCDecodeNote(t, r))
	}
	if err := json.Unmarshal(meta["engagement"], &l.Engagement); err != nil {
		t.Errorf("meta.engagement = %s, want a string", meta["engagement"])
	}
	if err := json.Unmarshal(meta["count"], &l.Count); err != nil {
		t.Errorf("meta.count = %s, want a number", meta["count"])
	}
	if err := json.Unmarshal(meta["errors"], &l.Errors); err != nil || l.Errors == nil {
		t.Errorf("meta.errors = %s, want a list", meta["errors"])
	}
	return l
}

// notesCWantNote fails unless n is the note on kind value with text, changed at want (zero for
// null).
func notesCWantNote(t *testing.T, what string, n *notesCNote, kind, value, text string, want time.Time) {
	t.Helper()
	if n == nil {
		t.Errorf("%s: note is null, want the note on %s %s", what, kind, value)
		return
	}
	if n.Kind != kind || n.Value != value || n.Text != text {
		t.Errorf("%s: note = %s %q with text %q, want %s %q with text %q", what, n.Kind, n.Value, n.Text, kind, value, text)
	}
	if want.IsZero() {
		if n.Changed != nil {
			t.Errorf("%s: changed = %q, want null", what, *n.Changed)
		}
		return
	}
	listQCheckTime(t, what+": changed", n.Changed, want)
}

// notesCPath is the engagement's notes.md.
func notesCPath(h *clitest.Harness) string {
	return filepath.Join(h.Engagement(notesCEng), notes.FileName)
}

// notesCFile is the engagement's notes.md, or "" when there is none.
func notesCFile(t *testing.T, h *clitest.Harness) string {
	t.Helper()
	return h.ReadOut(notesCEng, notes.FileName)
}

// notesCWriteFile replaces the engagement's notes.md with body.
func notesCWriteFile(t *testing.T, h *clitest.Harness, body string) {
	t.Helper()
	clitest.WriteFile(t, h.Engagement(notesCEng), notes.FileName, body)
}

// notesCNoNotesFile fails if the engagement has a notes.md.
func notesCNoNotesFile(t *testing.T, h *clitest.Harness, what string) {
	t.Helper()
	if _, err := os.Lstat(notesCPath(h)); err == nil {
		t.Errorf("%s created %s:\n%s", what, notes.FileName, notesCFile(t, h))
	}
}

// notesCIndented fails unless each line of text is a line of out, indented.
func notesCIndented(t *testing.T, what, out, text string) {
	t.Helper()
	lines := strings.Split(out, "\n")
	for l := range strings.SplitSeq(text, "\n") {
		if l == "" {
			continue
		}
		if !slices.ContainsFunc(lines, func(o string) bool {
			return strings.TrimSpace(o) == strings.TrimSpace(l) && strings.TrimLeft(o, " \t") != o
		}) {
			t.Errorf("%s does not show the text line %q indented on a line of its own:\n%s", what, l, out)
		}
	}
}

// The goal: an agent's note on an IP, written with notes add, shows in nyx view on that IP's rows
// and in the Notes tab, and in nyx recon asset for that IP; a second add appends after the first
// and leaves the first text as it was.
func TestNotesCLI_GoalAgentNoteOnAnIP(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	first := "RDP open to the internet.\nCredentials from the dump work here."
	second := "Second agent: the RDP service has NLA turned off."

	notesCOK(t, h, notesCRun(h, true, "add", "-e", notesCEng, "ip", notesCIP, first), "the first add")
	w := notesCWrite(t, h)
	if w.Action != "created" {
		t.Errorf("first add: action = %q, want created", w.Action)
	}
	notesCWantNote(t, "the first add", w.Note, "IP", notesCIP, first, h.Now)

	ip := notes.Value{Kind: notes.IP, Text: notesCIP}
	notesCCheckViewer(t, h, ip, first)
	notesCCheckAsset(t, h, first)

	h.Now = h.Now.Add(time.Hour)
	notesCOK(t, h, notesCRun(h, true, "add", "-e", notesCEng, "IP", notesCIP, second), "the second add")
	w = notesCWrite(t, h)
	if w.Action != "appended" {
		t.Errorf("second add: action = %q, want appended", w.Action)
	}
	both := first + "\n\n" + second
	notesCWantNote(t, "the second add", w.Note, "IP", notesCIP, both, h.Now)
	notesCCheckViewer(t, h, ip, both)
	notesCCheckAsset(t, h, both)
}

// notesCCheckViewer fails unless nyx view, reading the engagement, has text as the note on v, a
// row that shows v, and v's note in the Notes tab, found.
func notesCCheckViewer(t *testing.T, h *clitest.Harness, v notes.Value, text string) {
	t.Helper()
	res, err := new(results.Reader).Read(context.Background(), h.Engagement(notesCEng))
	if err != nil {
		t.Fatal(err)
	}
	if res.NotesProblem != nil {
		t.Errorf("nyx view finds a problem in notes.md: %v", res.NotesProblem)
	}
	e, ok := res.Notes.Lookup(v)
	if !ok {
		t.Fatalf("nyx view has no note on %s: %+v", v, res.Notes)
	}
	if e.Text != text {
		t.Errorf("nyx view's note on %s = %q, want %q", v, e.Text, text)
	}
	key, _ := v.Key()
	if !res.Shown[key] {
		t.Errorf("no row of the results shows %s, so nyx view shows its note on none", v)
	}
	if notesCRowsShowing(res, key) == 0 {
		t.Errorf("precondition: no row of the results shows %s", v)
	}
	notesCCheckNotesTab(t, res, v, text)
}

// notesCRowsShowing counts the rows of res that show the value whose key is key.
func notesCRowsShowing(res results.Results, key notes.Key) int {
	ts := results.TechnologiesOf(res.Tabs)
	rows := 0
	for _, tab := range res.Tabs {
		for _, sec := range tab.Sections {
			for _, row := range sec.Rows {
				if slices.ContainsFunc(results.RowShows(sec, row, ts, nil), func(s notes.Value) bool { k, _ := s.Key(); return k == key }) {
					rows++
				}
			}
		}
	}
	return rows
}

// notesCCheckNotesTab fails unless the Notes tab of res lists v, found, with each line of text.
func notesCCheckNotesTab(t *testing.T, res results.Results, v notes.Value, text string) {
	t.Helper()
	tab, ok := results.NotesTab(res, time.UTC)
	if !ok {
		t.Fatal("nyx view has no Notes tab")
	}
	found := false
	for _, sec := range tab.Sections {
		for _, row := range sec.Rows {
			if sec.File != notes.FileName || sec.Value(row, "kind") != v.Kind.String() || sec.Value(row, "value") != v.Text {
				continue
			}
			found = true
			if got := sec.Value(row, "status"); got != results.StatusFound {
				t.Errorf("the Notes tab gives %s the status %q, want %q", v, got, results.StatusFound)
			}
			for l := range strings.SplitSeq(text, "\n") {
				if l != "" && !strings.Contains(sec.Value(row, "text"), l) {
					t.Errorf("the Notes tab's text for %s lacks %q: %q", v, l, sec.Value(row, "text"))
				}
			}
		}
	}
	if !found {
		t.Errorf("the Notes tab does not list %s", v)
	}
}

// notesCCheckAsset fails unless nyx recon asset for notesCIP shows its note with text, in JSON
// and in text.
func notesCCheckAsset(t *testing.T, h *clitest.Harness, text string) {
	t.Helper()
	code := h.Run("recon", "asset", "--output-dir", h.OutputDir, "--json", "-e", notesCEng, notesCIP)
	notesCOK(t, h, code, "nyx recon asset --json")
	var env struct {
		Data struct {
			Notes []notesCNote `json:"notes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(h.Stdout.Bytes(), &env); err != nil {
		t.Fatalf("nyx recon asset --json: %v\n%s", err, h.Stdout.String())
	}
	if !slices.ContainsFunc(env.Data.Notes, func(n notesCNote) bool {
		return n.Kind == "IP" && n.Value == notesCIP && n.Text == text
	}) {
		t.Errorf("nyx recon asset --json: data.notes = %+v, want the note on IP %s with text %q", env.Data.Notes, notesCIP, text)
	}
	notesCOK(t, h, h.Run("recon", "asset", "--output-dir", h.OutputDir, "-e", notesCEng, notesCIP), "nyx recon asset")
	out := h.Stdout.String()
	if !strings.Contains(out, "note on IP "+notesCIP) {
		t.Errorf("nyx recon asset does not show the note on IP %s:\n%s", notesCIP, out)
	}
	notesCIndented(t, "nyx recon asset", out, text)
}

// Each verb's --json answer: the action, the note's value as stored, the note as it now is, and
// meta.engagement; an append updates the time and keeps the first text, a replace with the same
// text is unchanged and writes nothing, and a delete with no note exits 0 with action none.
func TestNotesCLI_VerbsJSON(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	at := func(w notesCWritten, what, action string) {
		t.Helper()
		if w.Action != action {
			t.Errorf("%s: action = %q, want %q", what, w.Action, action)
		}
		if w.Kind != "IP" || w.Value != notesCOther {
			t.Errorf("%s: kind and value = %q %q, want IP %q", what, w.Kind, w.Value, notesCOther)
		}
		if w.Engagement != notesCEng {
			t.Errorf("%s: meta.engagement = %q, want %q", what, w.Engagement, notesCEng)
		}
	}
	created := h.Now
	notesCOK(t, h, notesCRun(h, true, "add", "-e", notesCEng, "IP", notesCOther, "first"), "add")
	w := notesCWrite(t, h)
	at(w, "add", "created")
	notesCWantNote(t, "add", w.Note, "IP", notesCOther, "first", created)
	if !strings.Contains(notesCFile(t, h), "## IP "+notesCOther+"\n") {
		t.Errorf("notes.md has no entry for IP %s:\n%s", notesCOther, notesCFile(t, h))
	}

	h.Now = h.Now.Add(time.Hour)
	appended := h.Now
	notesCOK(t, h, notesCRun(h, true, "add", "-e", notesCEng, "IP", notesCOther, "second"), "the second add")
	w = notesCWrite(t, h)
	at(w, "the second add", "appended")
	notesCWantNote(t, "the second add", w.Note, "IP", notesCOther, "first\n\nsecond", appended)

	h.Now = h.Now.Add(time.Hour)
	replaced := h.Now
	notesCOK(t, h, notesCRun(h, true, "replace", "-e", notesCEng, "IP", notesCOther, "third"), "replace")
	w = notesCWrite(t, h)
	at(w, "replace", "replaced")
	notesCWantNote(t, "replace", w.Note, "IP", notesCOther, "third", replaced)

	before := notesCFile(t, h)
	h.Now = h.Now.Add(time.Hour)
	notesCOK(t, h, notesCRun(h, true, "replace", "-e", notesCEng, "IP", notesCOther, "third"), "replace with the same text")
	w = notesCWrite(t, h)
	at(w, "replace with the same text", "unchanged")
	notesCWantNote(t, "replace with the same text", w.Note, "IP", notesCOther, "third", replaced)
	if after := notesCFile(t, h); after != before {
		t.Errorf("replace with the same text changed notes.md:\n%s\nwas\n%s", after, before)
	}

	notesCOK(t, h, notesCRun(h, true, "delete", "-e", notesCEng, "IP", notesCOther), "delete")
	w = notesCWrite(t, h)
	at(w, "delete", "deleted")
	if w.Note != nil {
		t.Errorf("delete: note = %+v, want null", *w.Note)
	}
	if strings.Contains(notesCFile(t, h), notesCOther) {
		t.Errorf("notes.md still holds the deleted note:\n%s", notesCFile(t, h))
	}

	before = notesCFile(t, h)
	notesCOK(t, h, notesCRun(h, true, "delete", "-e", notesCEng, "IP", notesCOther), "delete with no note")
	w = notesCWrite(t, h)
	at(w, "delete with no note", "none")
	if w.Note != nil {
		t.Errorf("delete with no note: note = %+v, want null", *w.Note)
	}
	if after := notesCFile(t, h); after != before {
		t.Errorf("delete with no note changed notes.md:\n%s\nwas\n%s", after, before)
	}
}

// Each verb's text answer: one sentence, different for each action, then the note with its text
// indented; a delete with no note says there was none.
func TestNotesCLI_VerbsText(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	what := "IP " + notesCOther
	var sentences []string
	step := func(name, text string, args ...string) string {
		t.Helper()
		notesCOK(t, h, notesCRun(h, false, args[0], append([]string{"-e", notesCEng, "IP", notesCOther}, args[1:]...)...), name)
		out := h.Stdout.String()
		if !strings.Contains(out, what) {
			t.Errorf("%s does not name %s:\n%s", name, what, out)
		}
		if text != "" {
			notesCIndented(t, name, out, text)
		}
		sentences = append(sentences, strings.TrimSpace(strings.SplitN(strings.TrimSpace(out), "\n", 2)[0]))
		return out
	}
	step("add", "line one\nline two", "add", "line one\nline two")
	h.Now = h.Now.Add(time.Hour)
	if out := step("the second add", "line one\nline two\n\nline three", "add", "line three"); !strings.Contains(out, "Added to the note on "+what+".") {
		t.Errorf("the second add does not say it added to the note:\n%s", out)
	}
	step("replace", "replaced", "replace", "replaced")
	step("replace with the same text", "replaced", "replace", "replaced")
	step("delete", "", "delete")
	if out := step("delete with no note", "", "delete"); !strings.Contains(out, "There was no note on "+what+", so nothing was deleted.") {
		t.Errorf("delete with no note does not say there was none:\n%s", out)
	}
	for i, s := range sentences {
		if s == "" || slices.Index(sentences, s) != i {
			t.Errorf("the six actions' sentences are not distinct: %q", sentences)
			break
		}
	}
}

// Values match as the viewer compares them: an add whose value differs in case appends to the
// existing note, which keeps its heading as written; a new note records the value in nyx's usual
// form; a value need not appear in the results.
func TestNotesCLI_MatchesAsTheViewerDoes(t *testing.T) {
	t.Parallel()
	h := notesCWorld(t)
	notesCWriteFile(t, h, "# Notes\n\nMine.\n\n## hostname Mail.A.com\nchanged: 2026-10-01T08:00:00Z\n\nhand-written\n")

	notesCOK(t, h, notesCRun(h, true, "add", "-e", notesCEng, "Hostname", "mail.a.com", "from the agent"), "add in other case")
	w := notesCWrite(t, h)
	if w.Action != "appended" || w.Kind != "hostname" || w.Value != "Mail.A.com" {
		t.Errorf("add in other case: %s %s %q, want appended hostname %q", w.Action, w.Kind, w.Value, "Mail.A.com")
	}
	notesCWantNote(t, "add in other case", w.Note, "hostname", "Mail.A.com", "hand-written\n\nfrom the agent", h.Now)
	body := notesCFile(t, h)
	if !strings.HasPrefix(body, "# Notes\n\nMine.\n\n## hostname Mail.A.com\n") || strings.Count(body, "## ") != 1 {
		t.Errorf("the append did not keep the heading as written, or added another entry:\n%s", body)
	}

	// A new note records the value in nyx's usual form, whatever its case or trailing dot.
	notesCOK(t, h, notesCRun(h, true, "add", "-e", notesCEng, "hostname", "WWW.A.com.", "new"), "add a new hostname")
	w = notesCWrite(t, h)
	if w.Action != "created" || w.Value != notesCHost {
		t.Errorf("add a new hostname: %s %q, want created %q", w.Action, w.Value, notesCHost)
	}
	if !strings.Contains(notesCFile(t, h), "## hostname "+notesCHost+"\n") {
		t.Errorf("notes.md does not record %s in its usual form:\n%s", notesCHost, notesCFile(t, h))
	}

	// A value the results never mention.
	notesCOK(t, h, notesCRun(h, true, "add", "-e", notesCEng, "IP:port", "192.0.2.77:8443", "not in the results"), "add a value not in the results")
	if w = notesCWrite(t, h); w.Action != "created" || w.Kind != "IP:port" || w.Value != "192.0.2.77:8443" {
		t.Errorf("add a value not in the results: %s %s %q", w.Action, w.Kind, w.Value)
	}
	if !bytes.Contains([]byte(notesCFile(t, h)), []byte("## IP:port 192.0.2.77:8443\n")) {
		t.Errorf("notes.md has no entry for the IP:port:\n%s", notesCFile(t, h))
	}
}

package recon_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/testkit"
)

// The JSON field names of notes in nyx recon asset and nyx recon findings (D3).
const (
	notesQFieldNotes     = "notes"
	notesQFieldNoteValue = "note_value"
)

// The engagement notesQWorld records, and the values in it.
const (
	notesQEng       = "a.com"
	notesQWWW       = "www.a.com"
	notesQAddr      = "198.51.100.5"
	notesQAddrPort  = "198.51.100.5:3389"
	notesQSite      = "https://www.a.com"
	notesQAlt       = "http://www.a.com:8080"
	notesQTech      = "Nginx"
	notesQTechVer   = "1.25.3"
	notesQChanged   = "2026-12-07T10:15:00+11:00"
	notesQPortsNote = "ports " + notesQAddrPort
)

// newNotesQWorld runs an engagement "a.com" with --cidr 198.51.100.0/24 in which www.a.com
// resolves to 198.51.100.5, inside an AWS range (a provider); RDP is open on it (a ports
// finding); https://www.a.com runs Nginx 1.25.3 (an eol-software finding) and sends no HSTS (a
// web-posture finding); and http://www.a.com:8080 runs Nginx with no version known. So the asset
// view of www.a.com has a technologies row for Nginx with a version and one without.
func newNotesQWorld(t *testing.T) *clitest.Harness {
	t.Helper()
	no := false
	seed := testkit.Finder("seed",
		testkit.Obs("hostname", notesQWWW),
		testkit.ResolutionObs(notesQWWW, "A", notesQAddr),
		kinds.IP.Obs(notesQAddr),
		kinds.ProviderRange.Obs(kinds.ProviderRangeAttrs{Provider: "aws", Prefix: "198.51.100.0/28", Service: "EC2", Region: "us-east-1"}),
		kinds.OpenPort.Obs(kinds.OpenPortAttrs{IP: notesQAddr, Port: 3389}),
		kinds.WebService.Obs(notesQSite, kinds.WebServiceAttrs{URL: notesQSite, Host: notesQWWW, Port: 443, Scheme: "https", Status: 200,
			Title: "Welcome", Technologies: notesQTech + ":" + notesQTechVer}),
		kinds.WebService.Obs(notesQAlt, kinds.WebServiceAttrs{URL: notesQAlt, Host: notesQWWW, Port: 8080, Scheme: "http", Status: 200,
			Title: "Other", Technologies: notesQTech}),
		kinds.WebPosture.Obs(notesQSite, kinds.WebPostureAttrs{Host: notesQWWW, HSTS: &no}),
	)
	h := clitest.New(t, seed)
	if code := h.Recon(notesQEng, "--cidr", "198.51.100.0/24"); code != 0 {
		t.Fatalf("run exit %d: %s", code, h.Stderr.String())
	}
	for _, c := range []struct{ file, holds string }{
		{"resolutions.csv", notesQAddr}, {"ips.csv", "aws"}, {"open-ports.csv", notesQAddr},
		{"web-services.csv", notesQSite}, {"web-services.csv", notesQAlt},
		{"technologies.csv", notesQTech + "," + notesQTechVer + ","}, {"technologies.csv", notesQTech + ",,"},
		{"risk-ports.csv", notesQAddr}, {"risk-web-posture.csv", notesQSite}, {"risk-eol-software.csv", notesQSite},
	} {
		if !strings.Contains(h.ReadOut(notesQEng, c.file), c.holds) {
			t.Fatalf("precondition: %s does not hold %q:\n%s", c.file, c.holds, h.ReadOut(notesQEng, c.file))
		}
	}
	return h
}

// notesQEntry is one entry of notes.md, written by hand in the format docs/output.md gives.
type notesQEntry struct {
	heading string // the heading after "## ": the kind word and the value
	changed string // the changed: line's time; "" writes no changed: line
	text    string
}

// notesQFile is notes.md holding entries, after the preamble a new file has.
func notesQFile(entries ...notesQEntry) string {
	var b strings.Builder
	b.WriteString("# Notes\n\n`nyx view` writes this file. You can edit it by hand.\n\n")
	for _, e := range entries {
		b.WriteString("## " + e.heading + "\n")
		if e.changed != "" {
			b.WriteString("changed: " + e.changed + "\n")
		}
		b.WriteString("\n" + e.text + "\n\n")
	}
	return b.String()
}

// notesQWrite writes body as the engagement's notes.md.
func notesQWrite(t *testing.T, h *clitest.Harness, eng, body string) {
	t.Helper()
	clitest.WriteFile(t, h.Engagement(eng), "notes.md", body)
}

// The notes notesQWorld's asset tests write: one on the asset's own value, written in another
// case, and one on each own value of an item the asset view lists, and one on a value it doesn't
// show at all.
var (
	notesQHostNote   = notesQEntry{"hostname WWW.A.com", notesQChanged, "The web team owns this host."}
	notesQIPNote     = notesQEntry{"IP " + notesQAddr, notesQChanged, "Shared load balancer.\nAsk before testing."}
	notesQPortNote   = notesQEntry{"IP:port " + notesQAddrPort, "", "RDP left open for the vendor."}
	notesQURLNote    = notesQEntry{"URL " + notesQSite, notesQChanged, "The main site."}
	notesQBareNote   = notesQEntry{"technology nginx", notesQChanged, "No version is known here."}
	notesQVerNote    = notesQEntry{"technology " + notesQTech + ":" + notesQTechVer, notesQChanged, "Past end of support."}
	notesQFindNote   = notesQEntry{"finding " + notesQPortsNote, notesQChanged, "Reported to the client."}
	notesQOtherNote  = notesQEntry{"hostname other.a.com", notesQChanged, "Not in this view."}
	notesQUnknownOne = notesQEntry{"gadget thing", notesQChanged, "A kind this nyx doesn't know."}
)

// notesQAssetNotes are all of them, as notes.md.
func notesQAssetNotes() string {
	return notesQFile(notesQHostNote, notesQIPNote, notesQPortNote, notesQURLNote, notesQBareNote, notesQVerNote, notesQFindNote,
		notesQOtherNote, notesQUnknownOne)
}

// notesQNotes is the notes list at o's "notes": it must be present and a list, never null.
func notesQNotes(t *testing.T, what string, o map[string]any) []map[string]any {
	t.Helper()
	v, ok := o[notesQFieldNotes]
	if !ok {
		t.Errorf("%s has no %q: its keys are %v", what, notesQFieldNotes, slices.Sorted(maps.Keys(o)))
		return nil
	}
	list, ok := v.([]any)
	if !ok {
		t.Errorf("%s: %q is %v, want a list", what, notesQFieldNotes, v)
		return nil
	}
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			t.Errorf("%s: a note is not an object: %v", what, e)
			continue
		}
		out = append(out, m)
	}
	return out
}

// notesQBrief is a note as these tests compare it: its kind, its value in lower case and its text.
func notesQBrief(n map[string]any) string {
	return assetQStr(n, "kind") + " " + strings.ToLower(assetQStr(n, "value")) + " | " + assetQStr(n, "text")
}

// notesQWant is an entry of notes.md as notesQBrief gives the note it is.
func notesQWant(e notesQEntry) string {
	kind, value, _ := strings.Cut(e.heading, " ")
	return kind + " " + strings.ToLower(value) + " | " + e.text
}

// notesQCheckNotes fails unless o's notes are want, in any order, and each note has the keys
// kind, value, changed and text, in that order.
func notesQCheckNotes(t *testing.T, what string, o map[string]any, want ...notesQEntry) {
	t.Helper()
	var got, wanted []string
	for _, n := range notesQNotes(t, what, o) {
		got = append(got, notesQBrief(n)) // a map has no key order: the order is checked on stdout
		for _, k := range []string{"kind", "value", "changed", "text"} {
			if _, ok := n[k]; !ok {
				t.Errorf("%s: a note has no %q: %v", what, k, n)
			}
		}
		if len(n) != 4 {
			t.Errorf("%s: a note has keys other than kind, value, changed and text: %v", what, n)
		}
	}
	for _, e := range want {
		wanted = append(wanted, notesQWant(e))
	}
	if !slices.Equal(clitest.Sorted(got), clitest.Sorted(wanted)) {
		t.Errorf("%s: notes are\n %q\nwant\n %q", what, clitest.Sorted(got), clitest.Sorted(wanted))
	}
}

// notesQEntryOf is the entry of the asset view's kind whose row's column col is val.
func notesQEntryOf(t *testing.T, data map[string]any, kind, col, val string, more ...string) map[string]any {
	t.Helper()
	for _, e := range assetQList(t, data, kind) {
		row, _ := e["row"].(map[string]any)
		if assetQStr(row, col) != val {
			continue
		}
		match := true
		for i := 0; i+1 < len(more); i += 2 {
			if assetQStr(row, more[i]) != more[i+1] {
				match = false
			}
		}
		if match {
			return e
		}
	}
	t.Fatalf("no entry of %s has %s=%s %v: %v", kind, col, val, more, data[kind])
	return nil
}

// notesQFindingOf is the finding of the list whose category is category.
func notesQFindingOf(t *testing.T, fs []map[string]any, category string) map[string]any {
	t.Helper()
	for _, f := range fs {
		if assetQStr(f, assetQFieldCategory) == category {
			return f
		}
	}
	t.Fatalf("no %s finding in %v", category, fs)
	return nil
}

// notesQCheckNoteValue fails unless the finding's note_value is {"kind":"finding","value":value},
// or null when value is "".
func notesQCheckNoteValue(t *testing.T, what string, f map[string]any, value string) {
	t.Helper()
	v, ok := f[notesQFieldNoteValue]
	if !ok {
		t.Errorf("%s has no %q: its keys are %v", what, notesQFieldNoteValue, slices.Sorted(maps.Keys(f)))
		return
	}
	if value == "" {
		if v != nil {
			t.Errorf("%s: %s = %v, want null", what, notesQFieldNoteValue, v)
		}
		return
	}
	m, _ := v.(map[string]any)
	if len(m) != 2 || m["kind"] != "finding" || m["value"] != value {
		t.Errorf("%s: %s = %v, want {kind: finding, value: %q}", what, notesQFieldNoteValue, v, value)
	}
}

// notesQOnlyNoteTextsBreak fails if a string of the JSON on stdout holds a line break anywhere but
// in the text of a note: an element of a notes list, or the value of a note key (D10).
func notesQOnlyNoteTextsBreak(t *testing.T, stdout string) {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(stdout), &v); err != nil {
		t.Fatalf("stdout is not JSON: %v", err)
	}
	var walk func(v any, path string, inNote bool)
	walk = func(v any, path string, inNote bool) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				switch {
				case k == "text" && inNote:
					continue
				case k == notesQFieldNotes:
					if list, ok := e.([]any); ok {
						for _, n := range list {
							walk(n, path+".notes[]", true)
						}
						continue
					}
				}
				walk(e, path+"."+k, false)
			}
		case []any:
			for _, e := range x {
				walk(e, path+"[]", false)
			}
		case string:
			if strings.ContainsAny(x, "\n\r") {
				t.Errorf("%s holds a line break outside a note's text: %q", path, x)
			}
		}
	}
	walk(v, "", false)
}

// notesQBlock is the lines under the first line, at or after the first line that starts with
// section, that holds item: the lines indented deeper than it, up to the next line that isn't.
// section "" starts at the top.
func notesQBlock(t *testing.T, out, section, item string) []string {
	t.Helper()
	lines := strings.Split(out, "\n")
	i := 0
	if section != "" {
		for i < len(lines) && !strings.HasPrefix(lines[i], section) {
			i++
		}
	}
	for i < len(lines) && !strings.Contains(lines[i], item) {
		i++
	}
	if i >= len(lines) {
		t.Fatalf("the text has no line holding %q after %q:\n%s", item, section, out)
	}
	indent := notesQIndent(lines[i])
	var block []string
	for _, l := range lines[i+1:] {
		if strings.TrimSpace(l) != "" && notesQIndent(l) <= indent {
			break
		}
		block = append(block, l)
	}
	return block
}

// notesQIndent is the number of spaces l starts with.
func notesQIndent(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }

// notesQHeader is the index in block of the line "note on <kind> <value> (changed …):", the value
// compared ignoring case, and -1 when there is none.
func notesQHeader(block []string, kind, value string) int {
	for i, l := range block {
		rest, ok := strings.CutPrefix(strings.TrimSpace(l), "note on "+kind+" ")
		if !ok || !strings.HasSuffix(rest, ":") {
			continue
		}
		rest = strings.TrimSuffix(rest, ":")
		if j := strings.Index(rest, " (changed "); j >= 0 {
			rest = rest[:j]
		}
		if strings.EqualFold(rest, value) {
			return i
		}
	}
	return -1
}

// notesQCheckNoteUnder fails unless the item's line in the text has the note under it, indented:
// "note on <kind> <value> (changed …):" (the time only when the note has one), then its text.
func notesQCheckNoteUnder(t *testing.T, out, section, item string, e notesQEntry) {
	t.Helper()
	kind, value, _ := strings.Cut(e.heading, " ")
	block := notesQBlock(t, out, section, item)
	i := notesQHeader(block, kind, value)
	if i < 0 {
		t.Errorf("the line holding %q has no \"note on %s %s\" under it:\n%s", item, kind, value, strings.Join(block, "\n"))
		return
	}
	if e.changed != "" && !strings.Contains(block[i], " (changed ") {
		t.Errorf("the note on %s %s under %q does not say when it changed: %q", kind, value, item, block[i])
	}
	for k, want := range strings.Split(e.text, "\n") {
		if i+1+k >= len(block) || strings.TrimSpace(block[i+1+k]) != want {
			t.Errorf("the note on %s %s under %q is not followed by its text line %q:\n%s", kind, value, item, want, strings.Join(block, "\n"))
			return
		}
		if notesQIndent(block[i+1+k]) == 0 {
			t.Errorf("the text of the note on %s %s under %q is not indented: %q", kind, value, item, block[i+1+k])
		}
	}
}

// notesQCheckNoNoteUnder fails if the item's line in the text has a note on kind and value under it.
func notesQCheckNoNoteUnder(t *testing.T, out, section, item string, e notesQEntry) {
	t.Helper()
	kind, value, _ := strings.Cut(e.heading, " ")
	if block := notesQBlock(t, out, section, item); notesQHeader(block, kind, value) >= 0 {
		t.Errorf("the line holding %q shows the note on %s %s, which is not its own value's:\n%s", item, kind, value, strings.Join(block, "\n"))
	}
}

// nyx recon asset shows the note on the asset's own value, matched ignoring case, and on each own
// value of each item it lists: a resolution's address, an open port as IP:port, a web service's
// URL, a technology by name and version or by name alone, and a finding by category and asset. It
// shows no implied value's note, no provider's, and no note on a value it doesn't list; notes is
// always a list (B6, D3, D5).
func TestNotesQuery_AssetShowsEachOwnValuesNote(t *testing.T) {
	t.Parallel()
	h := newNotesQWorld(t)
	notesQWrite(t, h, notesQEng, notesQAssetNotes())

	env := assetQJSON(t, h, "asset", "-e", notesQEng, notesQWWW)
	stdout := h.Stdout.String()
	notesQCheckNotes(t, "data", env.Data, notesQHostNote)

	for _, e := range assetQList(t, env.Data, assetQResolutions) {
		notesQCheckNotes(t, "the resolution in "+assetQStr(e, assetQFieldFile), e, notesQIPNote)
	}
	notesQCheckNotes(t, "the open port", notesQEntryOf(t, env.Data, assetQOpenPorts, "ip", notesQAddr, "port", "3389"), notesQPortNote)
	notesQCheckNotes(t, "the web service "+notesQSite, notesQEntryOf(t, env.Data, assetQWebServices, "url", notesQSite), notesQURLNote)
	notesQCheckNotes(t, "the web service "+notesQAlt, notesQEntryOf(t, env.Data, assetQWebServices, "url", notesQAlt))
	notesQCheckNotes(t, "the technology with a version",
		notesQEntryOf(t, env.Data, assetQTechnologies, "technology", notesQTech, "version", notesQTechVer), notesQVerNote)
	notesQCheckNotes(t, "the technology without a version",
		notesQEntryOf(t, env.Data, assetQTechnologies, "technology", notesQTech, "version", ""), notesQBareNote)
	providers := assetQList(t, env.Data, assetQProviders)
	if len(providers) == 0 {
		t.Fatalf("precondition: the asset view lists no provider: %v", env.Data)
	}
	for _, p := range providers {
		notesQCheckNotes(t, "a provider", p)
	}

	fs := assetQList(t, env.Data, assetQFieldFindings)
	for _, c := range []struct {
		category, value string
		notes           []notesQEntry
	}{
		{"ports", notesQPortsNote, []notesQEntry{notesQFindNote}},
		{"web-posture", "web-posture " + notesQSite, nil},
		{"eol-software", "eol-software " + notesQSite, nil},
	} {
		f := notesQFindingOf(t, fs, c.category)
		notesQCheckNoteValue(t, "the "+c.category+" finding", f, c.value)
		notesQCheckNotes(t, "the "+c.category+" finding", f, c.notes...)
	}

	// A note is {kind, value, changed, text} in that order; changed is RFC 3339, or null when the
	// entry has none, and text keeps its line breaks.
	for _, want := range []string{
		`{"kind":"IP","value":"` + notesQAddr + `","changed":"` + notesQChanged + `","text":"Shared load balancer.\nAsk before testing."}`,
		`{"kind":"IP:port","value":"` + notesQAddrPort + `","changed":null,"text":"RDP left open for the vendor."}`,
		`"note_value":{"kind":"finding","value":"` + notesQPortsNote + `"}`,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("the asset view's JSON lacks %s:\n%s", want, stdout)
		}
	}
	for _, s := range []string{"other.a.com", "Not in this view", "gadget", "doesn't know"} {
		if strings.Contains(stdout, s) {
			t.Errorf("the asset view's JSON shows %q, from a note on a value it doesn't list", s)
		}
	}
	notesQOnlyNoteTextsBreak(t, stdout)

	// The text shows each note indented under its item's line, and each finding's note value.
	out := assetQText(t, h, "asset", "-e", notesQEng, notesQWWW)
	notesQCheckNoteUnder(t, out, "", notesQWWW+" (hostname", notesQHostNote)
	notesQCheckNoteUnder(t, out, "Resolutions (", "resolutions.csv: ", notesQIPNote)
	notesQCheckNoteUnder(t, out, "Resolutions (", "ips.csv: ", notesQIPNote)
	notesQCheckNoteUnder(t, out, "Open ports (", "open-ports.csv: ip="+notesQAddr+" port=3389", notesQPortNote)
	notesQCheckNoNoteUnder(t, out, "Open ports (", "open-ports.csv: ip="+notesQAddr+" port=3389", notesQIPNote)
	notesQCheckNoteUnder(t, out, "Web services (", "url="+notesQSite+" ", notesQURLNote)
	notesQCheckNoNoteUnder(t, out, "Web services (", "url="+notesQSite+" ", notesQHostNote)
	notesQCheckNoNoteUnder(t, out, "Web services (", "url="+notesQAlt+" ", notesQURLNote)
	notesQCheckNoteUnder(t, out, "Technologies (", "port="+"8080", notesQBareNote)
	notesQCheckNoNoteUnder(t, out, "Technologies (", "port="+"8080", notesQVerNote)
	notesQCheckNoteUnder(t, out, "Technologies (", "version="+notesQTechVer, notesQVerNote)
	notesQCheckNoNoteUnder(t, out, "Technologies (", "version="+notesQTechVer, notesQBareNote)
	notesQCheckNoNoteUnder(t, out, "Provider or vendor (", "ips.csv: ", notesQIPNote)
	notesQCheckNoteUnder(t, out, "Findings (", "ports risky-port", notesQFindNote)
	notesQCheckNoteValueLine(t, out, "Findings (", "ports risky-port", notesQPortsNote)
	notesQCheckNoteValueLine(t, out, "Findings (", "web-posture missing-hsts", "web-posture "+notesQSite)
	notesQCheckNoteValueLine(t, out, "Findings (", "eol-software eol", "eol-software "+notesQSite)
	for _, s := range []string{"other.a.com", "Not in this view", "gadget", "doesn't know"} {
		if strings.Contains(out, s) {
			t.Errorf("the asset view's text shows %q, from a note on a value it doesn't list", s)
		}
	}
}

// notesQCheckNoteValueLine fails unless the item's line in the text has the line
// "note value: finding <value>" under it.
func notesQCheckNoteValueLine(t *testing.T, out, section, item, value string) {
	t.Helper()
	block := notesQBlock(t, out, section, item)
	if !slices.ContainsFunc(block, func(l string) bool { return strings.TrimSpace(l) == "note value: finding "+value }) {
		t.Errorf("the line holding %q has no \"note value: finding %s\" under it:\n%s", item, value, strings.Join(block, "\n"))
	}
}

// With no notes.md, every notes field of the asset view is an empty list, each finding still has
// its note value, and the call is no partial answer (B6, D3, D4).
func TestNotesQuery_AssetWithoutNotesFile(t *testing.T) {
	t.Parallel()
	h := newNotesQWorld(t)
	env := assetQJSON(t, h, "asset", "-e", notesQEng, notesQWWW)
	notesQCheckNotes(t, "data", env.Data)
	for _, k := range assetQKinds {
		for _, e := range assetQList(t, env.Data, k.field) {
			notesQCheckNotes(t, "an entry of "+k.field, e)
		}
	}
	notesQCheckNoteValue(t, "the ports finding", notesQFindingOf(t, assetQList(t, env.Data, assetQFieldFindings), "ports"), notesQPortsNote)
	if errs, _ := env.Meta["errors"].([]any); len(errs) != 0 {
		t.Errorf("meta.errors = %v, want none for a missing notes.md", env.Meta["errors"])
	}
	if !bytes.Contains(h.Stdout.Bytes(), []byte(`"notes":[]`)) {
		t.Errorf("the asset view's JSON has no empty notes list:\n%s", h.Stdout.String())
	}
	out := assetQText(t, h, "asset", "-e", notesQEng, notesQWWW)
	if strings.Contains(out, "note on ") {
		t.Errorf("the text shows a note with no notes.md:\n%s", out)
	}
	notesQCheckNoteValueLine(t, out, "Findings (", "ports risky-port", notesQPortsNote)
}

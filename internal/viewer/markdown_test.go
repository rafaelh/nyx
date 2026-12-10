package viewer

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// runIn is the run of lines that holds sub whole, and whether there is one.
func runIn(lines [][]codeRun, sub string) (codeRun, bool) {
	for _, l := range lines {
		for _, r := range l {
			if strings.Contains(r.text, sub) {
				return r, true
			}
		}
	}
	return codeRun{}, false
}

// Each part of a note's Markdown is drawn in its role, headings and strong text bold, and the
// runs keep the note's text, a line for each of its lines.
func TestMarkdown_ColoursEachPart(t *testing.T) {
	t.Parallel()
	note := strings.Join([]string{
		"# Admin panel",
		"## Found on staging",
		"- exposed at `/admin` with **no auth**",
		"1. try *default* creds",
		"> from the client's brief",
		"see [the docs](https://example.com/docs) and ~~old notes~~",
		"plain words",
	}, "\n")
	lines := markdown(note)
	if got := len(lines); got != 7 {
		t.Fatalf("%d lines, want 7: %+v", got, lines)
	}
	for i, want := range strings.Split(note, "\n") {
		if got := runsText(lines[i]); got != want {
			t.Errorf("line %d makes %q, want %q", i, got, want)
		}
	}
	for sub, want := range map[string]struct {
		role string
		bold bool
	}{
		"# Admin panel":            {roleMDHeading, true},
		"## Found on staging":      {roleMDHeading, true},
		"-":                        {roleMDMarker, false},
		"`/admin`":                 {roleMDCode, false},
		"**no auth**":              {roleMDStrong, true},
		"1.":                       {roleMDMarker, false},
		"*default*":                {roleMDEmph, false},
		"from the client's brief":  {roleMDEmph, false},
		"the docs":                 {roleMDLink, false},
		"https://example.com/docs": {roleMDURL, false},
		"~~old notes~~":            {roleMDDeleted, false},
		"plain words":              {"", false},
	} {
		r, ok := runIn(lines, sub)
		if !ok || r.role != want.role || r.bold != want.bold {
			t.Errorf("%q: run %+v (found %v), want role %q, bold %v", sub, r, ok, want.role, want.bold)
		}
	}
}

// A heading on a note's last line, which no line break ends, is still a heading.
func TestMarkdown_LastLineHeading(t *testing.T) {
	t.Parallel()
	runs := one(t, markdown("## Next steps"))
	if len(runs) != 1 || runs[0].text != "## Next steps" || runs[0].role != roleMDHeading {
		t.Errorf("runs = %+v, want the heading alone", runs)
	}
}

// A fenced block's code is coloured as its language is, and the fences as code; in a block with
// no language, or one chroma doesn't know, all of it is code. Within a block, nothing is taken for
// Markdown.
func TestMarkdown_FencedBlocks(t *testing.T) {
	t.Parallel()
	goBlock := markdown("```go\nfunc main() { return }\n```\n- after")
	for sub, want := range map[string]string{
		"```go": roleMDCode, "func": "code-keyword", "main": "code-name", "- after": "?",
	} {
		if r, ok := runIn(goBlock, sub); want != "?" && (!ok || r.role != want) {
			t.Errorf("go block %q: run %+v, want role %q", sub, r, want)
		}
	}
	if r, _ := runIn(goBlock[3:], "-"); r.role != roleMDMarker {
		t.Errorf("list after the block: %+v, want a marker", goBlock[3])
	}
	if got := runsText(goBlock[2]); got != "```" {
		t.Errorf("closing fence line = %q", got)
	}

	for _, note := range []string{"```\n- not a list *or emphasis*\n```", "```nosuchlanguage\n- not a list\n```"} {
		lines := markdown(note)
		for _, r := range lines[1] {
			if r.role != roleMDCode {
				t.Errorf("%q: block line run %+v, want code", note, r)
			}
		}
	}
}

// Markdown that is not well formed keeps its text.
func TestMarkdown_KeepsText(t *testing.T) {
	t.Parallel()
	for _, note := range []string{
		"", "\n", "**unclosed", "```go\nnever closed", "# \n\n\n", "<!-- note -->\ntext", "---\na: b\n---\nbody", "tab\there", "naïve 日本",
	} {
		var got []string
		for _, l := range markdown(note) {
			got = append(got, runsText(l))
		}
		if strings.Join(got, "\n") != note {
			t.Errorf("%q makes %q", note, got)
		}
	}
}

// boldStart is the escape sequence that starts bold text in role of group g at depth d.
func boldStart(d palette.Depth, g palette.Group, role string) string {
	p, _, _ := strings.Cut(d.BoldText(g, role, "\x00"), "\x00")
	return p
}

// The sidebar draws the note it opens with its Markdown highlighted, and highlights what is typed
// into it as it changes, with the note's text unchanged.
func TestMarkdown_TheSidebarHighlightsTheNote(t *testing.T) {
	t.Parallel()
	d := palette.TrueColor
	res := nbHosts([]string{"www.example.com"}, nmNote(notes.Hostname, "www.example.com", "# Plan\nrun `nmap`"))
	h := nbOpenLine(t, res, "www.example.com", 120, 20, atDepth(d))
	h.press("enter")
	h.typeText("- check **auth**")
	raw := strings.Join(h.rawBody(), "\n")
	for text, start := range map[string]string{
		"# Plan":   boldStart(d, palette.Viewer, roleMDHeading),
		"`nmap`":   roleStart(d, palette.Viewer, roleMDCode),
		"-":        roleStart(d, palette.Viewer, roleMDMarker),
		"**auth**": boldStart(d, palette.Viewer, roleMDStrong),
	} {
		if !strings.Contains(raw, start+text) {
			t.Errorf("the sidebar does not draw %q in its role:\n%q", text, raw)
		}
	}
	if got, want := h.m.bar.area.Text(), "# Plan\nrun `nmap`\n- check **auth**"; got != want {
		t.Errorf("text = %q, want %q", got, want)
	}
	screentest.MustHave(t, nbSide(h), "# Plan", "run `nmap`", "- check **auth**")
}

// A note's text under a row or a finding is highlighted as Markdown, and wraps with its colours
// kept; a finding's own detail is not Markdown, and is drawn plain.
func TestMarkdown_ANoteInADetailIsHighlighted(t *testing.T) {
	t.Parallel()
	text := "## Owner\nask `ops` before any **active** testing"
	item := detailItem{note: text, noteOn: notes.Value{Kind: notes.Hostname, Text: "a.example.com"}}
	lines := itemLines(item, 0, 7, 0, 24)
	var runs [][]codeRun
	for _, dl := range lines {
		if got := runsText(dl.runs); got != dl.text {
			t.Errorf("line %q is drawn as %q", dl.text, got)
		}
		runs = append(runs, dl.runs)
	}
	for sub, role := range map[string]string{"## Owner": roleMDHeading, "`ops`": roleMDCode, "**active**": roleMDStrong} {
		if r, ok := runIn(runs, sub); !ok || r.role != role {
			t.Errorf("%q: run %+v, want role %q in %+v", sub, r, role, runs)
		}
	}
	if len(lines) < 5 { // the top, the heading, the text wrapped and the bottom
		t.Errorf("the note did not wrap at 24 cells: %+v", lines)
	}

	plain := itemLines(detailItem{runs: []codeRun{{text: "HIGH exposed"}}, detail: "# not a heading"}, 0, 7, 2, 40)
	for _, r := range plain[1].runs {
		if r.role != "" {
			t.Errorf("a finding's detail has run %+v, want it plain", r)
		}
	}

	noted := noteLines(detailItem{note: "try `nmap -sV`", noteOn: notes.Value{Kind: notes.IP, Text: "192.0.2.1"}}, 0, 0, 40, 0)
	if len(noted) != 3 {
		t.Fatalf("a finding's note is %d lines, want a box of 3: %+v", len(noted), noted)
	}
	if r, ok := runIn([][]codeRun{noted[1].runs}, "`nmap -sV`"); !ok || r.role != roleMDCode {
		t.Errorf("a finding's note: %+v, want its code highlighted", noted[1].runs)
	}
	if noted[1].text != "│ try `nmap -sV` │" {
		t.Errorf("a finding's note line = %q", noted[1].text)
	}
}

// A note is drawn in a box like a snippet's, with the value it is about in the top border: its
// kind faint and its value plain. The box is as wide as its widest line or its title, and a
// title too wide for the room is cut with "…". With no room for a box, the value is a line above
// the text.
func TestMarkdown_ANoteIsBoxedUnderItsValue(t *testing.T) {
	t.Parallel()
	on := notes.Value{Kind: notes.Hostname, Text: "a.example.com"}
	text := func(dls []detailLine) []string {
		var out []string
		for _, dl := range dls {
			if got := runsText(dl.runs); got != dl.text {
				t.Errorf("line %q is drawn as %q", dl.text, got)
			}
			out = append(out, dl.text)
		}
		return out
	}

	got := text(noteLines(detailItem{note: "Owned by marketing.\n\nAsk first.", noteOn: on}, 0, 0, 80, 0))
	want := []string{
		"╭─ hostname a.example.com ─╮",
		"│ Owned by marketing.      │",
		"│                          │",
		"│ Ask first.               │",
		"╰──────────────────────────╯",
	}
	if !slices.Equal(got, want) {
		t.Errorf("box =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	top := noteLines(detailItem{note: "x", noteOn: on}, 0, 0, 80, 0)[0].runs
	if r, ok := runIn([][]codeRun{top}, "hostname"); !ok || r.role != screen.RoleFaint {
		t.Errorf("the kind is %+v, want it faint", r)
	}
	if r, ok := runIn([][]codeRun{top}, " a.example.com"); !ok || r.role != "" {
		t.Errorf("the value is %+v, want it plain", r)
	}

	want = []string{
		"╭─ hostname a.e… ─╮",
		"│ Owned by        │",
		"│ marketing.      │",
		"╰─────────────────╯",
	}
	if got := text(noteLines(detailItem{note: "Owned by marketing.", noteOn: on}, 0, 0, 19, 0)); !slices.Equal(got, want) {
		t.Errorf("narrow box =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	if got := text(noteLines(detailItem{note: "Ask.", noteOn: on}, 0, 0, boxFrame, 0)); len(got) < 2 ||
		strings.ContainsAny(strings.Join(got, ""), "│╭") || got[len(got)-1] != "Ask." {
		t.Errorf("with no room for a box = %q, want the value then the text, unboxed", got)
	}

	if got := text(noteLines(detailItem{note: "Ask."}, 0, 0, 80, 0)); len(got) != 3 || got[0] != "╭──────╮" {
		t.Errorf("a note on no value = %q, want a box with no title", got)
	}
}

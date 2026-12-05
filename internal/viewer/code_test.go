package viewer

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
)

// textOf is the text runs make up.
func textOf(runs []codeRun) string { return runsText(runs) }

// roleOf is the role of the run that holds sub, or "?" when no run holds it whole.
func roleOf(runs []codeRun, sub string) string {
	for _, r := range runs {
		if strings.Contains(r.text, sub) {
			return r.role
		}
	}
	return "?"
}

// A snippet is coloured as its file's language, and each match of the root, in any ASCII case,
// is a bold run of its own, whatever token it falls in.
func TestCode_HighlightsByLanguageAndMatch(t *testing.T) {
	t.Parallel()
	code := `"email": "mailto:support@Example.com", "n": 42`
	runs := highlight(code, "output/fed/a.json", "example.com")
	if got := textOf(runs); got != code {
		t.Fatalf("runs make %q, want %q", got, code)
	}
	for sub, want := range map[string]string{`"email"`: "code-string", `"mailto:support@`: "code-string", "Example.com": "code-match", "42": "code-number"} {
		if got := roleOf(runs, sub); got != want {
			t.Errorf("%s: role %q, want %q in %+v", sub, got, want, runs)
		}
	}
	for _, r := range runs {
		if r.bold != (r.role == "code-match") {
			t.Errorf("run %+v: bold %v, want bold only for the match", r, r.bold)
		}
	}

	html := highlight(`<a href="https://www.example.com/x">`, "conference/2006/hotels.html", "example.com")
	if roleOf(html, "a") != "code-name" || roleOf(html, "example.com") != "code-match" || roleOf(html, "https://www.") != "code-string" {
		t.Errorf("html runs = %+v", html)
	}
}

// A file whose language is not known is drawn plain but for its matches; the "…" of a cut end is
// faint and is no part of the code.
func TestCode_UnknownLanguageAndCutEnds(t *testing.T) {
	t.Parallel()
	runs := highlight("…see example.com and EXAMPLE.COM…", "notes/README", "example.com")
	want := []codeRun{
		{text: "…", role: "faint"}, {text: "see "}, {text: "example.com", role: "code-match", bold: true},
		{text: " and "}, {text: "EXAMPLE.COM", role: "code-match", bold: true}, {text: "…", role: "faint"},
	}
	if len(runs) != len(want) {
		t.Fatalf("runs = %+v\nwant %+v", runs, want)
	}
	for i := range want {
		if runs[i] != want[i] {
			t.Errorf("run %d = %+v, want %+v", i, runs[i], want[i])
		}
	}
	if got := highlight("plain", "", ""); len(got) != 1 || got[0] != (codeRun{text: "plain"}) {
		t.Errorf("no path, no match: %+v", got)
	}
}

// Code wraps where the width ends, keeping every character and each run's role, and a wide rune
// that does not fit starts the next line.
func TestCode_WrapKeepsEveryCharacter(t *testing.T) {
	t.Parallel()
	runs := []codeRun{{text: "ab  cd", role: "code-string"}, {text: "ef", role: "code-match", bold: true}, {text: "gh世"}}
	lines := wrapRuns(runs, 4)
	var got []string
	for _, l := range lines {
		got = append(got, textOf(l))
		if w := layout.Measure(textOf(l)); w > 4 {
			t.Errorf("line %q is %d cells wide, want at most 4", textOf(l), w)
		}
	}
	if strings.Join(got, "|") != "ab  |cdef|gh世" {
		t.Errorf("lines = %q", got)
	}
	got = nil
	for _, l := range wrapRuns([]codeRun{{text: "abc世"}}, 4) {
		got = append(got, textOf(l))
	}
	if strings.Join(got, "|") != "abc|世" {
		t.Errorf("lines = %q", got)
	}
	if lines[1][1] != (codeRun{text: "ef", role: "code-match", bold: true}) {
		t.Errorf("second line = %+v, want the match kept bold", lines[1])
	}
}

// codeMentions is code-mentions.csv with an archived repository's mention and a live one's.
func codeMentions() tabs {
	cols := dated("repository", "path", "url", "hostnames", "root", "archived", "snippet")
	return tabs{"Third parties": {csvFile("code-mentions.csv", cols,
		current("acme/old-site", "conference/hotels.html", "https://github.com/acme/old-site/blob/x/conference/hotels.html", "",
			"example.com", "true", `…housing <a href="https://www.example.com/regis">`),
		current("acme/live", "app.json", "https://github.com/acme/live/blob/x/app.json", "", "example.com", "false",
			`"email": "mailto:support@example.com"`),
	)}}
}

// The snippet and archived columns stay out of the table; an archived repository's heading says
// so, as GitHub's does, and a live one's does not.
func TestCode_ArchivedHeadingAndNoSnippetInTheTable(t *testing.T) {
	t.Parallel()
	h := open(t, build(codeMentions()), atSize(200, 30))
	h.toTab("Third parties")
	body := h.bodyText()
	if strings.Contains(body, "snippet") || strings.Contains(body, "mailto") || strings.Contains(body, "archived  ") {
		t.Errorf("the table shows a detail-only column:\n%s", body)
	}
	if l := h.body()[h.find("acme/old-site")]; !strings.Contains(l, "acme/old-site (archived)") {
		t.Errorf("archived heading = %q, want it tagged (archived)", l)
	}
	if l := h.body()[h.find("acme/live")]; strings.Contains(l, "archived") {
		t.Errorf("live heading = %q, want no tag", l)
	}
}

// Unfolding a mention shows its snippet, coloured as its file's language, with the root bold in
// code-match.
func TestCode_UnfoldedMentionShowsItsSnippet(t *testing.T) {
	t.Parallel()
	h := open(t, build(codeMentions()), atSize(200, 30), atDepth(palette.Color16))
	h.toTab("Third parties")
	grpSelect(t, h, "app.json")
	h.press("enter")
	at := h.find(`snippet: "email": "mailto:support@example.com"`)
	if at < 0 {
		t.Fatalf("no snippet line in\n%s", h.bodyText())
	}
	raw := h.rawBody()[at]
	match, _, _ := strings.Cut(palette.Color16.BoldText(palette.Viewer, "code-match", "\x00"), "\x00")
	if !strings.Contains(raw, match+"example.com") {
		t.Errorf("the match is not bold in code-match: %q", raw)
	}
	if !strings.Contains(raw, roleStart(palette.Color16, palette.Viewer, "code-string")) {
		t.Errorf("the snippet has no string colour: %q", raw)
	}
}

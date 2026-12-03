package docs_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// docPage is one page of the user guide, docs/<name>.
func docPage(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(fixture.RepoPath(t, "docs/"+name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// unitBreak ends a sentence, a paragraph, a list item or a table cell.
var unitBreak = regexp.MustCompile(`[.;:]\s|\n\s*\n|\n\s*[-*]\s|\|`)

// docUnit finds a sentence/list/table unit containing every normalised word, accepting spaced
// or hyphenated threat data.
func docUnit(text string, words ...string) string {
	for _, u := range unitBreak.Split(text, -1) {
		u = flatWords(u)
		alt := strings.ReplaceAll(u, "threat-data", "threat data")
		all := true
		for _, w := range words {
			if !strings.Contains(u, w) && !strings.Contains(alt, w) {
				all = false
				break
			}
		}
		if all {
			return u
		}
	}
	return ""
}

// relayCheck is one thing a section must say: a description for the failure, and a test of one
// normalised sentence, list item or table cell (see ghUnits).
type relayCheck struct {
	What  string
	Match func(unit string) bool
}

// relayWords matches a unit that holds every word, as unitHas does ("|" separates alternatives).
func relayWords(ws ...string) func(string) bool {
	return func(u string) bool { return unitHas(u, ws...) }
}

// checkUnits reports each check that no unit of the section meets.
func checkUnits(t *testing.T, name, section string, checks []relayCheck) {
	t.Helper()
	units := ghUnits(section)
	for _, c := range checks {
		if !slices.ContainsFunc(units, c.Match) {
			t.Errorf("the %s section has no sentence saying %s", name, c.What)
		}
	}
}

// docsText joins README and sorted guide pages, excluding the maintainer pages (todo and release
// preparation), while retaining page titles.
func docsText(t *testing.T) string {
	t.Helper()
	pages, err := filepath.Glob(fixture.RepoPath(t, "docs/*.md"))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, p := range append([]string{fixture.RepoPath(t, "README.md")}, pages...) {
		if base := filepath.Base(p); base == "todo.md" || base == "release-preparation.md" {
			continue
		}
		text, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(text)
		b.WriteString("\n")
	}
	return b.String()
}

// flatWords normalises case/whitespace for assertions spanning lines or sentence starts.
func flatWords(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }

// docsSection returns the named level-two section and full normalised documentation.
func docsSection(t *testing.T, heading string) (section, whole string) {
	t.Helper()
	whole = docsText(t)
	start := strings.Index(whole, heading)
	if start < 0 {
		t.Fatalf("the docs have no %q section", heading)
	}
	return strings.ToLower(whole[start : start+1+levelTwoEnd(whole[start+1:])]), whole
}

// levelTwoEnd is the length of rest up to its next level-one or level-two heading.
func levelTwoEnd(rest string) int {
	end := len(rest)
	for _, next := range []string{"\n## ", "\n# "} {
		if i := strings.Index(rest, next); i >= 0 && i < end {
			end = i
		}
	}
	return end
}

// ghWord matches gh as a word ("gh", "`gh`", "gh's"), not inside "high", "through" or GH_TOKEN.
var ghWord = regexp.MustCompile(`(^|[^a-z0-9_-])gh($|[^a-z0-9_-])`)

// ghMarker stands for the word gh in ghUnit's and ghUnits' word lists.
const ghMarker = "<gh>"

// unitHas reports whether a normalised unit holds every word. ghMarker is the word gh, and a word
// with "|" holds alternatives, any one of which will do.
func unitHas(u string, words ...string) bool {
	alt := strings.ReplaceAll(u, "-", " ")
	for _, w := range words {
		if w == ghMarker {
			if !ghWord.MatchString(u) {
				return false
			}
			continue
		}
		found := false
		for a := range strings.SplitSeq(w, "|") {
			if strings.Contains(u, a) || strings.Contains(alt, a) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// ghUnits splits text into the sentences, list items and table cells of docUnit, normalised.
func ghUnits(text string) []string {
	var units []string
	for _, u := range unitBreak.Split(strings.ToLower(text), -1) {
		units = append(units, flatWords(u))
	}
	return units
}

// The user guide and help say where DNS lookups go once dns.resolvers, dns.tcp_only and
// dns.local_resolver exist (B10, D13, D14, the docs half of B7), and no flag sets them (B8).

// dnsDocsSection is the level-two section of one page under heading (without "## "), lower-cased,
// up to the next level-one or level-two heading. It fails the test when the page has none.
func dnsDocsSection(t *testing.T, page, heading string) string {
	t.Helper()
	text := docPage(t, page)
	start := strings.Index(text, "\n## "+heading+"\n")
	if start < 0 {
		t.Fatalf("docs/%s has no %q section", page, "## "+heading)
	}
	rest := text[start+1:]
	return strings.ToLower(rest[:levelTwoEnd(rest)])
}

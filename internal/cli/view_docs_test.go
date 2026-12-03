package cli_test

import (
	"regexp"
	"strings"
	"testing"
)

// The output page describes nyx view in its own section: the command, each of its tabs and the
// keys that move, open, close and quit.
func TestViewDocs_DescribeTheViewer(t *testing.T) {
	t.Parallel()
	const heading = "## Viewing the results"
	page := docPage(t, "output.md")
	start := strings.Index(page, "\n"+heading+"\n")
	if start < 0 {
		t.Fatalf("docs/output.md has no %q section", heading)
	}
	section := page[start+1 : start+2+levelTwoEnd(page[start+2:])]
	if !strings.Contains(section, "nyx view") {
		t.Error("the section does not name nyx view")
	}
	for _, tab := range []string{"Scope", "Hosts", "Web", "Services", "Third parties", "Findings", "Changes", "Other"} {
		if !regexp.MustCompile(`\b` + tab + `\b`).MatchString(section) {
			t.Errorf("the section does not name the %s tab", tab)
		}
	}
	for _, key := range []string{"?", "enter", "esc", "q"} {
		// The key stands alone, so a question mark ending a sentence does not count for ?.
		if !regexp.MustCompile("(?i)(^|[\\s`'\"(/])" + regexp.QuoteMeta(key) + "($|[\\s`'\"),./])").MatchString(section) {
			t.Errorf("the section does not name the %s key", key)
		}
	}
}

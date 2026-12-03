package docs_test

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

// viewingSection is docs/output.md's section on nyx view, with its whitespace and case flattened.
func viewingSection(t *testing.T) string {
	t.Helper()
	const heading = "## Viewing the results"
	page := docPage(t, "output.md")
	start := strings.Index(page, "\n"+heading+"\n")
	if start < 0 {
		t.Fatalf("docs/output.md has no %q section", heading)
	}
	return flatWords(page[start+1 : start+2+levelTwoEnd(page[start+2:])])
}

// The section names the keys that find a thing, the filter, current-only, sort and re-read
// keys, each with what it does, and the rules of the filter and the sort.
func TestViewDocs_DescribeTheFindKeys(t *testing.T) {
	t.Parallel()
	section := viewingSection(t)
	for _, c := range []struct {
		key  string
		does *regexp.Regexp
	}{
		{"/", regexp.MustCompile(`filter`)},
		{"c", regexp.MustCompile(`current[- ]only|only (the )?(rows )?(that are )?current|current rows`)},
		{"s", regexp.MustCompile(`sort`)},
		{"r", regexp.MustCompile(`re-?reads?|reads? .{0,40}again`)},
	} {
		if !strings.Contains(section, "`"+c.key+"`") {
			t.Errorf("the section does not name the `%s` key", c.key)
		}
		if !c.does.MatchString(section) {
			t.Errorf("the section does not say what `%s` does (%s)", c.key, c.does)
		}
	}
	// The filter ignores case; the sort is ascending, then descending, and file order restores
	// the file's own order.
	for _, rule := range []string{`ignor\w* case|case-insensitive`, `ascending`, `descending`, `file order`} {
		if !regexp.MustCompile(rule).MatchString(section) {
			t.Errorf("the section does not give the rule that says %q", rule)
		}
	}
}

// The section no longer says the files are read only once, nor that q and ctrl+c always quit:
// r reads them again, and q typed into the filter is text.
func TestViewDocs_DropTheSupersededWording(t *testing.T) {
	t.Parallel()
	section := viewingSection(t)
	for _, old := range []string{"once, when it opens", "as they were then", "always quit"} {
		if strings.Contains(section, old) {
			t.Errorf("the section still says %q", old)
		}
	}
}

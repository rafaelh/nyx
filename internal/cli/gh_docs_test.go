package cli_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli"
)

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

// ghUnit is the first unit of text that holds every word (see unitHas), or "".
func ghUnit(text string, words ...string) string {
	for _, u := range ghUnits(text) {
		if unitHas(u, words...) {
			return u
		}
	}
	return ""
}

// readme is the README as written.
func readme(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The configuration page says that the github procedure falls back to gh's sign-in when
// keys.github is empty, lists PATH among the environment variables nyx reads, and notes that gh
// reads its own.
func TestGHDocs_ConfigurationDescribesFallback(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, "\n## Configuration\n")
	if ghUnit(section, "keys.github", ghMarker, "empty") == "" {
		t.Error("the Configuration section has no sentence saying that with keys.github empty the github procedure uses gh's sign-in")
	}
	if u := ghUnit(section, "`colorterm`"); u == "" {
		t.Error("the Configuration section no longer lists the environment variables nyx reads (no `COLORTERM`)")
	} else if !strings.Contains(u, "`path`") {
		t.Errorf("the Configuration section's list of the environment variables nyx reads lacks `PATH`: %s", u)
	}
	if ghUnit(section, ghMarker, "its own") == "" {
		t.Error("the Configuration section does not note that gh reads its own environment variables")
	}
}

// The GitHub code search section describes the gh fallback and what follows from it: the searches
// are made as the signed-in account and --skip github prevents that, GH_TOKEN and GITHUB_TOKEN can
// reach nyx through gh, gh's token shares the account's rate limit, only public repositories are
// recorded, and private matches count towards GitHub's 1,000-result ceiling.
func TestGHDocs_SourcesDescribeFallback(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, "\n## GitHub code search\n")
	for _, c := range []struct {
		words []string
		what  string
	}{
		{[]string{"keys.github", ghMarker, "empty"}, "that with keys.github empty the github procedure uses gh's sign-in"},
		{[]string{"--skip github", "account"}, "that the searches are made as the signed-in account and --skip github prevents that"},
		{[]string{"gh_token", "github_token"}, "that GH_TOKEN or GITHUB_TOKEN can reach nyx through gh"},
		{[]string{ghMarker, "rate limit", "shar"}, "that gh's token shares the account's code-search rate limit with other use"},
		{[]string{"only", "public repositor"}, "that only public repositories are recorded"},
		{[]string{"private", "1,000"}, "that private matches count towards GitHub's 1,000-result ceiling and can hide public ones"},
	} {
		if ghUnit(section, c.words...) == "" {
			t.Errorf("the GitHub code search section has no sentence saying %s (one sentence holding %q)", c.what, c.words)
		}
	}
}

// The passive boundary says that nyx runs one local program, gh, only to read the token it holds,
// and the sentence about the os/exec test names that exception.
func TestGHDocs_PassiveBoundaryNamesGH(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, "\n## Passive boundary\n")
	if ghUnit(section, ghMarker, "program", "token") == "" {
		t.Error("the Passive boundary section has no sentence saying that nyx runs one local program, gh, only to read the token it holds")
	}
	for _, u := range ghUnits(section) {
		if strings.Contains(u, "os/exec") && !unitHas(u, ghMarker) {
			t.Errorf("the Passive boundary section says nyx runs no program without naming gh: %s", u)
		}
	}
}

// Wherever the docs say that github needs keys.github, that no key comes from the environment or
// anywhere but the file, or that nyx needs no other tool, the same sentence describes the gh
// fallback, and the README mentions it.
func TestGHDocs_ClaimsNameGH(t *testing.T) {
	t.Parallel()
	for _, u := range ghUnits(docsText(t)) {
		for _, claim := range []string{"needs `keys.github`", "no setting or key"} {
			if strings.Contains(u, claim) && !unitHas(u, ghMarker) {
				t.Errorf("the docs say %q without the gh fallback: %s", claim, u)
			}
		}
	}
	text := readme(t)
	for _, u := range ghUnits(text) {
		if strings.Contains(u, "external tool") && !unitHas(u, ghMarker) {
			t.Errorf("the README says nyx needs no external tools without the gh fallback: %s", u)
		}
	}
	if !ghWord.MatchString(strings.ToLower(text)) {
		t.Error("the README does not mention the gh fallback")
	}
}

// The Output files section says that code-mentions.csv lists public repositories only, that an
// engagement recorded before the public-only check keeps its earlier code-search rows until
// --redo github, and that after the redo the .nyx database still holds the earlier records, so the
// output files are what to share.
func TestGHDocs_OutputFilesDescribeEarlierRows(t *testing.T) {
	t.Parallel()
	if row := strings.ToLower(tableRow(docPage(t, "output.md"), "`code-mentions.csv`")); !strings.Contains(row, "public") {
		t.Errorf("docs/output.md's row for code-mentions.csv does not say the repositories are public: %s", row)
	}
	section, _ := docsSection(t, "\n## Output files\n")
	for _, c := range []struct {
		words []string
		what  string
	}{
		{[]string{"--redo github", "until"}, "that an engagement recorded earlier keeps its earlier code-search rows until --redo github"},
		{[]string{".nyx", "redo"}, "that after the redo the engagement's .nyx database still holds the earlier records"},
		{[]string{".nyx", "share"}, "to share the output files, not the .nyx directory"},
	} {
		if ghUnit(section, c.words...) == "" {
			t.Errorf("the Output files section has no sentence saying %s (one sentence holding %q)", c.what, c.words)
		}
	}
}

// Exporting an engagement gives the export's rules for code mentions (D22) and the two
// consequences of the public-only check (D13): a code mention recorded before it is exported only
// while current and not found again, one found again keeps the earliest first_seen, --kind
// code_mention selects every code mention, the first redo drops a gone public match without a gone
// change, and a public repository that turns private stays as not current.
func TestGHDocs_ExportDescribesCodeMentions(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, "\n## Exporting an engagement\n")
	for _, c := range []struct {
		words []string
		what  string
	}{
		{[]string{"code_mention", "current"}, "that a code_mention recorded before the public-only check is exported only while current and not found again"},
		{[]string{"first_seen", "earliest"}, "that a code mention found again keeps the earliest first_seen"},
		{[]string{"--kind code_mention"}, "that --kind code_mention selects every code mention"},
		{[]string{"gone", "redo"}, "that the first --redo github drops, with no gone change, a public match recorded earlier whose repository has since gone"},
		{[]string{"private", "current"}, "that a repository recorded as public that later turns private stays as no longer current"},
	} {
		if ghUnit(section, c.words...) == "" {
			t.Errorf("the Exporting an engagement section has no sentence saying %s (one sentence holding %q)", c.what, c.words)
		}
	}
}

// nyx help procedures describes the gh fallback.
func TestGHDocs_ProceduresTopicNamesGH(t *testing.T) {
	t.Parallel()
	h := newHarness(t, cli.DefaultDeps().Procedures...)
	if code := h.execRoot("help", "procedures"); code != 0 {
		t.Fatalf("help procedures: exit %d", code)
	}
	if out := h.stdout.String(); !ghWord.MatchString(strings.ToLower(out)) {
		t.Errorf("nyx help procedures does not describe the gh fallback (no word gh in its %d bytes)", len(out))
	}
}

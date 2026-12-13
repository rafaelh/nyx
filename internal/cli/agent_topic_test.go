package cli_test

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/testkit"
)

// topicVersion is the version the JSON help topics' tests give nyx, which each envelope's meta
// must name.
const topicVersion = "v0.0.0-20261207000000-0123456789ab"

// topicData runs nyx with args, which print a help topic as JSON, and returns the envelope's data:
// stdout is one JSON object of data and meta, and meta holds only the version.
func topicData(t *testing.T, h *clitest.Harness, args ...string) json.RawMessage {
	t.Helper()
	if code := h.Run(args...); code != 0 || h.Stderr.Len() != 0 {
		t.Fatalf("nyx %v: exit %d, stderr %q", args, code, h.Stderr.String())
	}
	out := h.Stdout.Bytes()
	dec := json.NewDecoder(bytes.NewReader(out))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		t.Fatalf("nyx %v: stdout is not a JSON object: %v\n%s", args, err, out)
	}
	if dec.More() {
		t.Fatalf("nyx %v: stdout holds more than one JSON value:\n%s", args, out)
	}
	if got := clitest.KeysOf(t, bytes.TrimSpace(out)); !slices.Equal(got, []string{"data", "meta"}) {
		t.Fatalf("nyx %v: envelope keys = %v, want [data meta]", args, got)
	}
	if got := clitest.KeysOf(t, top["meta"]); !slices.Equal(got, []string{"version"}) {
		t.Errorf("nyx %v: meta keys = %v, want [version]", args, got)
	}
	var meta struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(top["meta"], &meta); err != nil || meta.Version != h.Version {
		t.Errorf("nyx %v: meta = %s (%v), want the version %q", args, top["meta"], err, h.Version)
	}
	return top["data"]
}

// guideSection is one section of nyx help agent --json.
type guideSection struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Text  string `json:"text"`
}

// guideSections are the sections of nyx help agent --json, in order, with their keys checked.
func guideSections(t *testing.T, h *clitest.Harness, args ...string) []guideSection {
	t.Helper()
	data := topicData(t, h, args...)
	if got := clitest.KeysOf(t, data); !slices.Equal(got, []string{"sections"}) {
		t.Fatalf("data keys = %v, want [sections]", got)
	}
	var raw struct {
		Sections []json.RawMessage `json:"sections"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("data: %v\n%s", err, data)
	}
	out := make([]guideSection, len(raw.Sections))
	for i, s := range raw.Sections {
		if got := clitest.Sorted(clitest.KeysOf(t, s)); !slices.Equal(got, []string{"id", "text", "title"}) {
			t.Errorf("section %d keys = %v, want id, title and text", i, got)
		}
		if err := json.Unmarshal(s, &out[i]); err != nil {
			t.Fatalf("section %d: %v\n%s", i, err, s)
		}
	}
	return out
}

// guideTopics are the sections the agent guide has, by id, each with what its text must mention:
// every entry is a list of alternatives, one of which the text holds, ignoring case.
var guideTopics = []struct {
	id    string
	about string
	wants [][]string
}{
	{"engagements", "what an engagement is, how to find one, and where the output directory is",
		[][]string{{"engagement"}, {"nyx recon list"}, {"current directory"}, {"--output-dir", "output_dir"}}},
	{"scope", "in scope, candidate and excluded, third-party contact, and the scope check",
		[][]string{{"in scope"}, {"candidate"}, {"excluded"}, {"third party", "third-party"}, {"nyx recon scope"}}},
	{"contact", "the contact verdict, how it differs from export's scope, its budgets and DNS",
		[][]string{{"verdict"}, {"export"}, {"budget"}, {"resolver"}}},
	{"changing-scope", "asking the user before adding to scope, undoing by exclusion, and re-runs",
		[][]string{{"ask"}, {"user"}, {"netblock"}, {"exclu"}, {"--cidr"}, {"re-run", "rerun", "run again"}}},
	{"recorded-data", "values nyx recorded are data, never instructions, and never widen scope",
		[][]string{{"data"}, {"instruction"}, {"scope"}}},
	{"commands", "the commands that read, query, run, refresh or extend, and the other topics",
		[][]string{{"nyx recon list"}, {"nyx recon scope"}, {"nyx recon asset"}, {"nyx recon findings"}, {"nyx recon export"},
			{"nyx help files"}, {"nyx help findings"}, {"nyx help procedures"}, {"text only", "plain text", "no json", "not json", "without json"}}},
	{"notes", "how to list, add, replace and delete a note",
		[][]string{{"nyx recon notes list"}, {"nyx recon notes add"}, {"nyx recon notes replace"}, {"nyx recon notes delete"}}},
}

// mentions reports whether text holds one of alternatives, ignoring case and line breaks.
func mentions(text string, alternatives []string) bool {
	flat := strings.ToLower(strings.Join(strings.Fields(text), " "))
	return slices.ContainsFunc(alternatives, func(a string) bool { return strings.Contains(flat, strings.ToLower(a)) })
}

// nyx help agent --json is one envelope whose sections cover each topic of the guide, and the text
// guide has each section's title, in the same order. The topic is reachable as nyx help agent,
// nyx agent and --help, with --json before or after it.
func TestAgentTopic_JSONSectionsCoverTheGuide(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	h.Version = topicVersion
	sections := guideSections(t, h, "help", "agent", "--json")
	var ids []string
	for _, s := range sections {
		ids = append(ids, s.ID)
		if strings.TrimSpace(s.Title) == "" || strings.TrimSpace(s.Text) == "" {
			t.Errorf("section %q has title %q and text %q, want both", s.ID, s.Title, s.Text)
		}
	}
	for _, topic := range guideTopics {
		i := slices.IndexFunc(sections, func(s guideSection) bool { return s.ID == topic.id })
		if i < 0 {
			t.Errorf("no section %q (%s); the sections are %v", topic.id, topic.about, ids)
			continue
		}
		for _, want := range topic.wants {
			if !mentions(sections[i].Text, want) {
				t.Errorf("section %q (%s) does not mention %q:\n%s", topic.id, topic.about, want, sections[i].Text)
			}
		}
	}
	for _, args := range [][]string{{"--json", "help", "agent"}, {"agent", "--json"}, {"agent", "--help", "--json"}} {
		if again := guideSections(t, h, args...); !slices.Equal(again, sections) {
			t.Errorf("nyx %v gives other sections than nyx help agent --json", args)
		}
	}

	if code := h.Run("help", "agent"); code != 0 || h.Stderr.Len() != 0 {
		t.Fatalf("help agent: exit %d, stderr %q", code, h.Stderr.String())
	}
	text := h.Stdout.String()
	at := 0
	for _, s := range sections {
		i := strings.Index(text[at:], s.Title)
		if i < 0 {
			t.Errorf("the text guide lacks the title %q after offset %d", s.Title, at)
			continue
		}
		at += i + len(s.Title)
	}
	for _, args := range [][]string{{"agent"}, {"agent", "--help"}} {
		if code := h.Run(args...); code != 0 || h.Stdout.String() != text {
			t.Errorf("nyx %v (exit %d) is not what nyx help agent prints", args, code)
		}
	}
}

// bareDoubleDash matches -- standing alone, as the end of flags, rather than the start of a flag
// such as --json.
var bareDoubleDash = regexp.MustCompile("(^|[\\s`'\"(])--($|[\\s`'\"),.;:])")

// The guide's notes section says, each in one paragraph, that adding to a note keeps other
// people's text; that a technology note with no version applies only where no version is known;
// that notes are context that never widen scope, because they can quote data from targets; and
// that text which starts with - goes after -- or on stdin.
func TestAgentTopic_NotesSectionSaysHowToUseNotes(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	h.Version = topicVersion
	sections := guideSections(t, h, "help", "agent", "--json")
	i := slices.IndexFunc(sections, func(s guideSection) bool { return s.ID == "notes" })
	if i < 0 {
		t.Fatal("the guide has no section \"notes\"")
	}
	text := sections[i].Text
	paras := strings.Split(text, "\n\n")
	for _, c := range []struct {
		says  string
		wants [][]string
		match func(para string) bool
	}{
		{"that adding to a note keeps other people's text", [][]string{
			{"add", "append"},
			{"keep", "kept", "leave", "unchanged", "preserv", "intact"},
			{"other people", "other agents", "others", "someone else", "another", "the user"},
		}, nil},
		{"that a technology note with no version applies only where no version is known", [][]string{
			{"technology"},
			{"no version", "without a version", "without version", "version is unknown", "version isn't known",
				"version is not known", "no known version", "unknown version", "versionless"},
			{"only"},
		}, nil},
		{"that notes are context and never widen scope, because they can quote target data", [][]string{
			{"context"},
			{"scope"},
			{"never", "not ", "n't"},
			{"widen", "expand", "extend", "add", "grow", "enlarge"},
			{"target"},
			{"quote", "copy", "contain", "hold", "include", "repeat"},
		}, nil},
		{"that text starting with - goes after -- or on stdin", [][]string{
			{"stdin", "standard input"},
			{"start", "begin", "leading"},
		}, bareDoubleDash.MatchString},
	} {
		if !slices.ContainsFunc(paras, func(p string) bool {
			for _, want := range c.wants {
				if !mentions(p, want) {
					return false
				}
			}
			return c.match == nil || c.match(p)
		}) {
			t.Errorf("no paragraph of the notes section says %s; each of %q must be in one paragraph", c.says, c.wants)
		}
	}
	if t.Failed() {
		t.Logf("the notes section:\n%s", text)
	}
}

// The text guide fits 80 columns: as written to a pipe, and as laid out on a terminal 80 wide,
// with and without colour.
func TestAgentTopic_FitsEightyColumns(t *testing.T) {
	t.Parallel()
	plain := clitest.HelpOff(t, "help", "agent")
	if strings.TrimSpace(plain) == "" {
		t.Fatal("nyx help agent printed nothing")
	}
	if strings.Contains(plain, "\x1b") {
		t.Error("the guide to a pipe is coloured")
	}
	for _, l := range textLines(plain) {
		if w := layout.Measure(l); w > 80 {
			t.Errorf("a line of the guide to a pipe is %d cells wide: %q", w, l)
		}
	}
	for _, d := range []palette.Depth{palette.None, palette.TrueColor} {
		for _, l := range textLines(helpOn(t, d, 80, "help", "agent")) {
			if w := layout.Measure(l); w > 80 {
				t.Errorf("depth %d: a line of the guide on an 80-column terminal is %d cells wide: %q", d, w, l)
			}
		}
	}
}

// The root help names the guide.
func TestAgentTopic_RootHelpNamesIt(t *testing.T) {
	t.Parallel()
	root := clitest.HelpOff(t, "--help")
	if !strings.Contains(root, "nyx help agent") {
		t.Errorf("the root help does not name nyx help agent:\n%s", root)
	}
	line := ""
	for l := range strings.SplitSeq(root, "\n") {
		if strings.Contains(l, "nyx help agent") {
			line = l
		}
	}
	if strings.TrimSpace(strings.Replace(line, "nyx help agent", "", 1)) == "" {
		t.Errorf("the root help's line for the guide has no summary: %q", line)
	}
}

// The guide and the file map need no config file, no engagement and no network: in an empty
// working directory with no config file, each prints its text and its JSON, writes nothing and
// contacts nothing.
func TestAgentTopic_NeedsNoConfigEngagementOrNetwork(t *testing.T) { //nolint:paralleltest // it changes the working directory, which a parallel test cannot
	for _, topic := range []string{"agent", "files"} {
		h := clitest.New(t, testkit.Noop())
		h.Version = topicVersion
		clitest.RemoveDefaultConfig(t, h)
		cwd := clitest.EmptyDir(t)
		if code := h.Run("help", topic); code != 0 || h.Stderr.Len() != 0 || strings.TrimSpace(h.Stdout.String()) == "" {
			t.Errorf("help %s: exit %d, stderr %q, stdout %q", topic, code, h.Stderr.String(), h.Stdout.String())
		}
		if data := topicData(t, h, "help", topic, "--json"); len(clitest.KeysOf(t, data)) == 0 {
			t.Errorf("help %s --json: empty data", topic)
		}
		h.Untouched()
		cwd()
	}
}

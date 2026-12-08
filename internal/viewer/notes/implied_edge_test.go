package notes_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// A URL with no host, a URL whose host is neither a hostname nor an IP, and an IP:port that
// doesn't parse imply nothing.
func TestImplied_NoHost(t *testing.T) {
	t.Parallel()
	for _, val := range []notes.Value{
		{Kind: notes.URL, Text: "/just/a/path"},
		{Kind: notes.URL, Text: "https://AS64500/x"},
		{Kind: notes.URL, Text: "https://localhost/x"},
		{Kind: notes.IPPort, Text: "192.0.2.10"},
		{Kind: notes.IPPort, Text: "not an ip:port"},
	} {
		if got, ok := val.Implied(); ok {
			t.Errorf("%s %q implies %s %q, want nothing", val.Kind, val.Text, got.Kind, got.Text)
		}
	}
}

// An entry of unknown kind is never a problem, so it never blocks a save: one whose changed: line
// isn't a time, like one with no changed: line, is returned with no time.
func TestParse_UnknownEntryWithABadChangedLine(t *testing.T) {
	t.Parallel()
	f := notes.Parse([]byte(strings.Join([]string{
		"## widget one", // 1
		"changed: yesterday",
		"",
		"## widget two", // 4
		"",
		"text",
		"",
	}, "\n")))
	if len(f.Problems) != 0 {
		t.Errorf("Problems = %v, want none", f.Problems)
	}
	if len(f.Unknown) != 2 || f.Unknown[0].Heading != "widget one" || f.Unknown[1].Heading != "widget two" ||
		!f.Unknown[0].Changed.IsZero() || !f.Unknown[1].Changed.IsZero() {
		t.Errorf("Unknown = %+v, want widget one and widget two, both with no time", f.Unknown)
	}
}

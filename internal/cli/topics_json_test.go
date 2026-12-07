package cli_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli"
	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/testkit"
)

// A JSON topic refuses --quiet with --debug as every command does, with the usage error and
// nothing on stdout, instead of printing the topic.
func TestJSONTopics_RefuseQuietWithDebug(t *testing.T) {
	t.Parallel()
	for _, topic := range []string{"agent", "files"} {
		h := clitest.New(t, testkit.Noop())
		f := h.Failed(h.Run("--json", "--quiet", "--debug", "help", topic), 2, true)
		if f.Code != "INVALID_INPUT" || h.Stdout.Len() != 0 {
			t.Errorf("help %s: failure %+v, stdout %q, want the usage error and no output", topic, f, h.Stdout.String())
		}
	}
}

// In the file map's JSON every CSV's columns end with the three run columns, each described, and a
// text file has an empty list of columns rather than null.
func TestFilesTopic_JSONEndsEachCSVWithTheRunColumns(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	h.Version = topicVersion
	m := readFileMap(t, h)
	for _, f := range m.Files {
		if f.Format == "txt" {
			if f.Columns == nil || len(f.Columns) != 0 {
				t.Errorf("%s is a text file, but its columns are %v, want an empty list", f.Name, f.Columns)
			}
			continue
		}
		n := len(f.Columns) - len(schema.RunColumns)
		if n < 1 {
			t.Errorf("%s has %d columns", f.Name, len(f.Columns))
			continue
		}
		for i, name := range schema.RunColumns {
			if c := f.Columns[n+i]; c.Name != name || c.Doc != schema.RunColumnDoc(name) {
				t.Errorf("%s column %d = %q (%q), want the run column %s", f.Name, n+i, c.Name, c.Doc, name)
			}
		}
	}
}

// The text file map describes the run columns once, and says current separates what nyx observes
// now from history; a list column shows its separator, and a join member shares one line of how
// with the members that make their key the same way.
func TestFilesTopic_TextDescribesTheRunColumnsAndGroupsMembersByHow(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if code := h.Run("help", "files"); code != 0 {
		t.Fatalf("help files: exit %d", code)
	}
	text := h.Stdout.String()
	_, runs, ok := strings.Cut(text, "Columns every CSV ends with:\n")
	if !ok {
		t.Fatalf("no heading for the run columns:\n%s", text)
	}
	runs, _, _ = strings.Cut(runs, "\n\n")
	for _, name := range schema.RunColumns {
		if !strings.Contains(runs, name) || !strings.Contains(runs, schema.RunColumnDoc(name)) {
			t.Errorf("the run columns' section lacks %s and its description:\n%s", name, runs)
		}
	}
	if strings.Count(text, schema.RunColumnDoc("first_seen")) != 1 {
		t.Errorf("the description of first_seen is not given once")
	}
	for _, j := range schema.Joins() {
		hows := map[string]int{}
		for _, m := range j.Members {
			hows[m.How]++
		}
		for how, n := range hows {
			if got := strings.Count(strings.Join(strings.Fields(text), " "), strings.ToUpper(how[:1])+how[1:]+":"); got != 1 {
				t.Errorf("%s: how %q (%d members) is given %d times, want once", j.Key, how, n, got)
			}
		}
	}
	if lines := strings.Split(text, "\n"); !slices.ContainsFunc(lines, func(l string) bool {
		return strings.Contains(l, "hostnames") && strings.Contains(l, `separated by ";"`)
	}) {
		t.Error("no line shows the separator of a list column")
	}
}

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// A JSON topic that cannot write its envelope fails, whichever way it is reached, rather than
// exiting 0 with nothing written.
func TestJSONTopics_FailWhenTheWriteFails(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"help", "agent", "--json"}, {"agent", "--json"}, {"help", "files", "--json"}, {"files", "--json"}} {
		var stderr bytes.Buffer
		if code := cli.Execute(context.Background(), args, cli.Deps{Stdout: failingWriter{}, Stderr: &stderr}); code == 0 {
			t.Errorf("nyx %v with a failing stdout: exit 0, want a failure", args)
		}
	}
}

package cli_test

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// The help topics for agents, the recon query commands and the notes verbs are completed: help
// names the topics and the subcommands, recon names notes and notes its four verbs, a topic, a
// query command and a notes verb take no file name, their output directory is completed as a
// directory, --min-severity offers the three severities, and the category and type filters offer
// the categories and types.
func TestCompletion_OffersTheTopicsAndTheQueryCommands(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.HelpProcedures()...)
	for _, c := range []struct {
		args      []string
		want      []string
		directive string
	}{
		{[]string{"help", ""}, []string{"agent", "files"}, ":4"},
		{[]string{"agent", ""}, nil, ":4"},
		{[]string{"files", ""}, nil, ":4"},
		{[]string{"recon", ""}, []string{"list", "scope", "asset", "findings", "export", "notes"}, ":4"},
		{[]string{"recon", "notes", ""}, []string{"list", "add", "replace", "delete"}, ":4"},
		{[]string{"recon", "notes", "list", "-e", "acme", ""}, nil, ":4"},
		{[]string{"recon", "notes", "add", "-e", "acme", ""}, nil, ":4"},
		{[]string{"recon", "notes", "replace", "-e", "acme", ""}, nil, ":4"},
		{[]string{"recon", "notes", "delete", "-e", "acme", ""}, nil, ":4"},
		{[]string{"recon", "notes", "list", "--output-dir", ""}, nil, ":16"},
		{[]string{"recon", "notes", "add", "--output-dir", ""}, nil, ":16"},
		{[]string{"recon", "notes", "replace", "--output-dir", ""}, nil, ":16"},
		{[]string{"recon", "notes", "delete", "--output-dir", ""}, nil, ":16"},
		{[]string{"recon", "scope", "-e", "acme", ""}, nil, ":4"},
		{[]string{"recon", "asset", "-e", "acme", ""}, nil, ":4"},
		{[]string{"recon", "list", "--output-dir", ""}, nil, ":16"},
		{[]string{"recon", "findings", "--min-severity", ""}, []string{"low", "medium", "high"}, ":4"},
		{[]string{"recon", "findings", "--category", ""}, []string{"email", "origin-exposure"}, ":4"},
		{[]string{"recon", "findings", "--exclude-category", ""}, []string{"ports"}, ":4"},
		{[]string{"recon", "findings", "--type", ""}, []string{"dmarc-missing", "risky-port"}, ":4"},
		{[]string{"recon", "findings", "--exclude-type", ""}, []string{"possible"}, ":4"},
	} {
		got, directive := clitest.Completions(t, h, c.args...)
		for _, w := range c.want {
			if !slices.Contains(got, w) {
				t.Errorf("%q: %q is not offered: %q", c.args, w, got)
			}
		}
		if directive != c.directive {
			t.Errorf("%q: directive %s, want %s", c.args, directive, c.directive)
		}
		if h.Stderr.Len() != 0 {
			t.Errorf("%q: stderr %q", c.args, h.Stderr.String())
		}
	}
	h.Untouched()
}

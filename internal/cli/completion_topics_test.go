package cli_test

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// The help topics for agents and the recon query commands are completed: help names the topics
// and the subcommands, a topic and a query command take no file name, a query command's output
// directory is completed as a directory, and --min-severity offers the three severities.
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
		{[]string{"recon", ""}, []string{"list", "scope", "asset", "findings", "export"}, ":4"},
		{[]string{"recon", "scope", "-e", "acme", ""}, nil, ":4"},
		{[]string{"recon", "asset", "-e", "acme", ""}, nil, ":4"},
		{[]string{"recon", "list", "--output-dir", ""}, nil, ":16"},
		{[]string{"recon", "findings", "--min-severity", ""}, []string{"low", "medium", "high"}, ":4"},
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

package cli_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
)

// nyx completion prints the script for bash or zsh on stdout, without a terminal's margin and
// whatever the output mode, and writes and contacts nothing.
func TestCompletion_PrintsTheScript(t *testing.T) {
	t.Parallel()
	for shell, head := range map[string]string{"bash": "# bash completion V2 for nyx", "zsh": "#compdef nyx"} {
		for _, extra := range [][]string{nil, {"--json"}, {"-q"}} {
			h := clitest.New(t, testkit.Noop())
			h.StdoutTTY = true
			args := append([]string{"completion", shell}, extra...)
			if code := h.Run(args...); code != 0 || h.Stderr.Len() != 0 {
				t.Fatalf("nyx %v: exit %d, stderr %q", args, code, h.Stderr.String())
			}
			if !strings.HasPrefix(h.Stdout.String(), head) {
				t.Errorf("nyx %v does not start with %q:\n%.200s", args, head, h.Stdout.String())
			}
			if !strings.Contains(h.Stdout.String(), "__complete") {
				t.Errorf("nyx %v: the script does not ask nyx for completions", args)
			}
			h.Untouched()
		}
	}
}

// Anything but one supported shell is a usage error that names the shells.
func TestCompletion_NeedsOneSupportedShell(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{}, {"fish"}, {"powershell"}, {"bash", "zsh"}} {
		for _, jsonMode := range []bool{false, true} {
			h := clitest.New(t, testkit.Noop())
			call := append([]string{"completion"}, args...)
			if jsonMode {
				call = append(call, "--json")
			}
			f := h.Failed(h.Run(call...), 2, jsonMode)
			if f.Code != "INVALID_INPUT" || f.Hint != "nyx completion --help" || !strings.Contains(f.Message, "bash") || !strings.Contains(f.Message, "zsh") {
				t.Errorf("nyx %v: %+v", call, f)
			}
			if jsonMode && len(args) > 0 {
				if got := f.InputOf("argument"); !slices.Equal(got, args) {
					t.Errorf("nyx %v: input %v", call, f.Input)
				}
			}
			h.Untouched()
		}
	}
}

// A completion request is answered by Cobra, not refused as an unknown command, and offers the
// commands, the shared flags and every value a flag takes from a fixed list.
func TestCompletion_OffersCommandsFlagsAndValues(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.HelpProcedures()...)
	for _, c := range []struct {
		args          []string
		want, without []string
		directive     string
	}{
		{[]string{""}, []string{"recon", "cve", "ip", "setup", "view", "completion", "help"}, []string{"__complete"}, ":4"},
		{[]string{"recon", ""}, []string{"export"}, nil, ":4"},
		{[]string{"recon", "--"}, []string{"--json", "--quiet", "--redo", "--skip", "--passive"}, []string{"--palette"}, ":4"},
		{[]string{"recon", "--redo", ""}, []string{"crtsh", "resolve", "ports"}, nil, ":4"},
		// --skip leaves out the procedures it refuses, and offers none.
		{[]string{"recon", "--skip", ""}, []string{"crtsh", "ports", "none"}, []string{"resolve", "wildcard", "providerranges"}, ":4"},
		{[]string{"recon", "--output-dir", ""}, nil, nil, ":16"},
		{[]string{"recon", "export", "--kind", ""}, []string{"finding", "hostname", "input", "exclusion"}, nil, ":4"},
		// A comma-separated list continues after what is typed, without what it already has.
		{[]string{"cve", "--fields", ""}, []string{"id", "cvss_score", "all"}, nil, ":6"},
		{[]string{"cve", "--fields", "id,cvss_s"}, []string{"id,cvss_score"}, []string{"id,id"}, ":6"},
		// ip's active-only fields come with --active.
		{[]string{"ip", "--fields", ""}, []string{"asn", "all"}, []string{"tls", "web"}, ":6"},
		{[]string{"ip", "--active", "--fields", ""}, []string{"asn", "tls", "web"}, nil, ":6"},
		{[]string{"help", ""}, []string{"recon", "findings", "procedures", "completion"}, []string{"help", "stages"}, ":4"},
		{[]string{"help", "recon", ""}, []string{"export", "notes"}, nil, ":4"},
		{[]string{"help", "recon", "notes", ""}, []string{"list", "add", "replace", "delete"}, nil, ":4"},
		{[]string{"completion", ""}, []string{"bash", "zsh"}, []string{"fish", "powershell"}, ":4"},
		// Nothing follows the one shell, and a help topic takes no argument: no file names.
		{[]string{"completion", "bash", ""}, nil, []string{"bash", "zsh"}, ":4"},
		{[]string{"procedures", ""}, nil, nil, ":4"},
		{[]string{"findings", ""}, nil, nil, ":4"},
	} {
		got, directive := clitest.Completions(t, h, c.args...)
		for _, w := range c.want {
			if !slices.ContainsFunc(got, func(g string) bool { return g == w || strings.HasPrefix(w, "--") && strings.HasPrefix(g, w) }) {
				t.Errorf("%q: %q is not offered: %q", c.args, w, got)
			}
		}
		for _, w := range c.without {
			if slices.Contains(got, w) {
				t.Errorf("%q: %q is offered: %q", c.args, w, got)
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

// The root help leaves completion out: setup's help points to it, and it has its own.
func TestCompletion_OnlySetupsHelpPointsToIt(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	help := func(args ...string) string {
		t.Helper()
		if code := h.Run(args...); code != 0 {
			t.Fatalf("nyx %v: exit %d, stderr %q", args, code, h.Stderr.String())
		}
		return h.Stdout.String()
	}
	if root := help("--help"); strings.Contains(root, "completion") {
		t.Errorf("the root help mentions completion:\n%s", root)
	}
	if setup := help("setup", "--help"); !strings.Contains(setup, "source <(nyx completion zsh)") || !strings.Contains(setup, "nyx completion --help") {
		t.Errorf("setup's help does not say how to turn on completion:\n%s", setup)
	}
	if own := help("help", "completion"); !strings.HasPrefix(own, "Examples:\n  nyx completion zsh") {
		t.Errorf("nyx help completion:\n%s", own)
	}
}

// A completion request reads no config file: a broken one changes nothing and prints no hint.
func TestCompletion_ReadsNoConfig(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.HelpProcedures()...)
	cfg := clitest.WriteFile(t, t.TempDir(), "config.yaml", "not: [valid\n")
	got, _ := clitest.Completions(t, h, "recon", "--config", cfg, "--redo", "")
	if !slices.Contains(got, "crtsh") || h.Stderr.Len() != 0 {
		t.Errorf("with a broken config: %q, stderr %q", got, h.Stderr.String())
	}
	h.Untouched()
}

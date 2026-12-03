package cli_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/testkit"
)

// Legacy invocations fail without work and suggest the original arguments with recon inserted.
func TestTree_OldFormCallsGetTheCorrectedCommand(t *testing.T) { //nolint:paralleltest // it changes the working directory, which a parallel test cannot
	cases := []struct {
		args     []string
		hint     string
		argument string
	}{
		{[]string{"example.com"}, "nyx recon example.com", "example.com"},
		{[]string{"-e", "acme"}, "nyx recon -e acme", "-e"},
		{[]string{"--passive", "example.com"}, "nyx recon --passive example.com", "--passive"},
		{[]string{"--json", "example.com"}, "nyx recon --json example.com", "example.com"},
		{[]string{"export", "-e", "acme"}, "nyx recon export -e acme", "export"},
		// recon here is the value of -e, not the command.
		{[]string{"-e", "recon"}, "nyx recon -e recon", "-e"},
		{[]string{"--org", "Acme Pty", "it's.example.com"}, `nyx recon --org 'Acme Pty' 'it'\''s.example.com'`, "--org"},
		{[]string{"-q", "--engagement=acme", "--debug"}, "nyx recon -q --engagement=acme --debug", "--engagement=acme"},
		// cve also takes --config and --timeout; a first positional with a dot is still a domain.
		{[]string{"--config", "c.yaml", "example.com"}, "nyx recon --config c.yaml example.com", "--config"},
		{[]string{"--timeout", "30m", "example.com"}, "nyx recon --timeout 30m example.com", "--timeout"},
	}
	for _, c := range cases {
		for _, jsonMode := range []bool{false, true} {
			args, hint, ok := oldFormInMode(c.args, c.hint, jsonMode)
			if !ok {
				continue
			}
			t.Run(strings.Join(args, " "), func(t *testing.T) {
				checkOldFormCall(t, args, hint, c.argument, jsonMode)
			})
		}
	}
}

// oldFormInMode adds JSON mode only where consistent with the original invocation.
func oldFormInMode(args []string, hint string, jsonMode bool) (_ []string, _ string, ok bool) {
	switch {
	case slices.Contains(args, "--json"):
		return args, hint, jsonMode
	case jsonMode:
		return append(slices.Clone(args), "--json"), hint + " --json", true
	}
	return args, hint, true
}

// checkOldFormCall verifies correction hints, error input, repeatability and absence of side
// effects.
func checkOldFormCall(t *testing.T, args []string, hint, argument string, jsonMode bool) {
	t.Helper()
	h := clitest.New(t, testkit.Noop())
	cwd := clitest.EmptyDir(t)
	f := h.Failed(h.Run(args...), 2, jsonMode)
	if f.Code != "INVALID_INPUT" || f.Hint != hint {
		t.Errorf("code %s, hint %q; want INVALID_INPUT and %q", f.Code, f.Hint, hint)
	}
	if !strings.Contains(f.Message, "command") {
		t.Errorf("the message does not say nyx takes a command: %q", f.Message)
	}
	if jsonMode {
		if got := f.InputOf("argument"); len(got) != 1 || got[0] != argument {
			t.Errorf("input = %v, want the argument %q", f.Input, argument)
		}
	}
	h.Untouched()
	cwd()
	// The same call again gives the same error.
	if again := h.Failed(h.Run(args...), 2, jsonMode); fmt.Sprint(again) != fmt.Sprint(f) {
		t.Errorf("a second call differs: %+v, then %+v", f, again)
	}
}

// A bare nyx, nyx --help and nyx help print the same help and exit 0; help
// <command> is that command's --help.
func TestTree_HelpIsBareNyxAndTheHelpCommand(t *testing.T) { //nolint:paralleltest // it changes the working directory, which a parallel test cannot
	h := clitest.New(t, testkit.Noop())
	cwd := clitest.EmptyDir(t)
	if code := h.Run("--help"); code != 0 || h.Stderr.Len() != 0 {
		t.Fatalf("--help: exit %d, stderr %q", code, h.Stderr.String())
	}
	want := h.Stdout.String()
	if !strings.HasPrefix(want, "Examples:\n") {
		t.Fatalf("the root help does not open with examples:\n%s", want)
	}
	for _, args := range [][]string{{}, {"help"}, {"-h"}, {"--json"}, {"-q", "--help"}, {"help", "--json"}} {
		if code := h.Run(args...); code != 0 || h.Stdout.String() != want || h.Stderr.Len() != 0 {
			t.Errorf("nyx %v: exit %d, stderr %q, and its stdout is the root help: %v", args, code, h.Stderr.String(), h.Stdout.String() == want)
		}
	}
	for _, c := range [][2][]string{
		{{"help", "recon"}, {"recon", "--help"}},
		{{"help", "recon", "export"}, {"recon", "export", "--help"}},
	} {
		if code := h.Run(c[1]...); code != 0 {
			t.Fatalf("nyx %v: exit %d", c[1], code)
		}
		own := h.Stdout.String()
		if code := h.Run(c[0]...); code != 0 || h.Stdout.String() != own {
			t.Errorf("nyx %v (exit %d) is not what nyx %v prints", c[0], code, c[1])
		}
	}
	h.Untouched()
	cwd()
}

// A first word that is no command is a usage error that names the commands,
// and prints no help.
func TestTree_UnknownCommand(t *testing.T) { //nolint:paralleltest // it changes the working directory, which a parallel test cannot
	for _, jsonMode := range []bool{false, true} {
		for _, args := range [][]string{{"frob"}, {"frob", "example.com"}, {"help", "frob"}} {
			h := clitest.New(t, testkit.Noop())
			cwd := clitest.EmptyDir(t)
			if jsonMode {
				args = append(slices.Clone(args), "--json")
			}
			f := h.Failed(h.Run(args...), 2, jsonMode)
			if f.Code != "INVALID_INPUT" || f.Hint != "nyx --help" || !strings.Contains(f.Message, `"frob"`) {
				t.Errorf("nyx %v: %+v", args, f)
			}
			if args[0] == "frob" && !strings.Contains(f.Message, "recon") {
				t.Errorf("nyx %v: the message does not name the commands: %q", args, f.Message)
			}
			if jsonMode && args[0] == "frob" {
				if got := f.InputOf("command"); len(got) != 1 || got[0] != "frob" {
					t.Errorf("nyx %v: input = %v", args, f.Input)
				}
			}
			if all := h.Stdout.String() + h.Stderr.String(); strings.Contains(all, "Examples:") || strings.Contains(all, "Exit codes:") {
				t.Errorf("nyx %v printed the help:\n%s", args, all)
			}
			h.Untouched()
			cwd()
		}
	}
}

// Root help includes command essentials and JSON examples; recon tuning remains in recon help.
func TestTree_RootHelpIsTheWholeReference(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.DefaultProcedureList()...)
	if code := h.Run("--help"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	help := h.Stdout.String()
	for _, l := range clitest.ExampleLines(t, help) {
		if l := strings.TrimSpace(l); l == "nyx setup" || l == "nyx view" {
			continue // an editor or viewer on a terminal: --json changes only its error, so its example has none
		}
		if !strings.HasPrefix(strings.TrimSpace(l), "nyx ") || !strings.Contains(l, "--json") {
			t.Errorf("example %q is not a nyx call that passes --json", l)
		}
	}
	wants := []string{
		// Every command of the tree, each with one example.
		"nyx recon [domain...] [flags]", "nyx recon export -e <engagement> [flags]", "nyx help",
		"Example: nyx recon ", "Example: nyx recon export ",
		// recon's everyday flags.
		"-d, --domains-file", "--org", "--asn", "--cidr", "-x, --exclude", "--exclude-file", "-e, --engagement",
		"--passive", "--authorised", "--redo", "--skip", "--allow-large-netblocks", "--config", "--output-dir",
		// The shared flags, and where they may go.
		"-J, --json", "-q, --quiet", "--debug", "before the command",
		// export's flags.
		"--output ", "--current", "--kind",
		"--version", "-h, --help",
		// Where the rest of recon's flags are.
		"nyx recon --help",
		// The help topics.
		"nyx help procedures", "The procedures, in run order, and what each one contacts and does", "nyx help findings",
	}
	if strings.Contains(help, "nyx help stages") {
		t.Error("the root help still lists the old topic name")
	}
	for _, s := range h.Procedures {
		wants = append(wants, s.Name())
	}
	// A kind that supersedes another is exported under the older kind's name, so the help does not
	// list it.
	superseding := map[string]bool{}
	for _, k := range kinds.All() {
		if k.SupersededBy != "" {
			superseding[k.SupersededBy] = true
		}
	}
	for _, k := range kinds.All() {
		if !superseding[k.Name] {
			wants = append(wants, k.Name)
		}
	}
	for _, want := range append(wants, "input", "exclusion") {
		if !strings.Contains(help, want) {
			t.Errorf("the root help lacks %q", want)
		}
	}
	// Help identifies procedures that cannot be skipped.
	if !strings.Contains(help, "providerranges, resolve, wildcard, ipowner") {
		t.Error("the root help does not name the procedures --skip refuses")
	}
	if got := clitest.LastLine(help); got != clitest.ExitCodesLine {
		t.Errorf("the root help ends with %q, want the exit codes", got)
	}
	if strings.Contains(help, "palette") {
		t.Error("the root help lists the hidden --palette")
	}

	// A tuning setting is in recon's help and not in the root's.
	if code := h.Recon("--help"); code != 0 {
		t.Fatalf("recon --help: exit %d", code)
	}
	recon := h.Stdout.String()
	for _, tuning := range []string{"--rate-per-host", "--concurrency", "--crawl-depth", "--ports"} {
		if strings.Contains(help, tuning) || !strings.Contains(recon, tuning) {
			t.Errorf("%s: in the root help %v, in recon's help %v; want false and true",
				tuning, strings.Contains(help, tuning), strings.Contains(recon, tuning))
		}
	}
}

// Each command's own help opens with examples and ends with the exit codes.
func TestTree_CommandHelpOpensWithExamplesAndEndsWithExitCodes(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	for _, args := range [][]string{{"recon", "--help"}, {"recon", "export", "--help"}, {"recon", "-h"}} {
		if code := h.Run(args...); code != 0 || h.Stderr.Len() != 0 {
			t.Fatalf("nyx %v: exit %d, stderr %q", args, code, h.Stderr.String())
		}
		help := h.Stdout.String()
		for _, l := range clitest.ExampleLines(t, help) {
			if !strings.HasPrefix(strings.TrimSpace(l), "nyx recon") {
				t.Errorf("nyx %v: example %q is not a call of the command", args, l)
			}
		}
		if strings.Count(help, "Examples:") != 1 {
			t.Errorf("nyx %v: the examples are printed %d times", args, strings.Count(help, "Examples:"))
		}
		if got := clitest.LastLine(help); got != clitest.ExitCodesLine {
			t.Errorf("nyx %v ends with %q, want the exit codes", args, got)
		}
		for _, want := range []string{"Usage:", "Flags:", "--json", "--quiet", "--debug"} {
			if !strings.Contains(help, want) {
				t.Errorf("nyx %v lacks %q", args, want)
			}
		}
	}
}

// --quiet with --debug is a usage error on every command.
func TestTree_QuietWithDebugIsAUsageError(t *testing.T) { //nolint:paralleltest // it changes the working directory, which a parallel test cannot
	for _, args := range [][]string{
		{"recon", "a.com", "--quiet", "--debug"},
		{"-q", "--debug", "recon", "a.com"},
		{"recon", "export", "-e", "a.com", "-q", "--debug"},
		{"--debug", "recon", "export", "-e", "a.com", "--quiet"},
		// Help, the topics and the version are refused too, and print nothing.
		{"-q", "--debug"},
		{"--help", "-q", "--debug"},
		{"--version", "--quiet", "--debug"},
		{"help", "-q", "--debug"},
		{"help", "recon", "-q", "--debug"},
		{"recon", "--help", "-q", "--debug"},
		{"recon", "export", "-h", "--quiet", "--debug"},
		{"findings", "-q", "--debug"},
		{"help", "procedures", "--debug", "--quiet"},
	} {
		h := clitest.New(t, testkit.Noop())
		cwd := clitest.EmptyDir(t)
		f := h.Failed(h.Run(args...), 2, false)
		if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "--quiet") || !strings.Contains(f.Message, "--debug") {
			t.Errorf("nyx %v: %+v", args, f)
		}
		h.Untouched()
		cwd()
	}
}

// None of the shared flags is a setting: no environment variable and no config
// key sets one.
func TestTree_SharedFlagsAreNotSettings(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.FailingJob("boom"))
	h.SetEnv("NYX_JSON", "1")
	h.SetEnv("NYX_QUIET", "1")
	h.SetEnv("NYX_DEBUG", "1")
	if code := h.Recon("a.com"); code != 7 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if !strings.HasPrefix(h.Stdout.String(), "Summary\n") || len(h.LogMsgs("INFO")) == 0 || len(h.DebugLines()) != 0 {
		t.Errorf("an environment variable changed the output:\nstdout %q\nstderr %q", h.Stdout.String(), h.Stderr.String())
	}
	for _, key := range []string{"json", "quiet", "debug"} {
		h := clitest.New(t, testkit.Noop())
		cfg := clitest.WriteFile(t, t.TempDir(), "config.yaml", key+": true\n")
		f := h.Failed(h.Recon("a.com", "--config", cfg), 2, false)
		if !strings.Contains(f.Message, key) {
			t.Errorf("config key %s: %+v", key, f)
		}
		h.Untouched()
	}
}

// Any other flag before the command is a usage error whose hint is the same
// call with the command moved to the front.
func TestTree_FlagBeforeTheCommand(t *testing.T) { //nolint:paralleltest // it changes the working directory, which a parallel test cannot
	for _, c := range []struct {
		args  []string
		hint  string
		flags []string
	}{
		{[]string{"--passive", "recon", "a.com"}, "nyx recon --passive a.com", []string{"--passive"}},
		{[]string{"--json", "-e", "acme", "--passive", "recon", "b c.com"}, "nyx recon --json -e acme --passive 'b c.com'", []string{"-e", "--passive"}},
		{[]string{"--org=Acme Pty", "recon"}, "nyx recon '--org=Acme Pty'", []string{"--org=Acme Pty"}},
		{[]string{"-e", "a.com", "recon", "export"}, "nyx recon -e a.com export", []string{"-e"}},
	} {
		h := clitest.New(t, testkit.Noop())
		cwd := clitest.EmptyDir(t)
		jsonMode := slices.Contains(c.args, "--json")
		f := h.Failed(h.Run(c.args...), 2, jsonMode)
		if f.Code != "INVALID_INPUT" || f.Message != "flags follow the command" || f.Hint != c.hint {
			t.Errorf("nyx %v: %+v, want the hint %q", c.args, f, c.hint)
		}
		if jsonMode && !slices.Equal(f.InputOf("flag"), c.flags) {
			t.Errorf("nyx %v: input = %v, want the flags %v", c.args, f.Input, c.flags)
		}
		h.Untouched()
		cwd()
	}
}

// A flag must be spelt in full; --authorized is the one alias.
func TestTree_FlagsAreSpeltInFull(t *testing.T) { //nolint:paralleltest // it changes the working directory, which a parallel test cannot
	for _, c := range []struct {
		args       []string
		flag, hint string
	}{
		{[]string{"recon", "a.com", "--pass"}, "--pass", "nyx recon --help"},
		{[]string{"recon", "a.com", "--authoris"}, "--authoris", "nyx recon --help"},
		{[]string{"recon", "a.com", "--jso"}, "--jso", "nyx recon --help"},
		{[]string{"recon", "export", "-e", "a.com", "--cur"}, "--cur", "nyx recon export --help"},
	} {
		h := clitest.New(t, testkit.Noop())
		cwd := clitest.EmptyDir(t)
		f := h.Failed(h.Run(append(c.args, "--json")...), 2, true)
		if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "unknown flag: "+c.flag) || f.Hint != c.hint {
			t.Errorf("nyx %v: %+v", c.args, f)
		}
		if got := f.InputOf("flag"); len(got) != 1 || got[0] != c.flag {
			t.Errorf("nyx %v: input = %v", c.args, f.Input)
		}
		h.Untouched()
		cwd()
	}
	st := testkit.AckProcedure()
	h := clitest.New(t, st)
	if code := h.Recon("a.com", "--authorized"); code != 0 || len(st.Executed()) != 3 {
		t.Errorf("--authorized: exit %d, executed %v", code, st.Executed())
	}
}

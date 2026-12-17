package cli_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
)

// The topic's old name is unknown: it exits 2 as any unknown help topic does, and the commands
// its error lists have procedures and not the old name.
func TestProceduresTopic_OldNameIsUnknown(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range []bool{false, true} {
		t.Run(fmt.Sprintf("json=%v", jsonMode), func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t, clitest.HelpProcedures()...)
			f := h.Failed(h.Run(clitest.JSONArgs(jsonMode, "help", "stages")...), 2, jsonMode)
			if f.Code != "INVALID_INPUT" {
				t.Errorf("code = %s, want INVALID_INPUT: %+v", f.Code, f)
			}
			_, list, ok := strings.Cut(f.Message, "the commands are ")
			if !ok || !strings.HasPrefix(f.Message, `unknown command "stages"`) {
				t.Fatalf("message = %q, want the unknown command and the list of commands", f.Message)
			}
			commands := strings.Split(list, ", ")
			if !slices.Contains(commands, "procedures") || slices.Contains(commands, "stages") {
				t.Errorf("commands = %q, want procedures and not the old name", commands)
			}
			h.Untouched()
		})
	}
}

// An unknown word after a command with subcommands is reported against that command: its error
// lists the command's subcommands, not nyx's, and points to its help.
func TestHelp_UnknownSubcommandListsTheCommandsSubcommands(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.HelpProcedures()...)
	f := h.Failed(h.Run("--json", "help", "recon", "foo"), 2, true)
	if f.Code != "INVALID_INPUT" || f.Message != `unknown command "foo": the commands are asset, changes, export, findings, list, notes, scope, verify` || f.Hint != "nyx recon --help" {
		t.Errorf("failure = %+v, want recon's subcommands and recon's help", f)
	}
	h.Untouched()
}

// recon's flags describe their values in the new words.
func TestProceduresTopic_FlagDescriptions(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.HelpProcedures()...)
	if code := h.Run("recon", "--help"); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
	}
	help := strings.Join(strings.Fields(h.Stdout.String()), " ")
	for _, want := range []string{
		"--redo string Re-perform every job of one procedure (see nyx help procedures)",
		"Procedure to turn off for this run (",
		"see nyx help procedures)",
		"Workers per procedure",
		"each failed job (recon)",
	} {
		if !strings.Contains(help, want) {
			t.Errorf("recon --help lacks %q:\n%s", want, h.Stdout.String())
		}
	}
}

// The failed-jobs error, the per-procedure console line and the summary's heading say
// "procedure" and "job".
func TestProceduresTopic_FailedJobsInTheNewWords(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Erring("alpha", 2, errors.New("boom")), testkit.Erring("beta", 1, errors.New("boom")), testkit.Finder("gamma"))
	f := h.Partial(h.Recon("a.com"), false)
	if f.Message != "3 jobs failed: alpha 2, beta 1" {
		t.Errorf("message = %q, want %q", f.Message, "3 jobs failed: alpha 2, beta 1")
	}
	var lines []string
	for _, m := range h.LogMsgs("INFO") {
		lines = append(lines, strings.Join(strings.Fields(m), " "))
	}
	if !slices.Contains(lines, "gamma done (1 jobs, 0 failed)") {
		t.Errorf("INFO lines = %q, want gamma done (1 jobs, 0 failed)", lines)
	}
	if !strings.Contains(h.Stdout.String(), "Failed jobs (retried on the next run; --debug shows each failure)") {
		t.Errorf("summary:\n%s", h.Stdout.String())
	}
}

// The setup Skip tab lists the procedures --skip accepts, with what each does, and its problems
// name an unknown or required procedure in the new words.
func TestProceduresTopic_SetupSkipTabListsProcedures(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.HelpProcedures()...)
	h.StdinTTY, h.StdoutTTY, h.Width, h.Height = true, true, 120, 30
	h.CWD = t.TempDir()
	path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "skip: [crtsh, nosuchproc, resolve]\n")
	if code := h.Setup([]string{"--config", path}, clitest.KeyTab, clitest.KeyTab, "q", "d"); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
	}
	if got := clitest.ReadFileOrEmpty(t, path); got != "skip: [crtsh, nosuchproc, resolve]\n" {
		t.Errorf("the file changed: %q", got)
	}
	out := h.Stdout.String()
	for _, want := range []string{
		"crtsh", "Subdomains from certificate transparency logs (crt.sh)",
		"httpprobe", "ports",
		`unknown procedure "nosuchproc" for --skip or the skip setting`,
		`procedure "resolve" cannot be skipped: other procedures' safety depends on it`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the Skip tab does not show %q", want)
		}
	}
}

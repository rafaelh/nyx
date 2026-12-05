package clitest

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// ExitCodesLine is the last line of every help text.
const ExitCodesLine = "Exit codes: 0 success, 1 system error, 2 usage error, 3 not found, 7 partial result, 130/143/129 interrupted (SIGINT/SIGTERM/SIGHUP)"

// EmptyDir makes an empty directory the working directory, and returns a check
// that nothing was created in it.
func EmptyDir(t *testing.T) func() {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	return func() {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Errorf("cannot read the working directory: %v", err)
		} else if len(entries) != 0 {
			t.Errorf("the call created %d entries in the working directory", len(entries))
		}
	}
}

// ExampleLines are the lines of the examples block a help text opens with.
func ExampleLines(t *testing.T, help string) []string {
	t.Helper()
	block, _, _ := strings.Cut(strings.TrimPrefix(help, "Examples:\n"), "\n\n")
	if !strings.HasPrefix(help, "Examples:\n") || block == "" {
		t.Fatalf("the help does not open with examples:\n%s", help)
	}
	return strings.Split(block, "\n")
}

// LastLine is the last line of a help text.
func LastLine(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return lines[len(lines)-1]
}

// ProceduresHelp is the output of nyx help procedures.
func (h *Harness) ProceduresHelp() string {
	h.T.Helper()
	if code := h.Run("help", "procedures"); code != 0 {
		h.T.Fatalf("help procedures: exit %d, stderr %q", code, h.Stderr.String())
	}
	return h.Stdout.String()
}

// ProcedureRow is the row of the procedures topic for procedure, or "" when it has none.
func ProcedureRow(topic, procedure string) string {
	for line := range strings.SplitSeq(topic, "\n") {
		if f := strings.Fields(line); len(f) > 0 && strings.TrimSuffix(f[0], "*") == procedure {
			return line
		}
	}
	return ""
}

// HelpOff is a help screen written to a stream that is not a terminal.
func HelpOff(t *testing.T, args ...string) string {
	t.Helper()
	h := New(t, testkit.Noop())
	if code := h.Run(args...); code != 0 {
		t.Fatalf("%v: exit %d, stderr %q", args, code, h.Stderr.String())
	}
	return h.Stdout.String()
}

// HelpProcedures picks representative real procedures, in registry order, so golden help does not
// change with every registry addition: unkeyed and keyed third parties, required ones, targets and
// one with no contact.
func HelpProcedures() []run.Procedure {
	keep := []string{"crtsh", "shodan", "providerranges", "resolve", "wildcard", "httpprobe", "ports", "banner-names"}
	return slices.DeleteFunc(DefaultProcedureList(), func(s run.Procedure) bool { return !slices.Contains(keep, s.Name()) })
}

// Completions asks nyx for the completions of args, as a completion script does, and returns
// the candidates and the directive line.
func Completions(t *testing.T, h *Harness, args ...string) (cands []string, directive string) {
	t.Helper()
	if code := h.Run(append([]string{"__complete"}, args...)...); code != 0 {
		t.Fatalf("__complete %q: exit %d, stderr %q", args, code, h.Stderr.String())
	}
	lines := strings.Split(strings.TrimRight(h.Stdout.String(), "\n"), "\n")
	for _, l := range lines[:len(lines)-1] {
		name, _, _ := strings.Cut(l, "\t") // drop the description
		cands = append(cands, name)
	}
	return cands, lines[len(lines)-1]
}

var Modes = []bool{true, false}

func RemoveDefaultConfig(t *testing.T, h *Harness) string {
	t.Helper()
	p := h.ConfigPath()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	return p
}

// HintLines are the lines of stderr that suggest nyx setup.
func HintLines(h *Harness) []string {
	var out []string
	for l := range strings.SplitSeq(h.Stderr.String(), "\n") {
		if strings.Contains(l, "nyx setup") {
			out = append(out, l)
		}
	}
	return out
}

func WantNoHint(t *testing.T, h *Harness) {
	t.Helper()
	if got := HintLines(h); len(got) != 0 {
		t.Errorf("unexpected hint %q", got)
	}
}

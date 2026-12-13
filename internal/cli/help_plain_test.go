package cli_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/term/palette"
)

// helpScreens are every help screen: the root help, each command's own help, help's own and the
// topics. A JSON topic prints JSON under --json rather than its text.
var helpScreens = []struct {
	name      string
	args      []string
	jsonTopic bool
}{
	{"root", []string{"--help"}, false},
	{"recon", []string{"recon", "--help"}, false},
	{"export", []string{"recon", "export", "--help"}, false},
	{"cve", []string{"cve", "--help"}, false},
	{"setup", []string{"setup", "--help"}, false},
	{"completion", []string{"completion", "--help"}, false},
	{"help", []string{"help", "--help"}, false},
	{"findings", []string{"help", "findings"}, false},
	{"procedures", []string{"help", "procedures"}, false},
	{"agent", []string{"help", "agent"}, true},
	{"files", []string{"help", "files"}, true},
	{"threat-data", []string{"help", "threat-data"}, false},
	{"passive-boundary", []string{"help", "passive-boundary"}, false},
	{"socks5", []string{"help", "socks5"}, false},
}

// Plain help goldens preserve non-terminal text independently of colour environment variables.
func TestHelp_PlainJoin(t *testing.T) {
	t.Parallel()
	for _, s := range helpScreens {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			clitest.GoldenPlain(t, "help-"+s.name, func(tune func(*clitest.Harness)) (*clitest.Harness, string) {
				h := clitest.New(t, clitest.HelpProcedures()...)
				tune(h)
				if code := h.Run(s.args...); code != 0 {
					t.Fatalf("%v: exit %d, stderr %q", s.args, code, h.Stderr.String())
				}
				return h, h.Stdout.String()
			})
		})
	}
}

// Under --json help is not laid out, even on a terminal: it is the text of a stream that is not.
// Only the JSON topics print JSON instead.
func TestHelp_JSONOnTerminalIsPlain(t *testing.T) {
	t.Parallel()
	for _, s := range helpScreens {
		if s.jsonTopic {
			continue
		}
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			plain := clitest.New(t, clitest.HelpProcedures()...)
			if code := plain.Run(s.args...); code != 0 {
				t.Fatal(plain.Stderr.String())
			}
			h := clitest.New(t, clitest.HelpProcedures()...)
			clitest.ColourAt(t, h, palette.TrueColor)
			h.SetEnv("COLUMNS", "70")
			if code := h.Run(append([]string{"--json"}, s.args...)...); code != 0 {
				t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
			}
			if got, want := h.Stdout.String(), plain.Stdout.String(); got != want {
				t.Errorf("help under --json on a terminal differs from the plain help\n got: %q\nwant: %q", got, want)
			}
		})
	}
}

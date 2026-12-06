//go:build linux

package process_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// startView starts a child nyx view on dir, on a pseudo-terminal, and waits until it has drawn
// ready: text that only dir's read files put on screen.
func startView(t *testing.T, dir, ready string) *setupOnPTY {
	t.Helper()
	p := openPTY(t)
	s := &setupOnPTY{t: t, pty: p, before: p.termios(), done: make(chan struct{})}
	s.cmd = exec.Command(os.Args[0], "-test.run=NoSuchTestEver")
	// The setup child runs any command line with real signal handling; HOME holds no config.
	s.cmd.Env = []string{"NYX_TEST_SETUP_CHILD=1", "NYX_TEST_ARGS=view\x1f" + dir,
		"TERM=xterm-256color", "HOME=" + t.TempDir(), "XDG_CONFIG_HOME=" + t.TempDir()}
	s.cmd.Stdin, s.cmd.Stdout, s.cmd.Stderr = p.slave, p.slave, p.slave
	s.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.cmd.Wait(); close(s.done) }()
	t.Cleanup(func() { _ = s.cmd.Process.Kill(); <-s.done })
	waitFor(t, "nyx view to draw", func() bool {
		o := p.output()
		return strings.Contains(o, enterAltScreen) && strings.Contains(clitest.ScreenText(o), ready)
	})
	time.Sleep(200 * time.Millisecond) // the input is being read
	return s
}

// On a real terminal, nyx view quits with q and exits with the signal's code on SIGINT, SIGTERM
// and SIGHUP, giving the terminal back as it found it each time.
func testViewOnAPty(t *testing.T) {
	t.Run("quit", func(t *testing.T) {
		s := startView(t, clitest.ResultsDir(t, "pty-quit.example.com"), "pty-quit.example.com")
		s.pty.send("q")
		if code := s.exit(); code != 0 {
			t.Fatalf("exit %d\n%q", code, s.pty.output())
		}
		s.restored()
		if rest := strings.TrimSpace(clitest.ScreenText(s.after())); rest != "" {
			t.Errorf("text was written after the terminal was given back: %q", rest)
		}
	})
	for _, c := range []struct {
		sig  syscall.Signal
		want int
		name string
	}{{syscall.SIGINT, 130, "SIGINT"}, {syscall.SIGTERM, 143, "SIGTERM"}, {syscall.SIGHUP, 129, "SIGHUP"}} {
		t.Run(c.name, func(t *testing.T) {
			s := startView(t, clitest.ResultsDir(t, "pty-signal.example.com"), "pty-signal.example.com")
			_ = s.cmd.Process.Signal(c.sig)
			if code := s.exit(); code != c.want {
				t.Fatalf("exit %d, want %d\n%q", code, c.want, s.pty.output())
			}
			s.restored()
			if !strings.Contains(s.after(), "interrupted by "+c.name) {
				t.Errorf("the error does not come after the terminal is given back: %q", s.after())
			}
		})
	}
}

func TestViewMouseOnPTY(t *testing.T) {
	t.Parallel()
	s := startView(t, clitest.ResultsDir(t, "mouse.example.com"), "mouse.example.com")
	// SGR mouse coordinates are one-based. The first heading is on line four.
	s.pty.send("\x1b[<0;3;4M", "\x1b[<0;3;4m")
	waitFor(t, "mouse to fold scope.csv", func() bool { return strings.Contains(s.pty.output(), "▸") })
	s.pty.send("\x1bOQ") // xterm F2
	waitFor(t, "terminal selection mode", func() bool { return strings.Contains(clitest.ScreenText(s.pty.output()), "F2 resumes") })
	s.pty.send("\x1bOQ", "q")
	if code := s.exit(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	s.restored()
}

// On a real terminal, S in nyx view shows nyx setup in the same window and V shows the viewer
// again; quitting the viewer while setup has unsaved changes asks about them in setup.
func TestViewSwitchesToSetupOnPTY(t *testing.T) {
	t.Parallel()
	s := startView(t, clitest.ResultsDir(t, "switch.example.com"), "switch.example.com")
	since := func() string { return clitest.ScreenText(s.pty.output()) }
	waitAfter := func(what, text string, keys ...string) {
		t.Helper()
		mark := len(since())
		s.pty.send(keys...)
		waitFor(t, what, func() bool { return strings.Contains(since()[min(mark, len(since())):], text) })
	}
	waitAfter("nyx setup to be shown", "Threat data", "S")
	s.pty.send("\t", "\t", "\r") // the Skip tab: skip its first procedure, unsaved
	waitAfter("nyx view to be shown again", "Setup", "V")
	waitAfter("setup to ask about its unsaved change", "Discard", "q")
	s.pty.send("d")
	if code := s.exit(); code != 0 {
		t.Fatalf("exit %d\n%q", code, s.pty.output())
	}
	s.restored()
}

// On a real terminal, V in nyx setup shows nyx view on the results in the saved output_dir, and
// S shows setup again.
func TestSetupSwitchesToViewOnPTY(t *testing.T) {
	t.Parallel()
	config := filepath.Join(t.TempDir(), "config.yaml")
	results := clitest.ResultsDir(t, "from-setup.example.com")
	if err := os.WriteFile(config, []byte("output_dir: "+results+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := startSetup(t, config)
	since := func() string { return clitest.ScreenText(s.pty.output()) }
	waitAfter := func(what, text string, keys ...string) {
		t.Helper()
		mark := len(since())
		s.pty.send(keys...)
		waitFor(t, what, func() bool { return strings.Contains(since()[min(mark, len(since())):], text) })
	}
	waitAfter("nyx view to be shown", "from-setup.example.com", "V")
	waitAfter("nyx setup to be shown again", "Threat data", "S")
	s.pty.send("q")
	if code := s.exit(); code != 0 {
		t.Fatalf("exit %d\n%q", code, s.pty.output())
	}
	s.restored()
}

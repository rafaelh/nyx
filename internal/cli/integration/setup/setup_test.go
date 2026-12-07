package setup_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/config"
)

// loaded reads config through recon's loader with no environment settings.
func loaded(t *testing.T, path string) config.Settings {
	t.Helper()
	s, err := config.Load(nil, path, config.Env{"HOME=" + t.TempDir()})
	if err != nil {
		t.Fatalf("the saved file does not load: %v", err)
	}
	return s
}

// The root help lists setup with an example, and nyx setup --help works when nothing is a terminal.
func TestSetup_HelpListsTheCommand(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	if code := h.Run("--help"); code != 0 || !strings.Contains(h.Stdout.String(), "nyx setup") {
		t.Errorf("root help (exit %d) does not list nyx setup:\n%s", code, h.Stdout.String())
	}
	if code := h.Run("setup", "--help"); code != 0 || !strings.Contains(h.Stdout.String(), "Examples:\n  nyx setup\n") {
		t.Errorf("nyx setup --help (exit %d) does not open with its example:\n%s", code, h.Stdout.String())
	}
	if code := h.Run("setup", "--help"); code != 0 || !strings.Contains(h.Stdout.String(), "nyx setup") {
		t.Errorf("nyx setup --help piped: exit %d\n%s", code, h.Stdout.String())
	}
	if h.Stderr.Len() != 0 {
		t.Errorf("stderr %q", h.Stderr.String())
	}
}

// An argument exits 2 before anything is drawn.
func TestSetup_ArgumentExitsTwo(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range []bool{false, true} {
		t.Run(fmt.Sprintf("json=%v", jsonMode), func(t *testing.T) {
			t.Parallel()
			h := clitest.SetupHarness(t)
			f := h.Failed(h.Setup(clitest.JSONArgs(jsonMode, "x")), 2, jsonMode)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "argument") {
				t.Errorf("error %+v", f)
			}
		})
	}
}

// With no --config and neither XDG_CONFIG_HOME nor HOME set there is no file to edit: exit 2, which
// says to pass --config.
func TestSetup_NoPathExitsTwo(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range []bool{false, true} {
		t.Run(fmt.Sprintf("json=%v", jsonMode), func(t *testing.T) {
			t.Parallel()
			h := clitest.SetupHarness(t)
			h.SetEnv("HOME", "")
			h.SetEnv("XDG_CONFIG_HOME", "")
			f := h.Failed(h.Setup(clitest.JSONArgs(jsonMode)), 2, jsonMode)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message+f.Hint, "--config") {
				t.Errorf("error %+v: it should say to pass --config", f)
			}
		})
	}
}

// Non-terminal setup fails before creating config and suggests editing the file manually.
func TestSetup_NoTerminalExitsTwo(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name          string
		stdin, stdout bool
	}{{"stdin is not a terminal", false, true}, {"stdout is not a terminal", true, false}, {"neither is", false, false}} {
		for _, jsonMode := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s json=%v", c.name, jsonMode), func(t *testing.T) {
				t.Parallel()
				h := clitest.SetupHarness(t)
				h.StdinTTY, h.StdoutTTY = c.stdin, c.stdout
				path := filepath.Join(t.TempDir(), "nyx.yaml")
				f := h.Failed(h.Setup(clitest.JSONArgs(jsonMode, "--config", path)), 2, jsonMode)
				if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, path) {
					t.Errorf("error %+v: it should name the config file %s", f, path)
				}
				if !strings.Contains(f.Hint, "edit "+path+" by hand") {
					t.Errorf("hint %q should say to edit the file by hand", f.Hint)
				}
				if _, err := os.Stat(path); err == nil {
					t.Error("setup created the file")
				}
			})
		}
	}
}

// The checks run in order: an argument, then no path, then no terminal.
func TestSetup_ExitsTwoInOrder(t *testing.T) {
	t.Parallel()
	h := clitest.SetupHarness(t)
	h.SetEnv("HOME", "")
	h.SetEnv("XDG_CONFIG_HOME", "")
	h.StdinTTY = false
	f := h.Failed(h.Setup([]string{"x"}), 2, false)
	if !strings.Contains(f.Message, "argument") {
		t.Errorf("an argument is reported first: %+v", f)
	}
	f = h.Failed(h.Setup(nil), 2, false)
	if !strings.Contains(f.Message+f.Hint, "--config") {
		t.Errorf("no path is reported before no terminal: %+v", f)
	}
}

// Report unreadable/invalid/unknown-key files before taking over the terminal, using recon's
// validation problems.
func TestSetup_FileProblemsExitTwo(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		body string // "" for a directory in its place
		want []string
	}{
		{"unparseable", "keys: [\n", nil},
		{"unknown key", "bogus: 1\n", []string{"bogus"}},
		{"unknown key and a bad value", "bogus: 1\nconcurrency: abc\n", []string{"bogus", "concurrency"}},
		{"unreadable", "", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.SetupHarness(t)
			dir := t.TempDir()
			path := filepath.Join(dir, "nyx.yaml")
			if c.body == "" {
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			} else {
				clitest.WriteFile(t, dir, "nyx.yaml", c.body)
			}
			h.SetEnv("NYX_CONCURRENCY", "0") // an invalid variable adds no problem
			f := h.Failed(h.Setup([]string{"--config", path}), 2, false)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, path) {
				t.Errorf("error %+v: it should name %s", f, path)
			}
			for _, w := range c.want {
				if !strings.Contains(f.Message, w) {
					t.Errorf("message %q does not report %q", f.Message, w)
				}
			}
			if strings.Contains(f.Message, "NYX_CONCURRENCY") || strings.Contains(f.Message, `"0"`) {
				t.Errorf("the environment was read: %q", f.Message)
			}
			if h.Stdout.Len() != 0 {
				t.Errorf("stdout %q: the UI opened", h.Stdout.String())
			}
		})
	}
}

// An unchanged editor neither creates files nor reads key/settings environment variables.
func TestSetup_QuitWithNoChangeWritesNothing(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, body string }{{"missing", ""}, {"existing", "concurrency: 7\n"}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.SetupHarness(t)
			path := filepath.Join(t.TempDir(), "nyx.yaml")
			if c.body != "" {
				clitest.WriteFile(t, filepath.Dir(path), "nyx.yaml", c.body)
			}
			h.SetEnv("NYX_CONCURRENCY", "abc")
			h.SetEnv("NYX_KEYS_SHODAN", "env-shodan-key-1234")
			h.SetEnv("NVD_API_KEY", "env-nvd-key-5678")
			want := clitest.ReadFileOrEmpty(t, path)
			if code := h.Setup([]string{"--config", path}, "q"); code != 0 {
				t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
			}
			if got := clitest.ReadFileOrEmpty(t, path); got != want {
				t.Errorf("the file changed:\n%q\n%q", want, got)
			}
			out := h.Stdout.String()
			if strings.Contains(out, "env-shodan-key") || strings.Contains(out, "env-nvd-key") {
				t.Error("a key from the environment is on screen")
			}
			if c.body != "" && !strings.Contains(out, "7") {
				t.Error("the file's concurrency is not shown")
			}
			if strings.Contains(out, "abc") {
				t.Error("NYX_CONCURRENCY changed what is shown")
			}
			if h.Stderr.Len() != 0 {
				t.Errorf("stderr %q", h.Stderr.String())
			}
		})
	}
}

// assertNoKeyBeyondItsEnd fails when the screen or stderr holds more of key than its last 4 characters.
func assertNoKeyBeyondItsEnd(t *testing.T, h *clitest.Harness, key string) {
	t.Helper()
	for name, text := range map[string]string{"stdout": h.Stdout.String(), "stderr": h.Stderr.String()} {
		if strings.Contains(text, key[:len(key)-4]) || strings.Contains(text, key) {
			t.Errorf("%s shows more of the key than its last 4 characters", name)
		}
	}
}

// End-to-end editing saves a trimmed usable key while showing only its final four characters.
func TestSetup_EditSaveAndQuit(t *testing.T) {
	t.Parallel()
	for _, debug := range []bool{false, true} {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			h := clitest.SetupHarness(t)
			path := filepath.Join(t.TempDir(), "nested", "nyx.yaml")
			const key = "sh0dan-KEY-abcdefghijklmnop-WXYZ"
			args := []string{"--config", path}
			if debug {
				args = append(args, "--debug")
			}
			keys := append(clitest.TypedKey("shodan", "  "+key+"  "), clitest.KeyCtrlS, "q")
			if code := h.Setup(args, keys...); code != 0 {
				t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
			}
			if got := loaded(t, path).Keys["shodan"].Reveal(); got != key {
				t.Errorf("saved key %q, want %q", got, key)
			}
			assertNoKeyBeyondItsEnd(t, h, key)
			if !strings.Contains(h.Stdout.String(), "WXYZ") {
				t.Error("the key's last 4 characters are not shown")
			}
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("file mode %v, %v: want 0600", info, err)
			}
			if d, err := os.Stat(filepath.Dir(path)); err != nil || d.Mode().Perm() != 0o700 {
				t.Errorf("the created directory is %v, %v: want 0700", d, err)
			}
		})
	}
}

// Untested saved keys get dated records without preventing config use by recon.
func TestSetup_EnteredKeyIsRecordedAsNotTested(t *testing.T) {
	t.Parallel()
	h := clitest.SetupHarness(t)
	path := filepath.Join(t.TempDir(), "nyx.yaml")
	const key = "sh0dan-KEY-abcdefghijklmnop-WXYZ"
	if code := h.Setup([]string{"--config", path}, append(clitest.TypedKey("shodan", key), clitest.KeyCtrlS, "q")...); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
	}
	got := clitest.ReadFileOrEmpty(t, path)
	if !strings.Contains(got, "key_tests:\n  shodan:\n    result: not tested\n    date: \"2026-11-01\"\n    key: ") {
		t.Errorf("the file does not record the key as not tested on the clock's day:\n%s", got)
	}
	if !strings.Contains(h.Stdout.String(), "not tested") {
		t.Error("the entered key is not shown as not tested")
	}
	if loaded(t, path).Keys["shodan"].Reveal() != key {
		t.Error("the key did not load back")
	}
}

// Discarding leaves the file as it was and exits 0; so does going back, then discarding.
func TestSetup_DiscardLeavesTheFile(t *testing.T) {
	t.Parallel()
	h := clitest.SetupHarness(t)
	dir := t.TempDir()
	path := clitest.WriteFile(t, dir, "nyx.yaml", "# mine\nconcurrency: 7\n")
	keys := append(clitest.TypedKey("securitytrails", "a-key-that-is-not-kept"), "q", "d")
	if code := h.Setup([]string{"--config", path}, keys...); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
	}
	if got := clitest.ReadFileOrEmpty(t, path); got != "# mine\nconcurrency: 7\n" {
		t.Errorf("the file changed: %q", got)
	}
}

// An interrupt that arrives before setup has drawn anything exits with the signal's code and leaves
// the file as it was.
func TestSetup_SignalLeavesTheFile(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		sig  os.Signal
		want int
	}{{os.Interrupt, 130}, {sigTerm, 143}, {sigHup, 129}} {
		t.Run(c.sig.String(), func(t *testing.T) {
			t.Parallel()
			h := clitest.SetupHarness(t)
			path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "concurrency: 7\n")
			h.Signals = make(chan os.Signal, 2)
			h.Signals <- c.sig
			keys := append(clitest.TypedKey("securitytrails", "a-key-never-saved"), clitest.KeyCtrlS)
			code := h.Setup([]string{"--config", path}, keys...)
			if code != c.want {
				t.Fatalf("exit %d, want %d (stderr %q)", code, c.want, h.Stderr.String())
			}
			if got := clitest.ReadFileOrEmpty(t, path); got != "concurrency: 7\n" {
				t.Errorf("the file changed: %q", got)
			}
		})
	}
}

var (
	sigTerm os.Signal = syscall.SIGTERM
	sigHup  os.Signal = syscall.SIGHUP
)

// External edits require an explicit reload/overwrite/back choice before saving.
func TestSetup_ChangedFileAsksBeforeWriting(t *testing.T) {
	t.Parallel()
	const key = "changed-file-key-0123456789"
	for _, c := range []struct {
		name, choice string
		wantKey      bool
	}{{"reload", "r", false}, {"overwrite", "o", true}, {"back", clitest.KeyEsc, false}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.SetupHarness(t)
			dir := t.TempDir()
			path := clitest.WriteFile(t, dir, "nyx.yaml", "concurrency: 7\n")
			external := "concurrency: 7\nrate:\n  dns: 12\n"
			chunks := append(clitest.TypedKey("shodan", key), clitest.KeyCtrlS, c.choice, clitest.KeyCtrlC, "d")
			h.Stdin = &clitest.Sequence{Chunks: chunks, Before: map[int]func(){
				len(chunks) - 4: func() { clitest.WriteFile(t, dir, "nyx.yaml", external) }, // before ctrl+s
			}}
			if code := h.ExecRootTimeout("setup", "--config", path); code != 0 {
				t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
			}
			got := clitest.ReadFileOrEmpty(t, path)
			if has := strings.Contains(got, key); has != c.wantKey {
				t.Errorf("the key was saved: %v, want %v\n%s", has, c.wantKey, got)
			}
			if !strings.Contains(got, "dns: 12") {
				t.Errorf("what was written to the file outside setup is lost:\n%s", got)
			}
		})
	}
}

// A save that fails leaves setup open with the edits, says why and where, and leaves the file as
// it was.
func TestSetup_FailedSaveKeepsTheEdits(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root writes to a read-only directory")
	}
	h := clitest.SetupHarness(t)
	dir := t.TempDir()
	path := clitest.WriteFile(t, dir, "nyx.yaml", "concurrency: 7\n")
	// Wide enough that the "File: " line shows the whole path: macOS's temporary directories
	// under /var/folders are long enough for the default window to cut them short.
	h.Width = max(h.Width, len(path)+20)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	const key = "unsaved-key-0123456789-ABCD"
	keys := append(clitest.TypedKey("shodan", key), clitest.KeyCtrlS, "q", "d")
	if code := h.Setup([]string{"--config", path}, keys...); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
	}
	if got := clitest.ReadFileOrEmpty(t, path); got != "concurrency: 7\n" {
		t.Errorf("the file changed: %q", got)
	}
	out := h.Stdout.String()
	if !strings.Contains(out, "Could not save: ") || !strings.Contains(out, "File: "+path) || !strings.Contains(out, "permission denied") {
		t.Errorf("the screen does not give the reason and the path:\n%q", out)
	}
	if !strings.Contains(out, "Save, discard") && !strings.Contains(strings.ToLower(out), "unsaved") {
		t.Errorf("setup closed instead of staying open with the edits:\n%q", out)
	}
}

// A value in the file that recon would refuse opens marked invalid, and saving is blocked until it
// is fixed or cleared.
func TestSetup_InvalidValueBlocksSaving(t *testing.T) {
	t.Parallel()
	h := clitest.SetupHarness(t)
	dir := t.TempDir()
	path := clitest.WriteFile(t, dir, "nyx.yaml", "concurrency: abc\nskip: [crtsh, nosuchstage, resolve]\n")
	keys := append(clitest.TypedKey("shodan", "a-key-that-cannot-be-saved"), clitest.KeyCtrlS, clitest.KeyTab, clitest.KeyCtrlS, "q", "d")
	if code := h.Setup([]string{"--config", path}, keys...); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
	}
	if got := clitest.ReadFileOrEmpty(t, path); strings.Contains(got, "a-key-that") {
		t.Errorf("a file with invalid values was saved: %q", got)
	}
	out := h.Stdout.String()
	for _, want := range []string{"not an integer"} {
		if !strings.Contains(out, want) {
			t.Errorf("the screen does not show %q", want)
		}
	}
}

// Editor panics restore the terminal and redact all keys, including debug stacks.
func TestSetup_PanicLeaksNoKey(t *testing.T) {
	t.Parallel()
	const fileKey, typedKey1 = "file-key-ABCDEFGHIJKLMNOP-1234", "typed-key-ZYXWVUTSRQPONM-9876"
	for _, debug := range []bool{false, true} {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := clitest.WriteFile(t, dir, "nyx.yaml", "keys:\n  virustotal: "+fileKey+"\n  extra: unknown-source-key-QWERTYUIOP\n")
			// How often opening the file asks for the working directory: the panic is the call after.
			probe := clitest.SetupHarness(t)
			if code := probe.Setup([]string{"--config", path}, "q"); code != 0 {
				t.Fatalf("probe exit %d: %s", code, probe.Stderr.String())
			}
			h := clitest.SetupHarness(t)
			h.GetwdPanicAfter = int(probe.GetwdCalls.Load())
			args := []string{"--config", path}
			if debug {
				args = append(args, "--debug")
			}
			keys := append(clitest.TypedKey("shodan", typedKey1), clitest.KeyTab, clitest.KeyEnter, "relative/dir", clitest.KeyEnter)
			code := h.Setup(args, keys...)
			if code != 1 {
				t.Fatalf("exit %d, want 1\nstderr %q", code, h.Stderr.String())
			}
			if !strings.Contains(h.Stderr.String(), "UNEXPECTED_ERROR") || !strings.Contains(h.Stderr.String(), "forced panic") {
				t.Errorf("stderr %q", h.Stderr.String())
			}
			if debug && !strings.Contains(h.Stderr.String(), "goroutine") {
				t.Error("--debug adds no stack")
			}
			for name, text := range map[string]string{"stdout": h.Stdout.String(), "stderr": h.Stderr.String()} {
				for _, k := range []string{fileKey, typedKey1, "unknown-source-key-QWERTYUIOP"} {
					if strings.Contains(text, k[:len(k)-4]) {
						t.Errorf("%s holds more of the key %q than its last 4 characters", name, k[len(k)-4:])
					}
				}
			}
		})
	}
}

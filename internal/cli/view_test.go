package cli_test

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli"
	"github.com/rafaelh/nyx/internal/flock"
	"github.com/rafaelh/nyx/internal/recon/output"
)

// The message and the hints nyx view gives when it cannot open.
const (
	viewNoTerminal = "nyx view needs a terminal for stdin and stdout"
	viewNotFound   = "run nyx recon, or give the directory that holds its results"
	viewArgsHint   = "nyx view --help"
)

// The key presses nyx view's scripts send, beside setup's.
const (
	keyRight = "\x1b[C"
	keyLeft  = "\x1b[D"
)

// viewHarness provides a 120×30 terminal on stdin and stdout, and a working directory that holds
// nothing, so a test that means to open a directory must name it.
func viewHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.stdinTTY, h.stdoutTTY, h.winW, h.winH = true, true, 120, 30
	h.cwd = t.TempDir()
	return h
}

// liveScreen is nyx view's stdout while it runs, safe to read from a script's hook as the program
// writes to it.
type liveScreen struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *liveScreen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *liveScreen) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// terminalSequence is any escape sequence a full-screen program writes: CSI (style, cursor
// movement, modes), OSC, DCS and the two-byte escapes.
var terminalSequence = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1bP[^\x1b]*\x1b\\|\x1b[ -/]*[0-~]`)

// screenText is what a terminal stream writes as text, with every escape sequence removed. Text
// the renderer left in place between frames is not written again, so a frame's text is found in
// it only where the frame changed it.
func screenText(s string) string { return terminalSequence.ReplaceAllString(s, "") }

// viewSession runs nyx view in-process with scripted key presses, and lets a script's hooks wait
// for what is drawn.
type viewSession struct {
	h      *harness
	screen liveScreen
}

func newViewSession(h *harness) *viewSession { return &viewSession{h: h} }

// run runs nyx view with args, sending chunks as key presses: before[i] runs before chunk i is
// read. Once it ends, h.stdout holds everything it wrote.
func (v *viewSession) run(args, chunks []string, before map[int]func()) int {
	h := v.h
	h.t.Helper()
	h.stdout.Reset()
	h.stderr.Reset()
	h.rec.reset()
	d := h.deps()
	d.Stdout = &v.screen
	d.Stdin = &sequence{chunks: chunks, before: before}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	code := cli.Execute(ctx, append([]string{"view"}, args...), d)
	h.stdout.WriteString(v.screen.String())
	if ctx.Err() != nil {
		h.t.Fatalf("nyx view %v did not finish; exit %d, screen %q", args, code, screenText(h.stdout.String()))
	}
	return code
}

// until is a hook that waits for cond to hold of the screen's text so far, then for the drawing
// to settle. It runs on the program's input goroutine, so it reports a timeout with Errorf.
func (v *viewSession) until(what string, cond func(text string) bool) func() {
	return func() {
		deadline := time.Now().Add(10 * time.Second)
		for !cond(screenText(v.screen.String())) {
			if time.Now().After(deadline) {
				v.h.t.Errorf("nyx view never showed %s; the screen:\n%q", what, screenText(v.screen.String()))
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		v.settle()
	}
}

// shows is a hook that waits until the screen has drawn text.
func (v *viewSession) shows(text string) func() {
	return v.until(fmt.Sprintf("%q", text), func(s string) bool { return strings.Contains(s, text) })
}

// settle waits until nothing has been drawn for 100 ms, up to two seconds.
func (v *viewSession) settle() {
	last, quiet := len(v.screen.String()), time.Now()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if n := len(v.screen.String()); n != last {
			last, quiet = n, time.Now()
		} else if time.Since(quiet) >= 100*time.Millisecond {
			return
		}
	}
}

// view runs nyx view with args and presses keys, the first only once the screen shows ready:
// text that only the read files put on screen, so the files have been read and are drawn.
func (h *harness) view(args []string, ready string, keys ...string) int {
	h.t.Helper()
	v := newViewSession(h)
	return v.run(args, keys, map[int]func(){0: v.shows(ready)})
}

// viewFailed runs nyx view with args where it must fail before it draws anything, bounded in
// case it draws instead, and checks the exit code, the empty stdout and the one error.
func viewFailed(t *testing.T, h *harness, want int, jsonMode bool, args ...string) failure {
	t.Helper()
	h.stdin = &sequence{chunks: []string{"q"}} // quits a viewer that opened when it should not
	code := h.execRootTimeout(append([]string{"view"}, jsonArgs(jsonMode, args...)...)...)
	if strings.Contains(h.stdout.String(), enterAlt) {
		t.Errorf("nyx view %v took the alternate screen before failing", args)
	}
	return h.failed(code, want, jsonMode)
}

// The alternate-screen sequences.
const (
	enterAlt = "\x1b[?1049h"
	leaveAlt = "\x1b[?1049l"
)

// writeResults writes dir/name for each name, with body, creating directories as needed.
func writeResults(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// scopeCSV is a scope.csv with one in-scope hostname row for each host.
func scopeCSV(hosts ...string) string {
	var b strings.Builder
	b.WriteString("type,value,source,current,first_seen,last_seen\n")
	for _, h := range hosts {
		b.WriteString("hostname," + h + ",input,true,2026-10-01,2026-10-31\n")
	}
	return b.String()
}

// resultsDir is a new directory holding scope.csv with hosts.
func resultsDir(t *testing.T, hosts ...string) string {
	t.Helper()
	dir := t.TempDir()
	writeResults(t, dir, map[string]string{"scope.csv": scopeCSV(hosts...)})
	return dir
}

// everyOutputFile writes each file nyx recon writes into dir, with its columns and one row of
// values made from its name, plus notes.txt for the Other tab and a real state database.
func everyOutputFile(t *testing.T, dir string) {
	t.Helper()
	files := map[string]string{"notes.txt": "a note kept beside the results\n"}
	for _, f := range output.Default() {
		stem := strings.TrimSuffix(strings.TrimSuffix(f.Name, ".csv"), ".txt")
		if f.Format == output.TXT {
			files[f.Name] = stem + "-1.example.com\n"
			continue
		}
		cells := make([]string, 0, len(f.Columns)+3)
		for _, c := range f.Columns {
			cells = append(cells, stem+"-"+c)
		}
		header := append(slices.Clone(f.Columns), "current", "first_seen", "last_seen")
		cells = append(cells, "true", "2026-10-01", "2026-10-31")
		files[f.Name] = strings.Join(header, ",") + "\n" + strings.Join(cells, ",") + "\n"
	}
	writeResults(t, dir, files)
	stateDB(t, dir)
}

// stateDB creates dir/.nyx/state.db as a real SQLite database in WAL mode, as a run leaves it.
func stateDB(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, ".nyx", "state.db")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"PRAGMA journal_mode=WAL", "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)", "INSERT INTO meta VALUES ('k', 'v')"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// listing is every entry under dir, dir included, with its mode, size and modification time.
func listing(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		out = append(out, fmt.Sprintf("%s %v %d %d", rel, info.Mode(), info.Size(), info.ModTime().UnixNano()))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// readBytes is the file's content.
func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// leftTheTerminal fails unless the alternate screen was entered and then left, with nothing
// drawn after it was left.
func leftTheTerminal(t *testing.T, out string) {
	t.Helper()
	enter, leave := strings.LastIndex(out, enterAlt), strings.LastIndex(out, leaveAlt)
	if enter < 0 || leave < enter {
		t.Fatalf("the alternate screen was not entered and then left:\n%q", out)
	}
	if rest := strings.TrimSpace(screenText(out[leave:])); rest != "" {
		t.Errorf("text was drawn after the alternate screen was left: %q", rest)
	}
}

// opened fails unless nyx view exited 0 with nothing on stderr.
func opened(t *testing.T, h *harness, code int) {
	t.Helper()
	if code != 0 {
		t.Fatalf("exit %d, want 0\nstderr %q\nscreen %q", code, h.stderr.String(), screenText(h.stdout.String()))
	}
	if h.stderr.Len() != 0 {
		t.Errorf("stderr %q", h.stderr.String())
	}
}

// With no argument, nyx view opens the working directory nyx is given.
func TestView_NoArgumentOpensTheWorkingDirectory(t *testing.T) {
	t.Parallel()
	h := viewHarness(t)
	h.cwd = resultsDir(t, "cwd-host.example.com")
	code := h.view(nil, "cwd-host.example.com", "q")
	opened(t, h, code)
}

// With no argument, nyx view opens the process's current directory.
func TestView_NoArgumentOpensTheCurrentDirectory(t *testing.T) {
	// Not parallel: t.Chdir changes the process's working directory.
	h := viewHarness(t)
	h.cwd = "" // nyx asks the process
	t.Chdir(resultsDir(t, "chdir-host.example.com"))
	code := h.view(nil, "chdir-host.example.com", "q")
	opened(t, h, code)
}

// One argument opens that directory, not the working directory.
func TestView_OneArgumentOpensThatDirectory(t *testing.T) {
	t.Parallel()
	h := viewHarness(t)
	h.cwd = resultsDir(t, "cwd-host.example.com")
	dir := resultsDir(t, "arg-host.example.com")
	code := h.view([]string{dir}, "arg-host.example.com", "q")
	opened(t, h, code)
	if strings.Contains(screenText(h.stdout.String()), "cwd-host.example.com") {
		t.Error("nyx view <dir> showed the working directory's results")
	}
}

// More than one argument is INVALID_INPUT (exit 2), before anything is drawn, in either output
// mode.
func TestView_TwoArgumentsExitTwo(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range []bool{false, true} {
		t.Run(fmt.Sprintf("json=%v", jsonMode), func(t *testing.T) {
			t.Parallel()
			h := viewHarness(t)
			f := viewFailed(t, h, 2, jsonMode, resultsDir(t, "a.example.com"), resultsDir(t, "b.example.com"))
			if f.code != "INVALID_INPUT" || f.hint != viewArgsHint || jsonMode && !f.hasInput("argument") {
				t.Errorf("error %+v: want INVALID_INPUT naming the arguments, with hint %q", f, viewArgsHint)
			}
		})
	}
}

// A directory of results opens whether it holds a CSV or only a TXT file.
func TestView_OpensAResultsDirectory(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		files map[string]string
		ready string
		keys  []string // pressed once ready, before q
		shown string
	}{
		{"only scope.csv", map[string]string{"scope.csv": scopeCSV("only-scope.example.com")}, "only-scope.example.com", nil, "only-scope.example.com"},
		// Scope is empty, so the viewer opens on its message and the file is on Hosts.
		{"only subdomains.txt", map[string]string{"subdomains.txt": "only-txt.example.com\n"}, "No files were written", []string{keyRight}, "only-txt.example.com"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := viewHarness(t)
			dir := t.TempDir()
			writeResults(t, dir, c.files)
			code := h.view([]string{dir}, c.ready, append(c.keys, "q")...)
			opened(t, h, code)
			if !strings.Contains(screenText(h.stdout.String()), c.shown) {
				t.Errorf("the screen does not show %s", c.shown)
			}
			for name := range c.files {
				if !strings.Contains(screenText(h.stdout.String()), name) {
					t.Errorf("the screen does not name %s", name)
				}
			}
		})
	}
}

// A results directory opens on itself, whatever its subdirectories hold; a directory that is not
// one, with one results subdirectory, opens that subdirectory.
func TestView_OpensItselfOrItsOneResultsSubdirectory(t *testing.T) {
	t.Parallel()
	t.Run("itself", func(t *testing.T) {
		t.Parallel()
		h := viewHarness(t)
		dir := resultsDir(t, "parent-host.example.com")
		writeResults(t, dir, map[string]string{
			"child/scope.csv": scopeCSV("child-host.example.com"),
			"other/scope.csv": scopeCSV("other-host.example.com"),
		})
		code := h.view([]string{dir}, "parent-host.example.com", "q")
		opened(t, h, code)
		text := screenText(h.stdout.String())
		for _, s := range []string{"child-host.example.com", "other-host.example.com", "enter Open"} {
			if strings.Contains(text, s) {
				t.Errorf("a results directory with results subdirectories drew %q", s)
			}
		}
	})
	t.Run("its one results subdirectory", func(t *testing.T) {
		t.Parallel()
		h := viewHarness(t)
		dir := t.TempDir()
		writeResults(t, dir, map[string]string{"only/scope.csv": scopeCSV("only-child.example.com"), "empty/README": "x\n"})
		code := h.view([]string{dir}, "only-child.example.com", "q")
		opened(t, h, code)
		if strings.Contains(screenText(h.stdout.String()), "enter Open") {
			t.Error("one results subdirectory showed the chooser")
		}
	})
}

// chooserParent is a directory with four results subdirectories, created out of name order:
// three hold scope.csv with <name>-host.example.com, and delta holds only .nyx/state.db. A
// fifth subdirectory holds no results.
func chooserParent(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"charlie", "alpha", "bravo"} {
		writeResults(t, dir, map[string]string{name + "/scope.csv": scopeCSV(name + "-host.example.com")})
	}
	writeResults(t, dir, map[string]string{"delta/.nyx/state.db": "", "echo-not-results/README": "x\n"})
	return dir
}

// chooserNames are the results subdirectories of chooserParent, in name order.
var chooserNames = []string{"alpha", "bravo", "charlie", "delta"}

// Several results subdirectories give a chooser in name order; enter opens the selected one,
// esc returns to the chooser, and q quits.
func TestView_ChooserOpensAndReturns(t *testing.T) {
	t.Parallel()
	h := viewHarness(t)
	v := newViewSession(h)
	dir := chooserParent(t)
	var openedName string
	openedHost := func(text string) bool {
		for _, n := range chooserNames[:3] {
			if strings.Contains(text, n+"-host.example.com") {
				openedName = n
				return true
			}
		}
		return false
	}
	backInTheChooser := func(text string) bool {
		if openedName == "" {
			return false
		}
		after := text[strings.LastIndex(text, openedName+"-host.example.com"):]
		for _, n := range chooserNames {
			if n != openedName && !strings.Contains(after, n) {
				return false
			}
		}
		return true
	}
	keys := []string{keyEnter, keyEsc, "q"}
	code := v.run([]string{dir}, keys, map[int]func(){
		0: v.shows("delta"),
		1: v.until("the opened directory's rows", openedHost),
		2: v.until("the chooser again", backInTheChooser),
	})
	opened(t, h, code)
	text := screenText(h.stdout.String())
	last := -1
	for _, n := range chooserNames {
		i := strings.Index(text, n)
		if i < 0 || i < last {
			t.Errorf("the chooser does not list %v in name order:\n%q", chooserNames, text)
			break
		}
		last = i
	}
	if strings.Contains(text, "echo-not-results") {
		t.Error("the chooser lists a subdirectory that holds no results")
	}
	hosts := 0
	for _, n := range chooserNames[:3] {
		if strings.Contains(text, n+"-host.example.com") {
			hosts++
		}
	}
	if hosts != 1 {
		t.Errorf("enter opened %d directories' results, want 1", hosts)
	}
}

// In the chooser, q, esc and ctrl+c each quit with exit 0.
func TestView_ChooserQuits(t *testing.T) {
	t.Parallel()
	for name, key := range map[string]string{"q": "q", "esc": keyEsc, "ctrl+c": keyCtrlC} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := viewHarness(t)
			code := h.view([]string{chooserParent(t)}, "delta", key)
			opened(t, h, code)
			leftTheTerminal(t, h.stdout.String())
		})
	}
}

// names reports whether msg names dir, as given or with its symbolic links resolved.
func names(msg, dir string) bool {
	if strings.Contains(msg, dir) {
		return true
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(dir))
	return err == nil && strings.Contains(msg, filepath.Join(parent, filepath.Base(dir)))
}

// A path that is missing, is not a directory, cannot be read or holds no results exits 3
// (NOT_FOUND), naming the directory, before anything is drawn.
func TestView_NoResultsExitsThree(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		path  func(t *testing.T) string
		exact bool // the directory was read, so the message is "no nyx recon results in <dir>"
	}{
		{"missing", func(t *testing.T) string { return filepath.Join(t.TempDir(), "no-such-dir") }, false},
		{"a regular file", func(t *testing.T) string {
			dir := t.TempDir()
			writeResults(t, dir, map[string]string{"scope.csv": scopeCSV("file.example.com")})
			return filepath.Join(dir, "scope.csv")
		}, false},
		{"unreadable", func(t *testing.T) string {
			if os.Geteuid() == 0 {
				t.Skip("root reads a directory with mode 000")
			}
			dir := resultsDir(t, "locked.example.com")
			if err := os.Chmod(dir, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			return dir
		}, false},
		{"empty", func(t *testing.T) string { return t.TempDir() }, true},
	} {
		for _, jsonMode := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s json=%v", c.name, jsonMode), func(t *testing.T) {
				t.Parallel()
				h := viewHarness(t)
				dir := c.path(t)
				f := viewFailed(t, h, 3, jsonMode, dir)
				if f.code != "NOT_FOUND" {
					t.Errorf("code %q, want NOT_FOUND", f.code)
				}
				if c.exact && f.msg != "no nyx recon results in "+dir {
					t.Errorf("message %q, want %q", f.msg, "no nyx recon results in "+dir)
				}
				if !c.exact && (!names(f.msg, dir) || !strings.HasPrefix(f.msg, "no nyx recon results in ") && !strings.HasPrefix(f.msg, "cannot read ")) {
					t.Errorf("message %q: want \"no nyx recon results in %s\" or \"cannot read %s: <reason>\"", f.msg, dir, dir)
				}
				if f.hint != viewNotFound {
					t.Errorf("hint %q, want %q", f.hint, viewNotFound)
				}
			})
		}
	}
}

// Without a terminal on stdin or on stdout, nyx view exits 2 and points to the files and to
// nyx recon export.
func TestView_NoTerminalExitsTwo(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name          string
		stdin, stdout bool
	}{{"stdin is not a terminal", false, true}, {"stdout is not a terminal", true, false}, {"neither is", false, false}} {
		for _, jsonMode := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s json=%v", c.name, jsonMode), func(t *testing.T) {
				t.Parallel()
				h := viewHarness(t)
				h.stdinTTY, h.stdoutTTY = c.stdin, c.stdout
				f := viewFailed(t, h, 2, jsonMode, resultsDir(t, "tty.example.com"))
				if f.code != "INVALID_INPUT" || f.msg != viewNoTerminal {
					t.Errorf("error %+v: want INVALID_INPUT %q", f, viewNoTerminal)
				}
				if !strings.Contains(f.hint, "nyx recon export") {
					t.Errorf("hint %q does not name nyx recon export", f.hint)
				}
			})
		}
	}
}

// The checks run in order: the arguments, then the terminal, then the directory.
func TestView_ChecksInOrder(t *testing.T) {
	t.Parallel()
	h := viewHarness(t)
	h.stdinTTY = false
	f := viewFailed(t, h, 2, true, resultsDir(t, "a.example.com"), resultsDir(t, "b.example.com"))
	if f.msg == viewNoTerminal || f.hint != viewArgsHint || !f.hasInput("argument") {
		t.Errorf("two arguments without a terminal: %+v, want the argument error", f)
	}
	f = viewFailed(t, h, 2, false, filepath.Join(t.TempDir(), "no-such-dir"))
	if f.code != "INVALID_INPUT" || f.msg != viewNoTerminal {
		t.Errorf("a missing directory without a terminal: %+v, want the terminal error", f)
	}
}

// A missing config file and an invalid one each leave nyx view working, with no hint about it.
func TestView_OpensWhateverTheConfigFile(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		set  func(t *testing.T, h *harness)
	}{
		{"missing", func(t *testing.T, h *harness) {
			if err := os.Remove(h.configFile()); err != nil {
				t.Fatal(err)
			}
		}},
		{"invalid", func(t *testing.T, h *harness) {
			writeFile(t, filepath.Dir(h.configFile()), "config.yaml", "keys: [\nbogus: 1\n")
		}},
		{"a directory in its place", func(t *testing.T, h *harness) {
			if err := os.Remove(h.configFile()); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(h.configFile(), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := viewHarness(t)
			c.set(t, h)
			code := h.view([]string{resultsDir(t, "config.example.com")}, "config.example.com", "q")
			opened(t, h, code)
		})
	}
}

// A session that visits every tab, opens a row's detail, re-reads the files with r and opens the
// key list changes nothing in the directory, the state database included, and contacts nothing.
func TestView_ChangesNothingAndContactsNothing(t *testing.T) {
	t.Parallel()
	h := viewHarness(t)
	dir := t.TempDir()
	everyOutputFile(t, dir)
	before, db := listing(t, dir), readBytes(t, filepath.Join(dir, ".nyx", "state.db"))
	// Down past scope.csv's group heading to its row, its detail, every tab and back to Scope,
	// then r once a row has been added to scope.csv, then the key list.
	keys := []string{keyDown, keyDown, keyEnter}
	keys = append(keys, slices.Repeat([]string{keyRight}, 8)...)
	reread := len(keys)
	keys = append(keys, "r", "?", "?", "q")
	v := newViewSession(h)
	var rereadShown bool
	code := v.run([]string{dir}, keys, map[int]func(){
		0: v.shows("scope-value"),
		reread: func() {
			v.settle()
			addRow(t, filepath.Join(dir, "scope.csv"), "scope-value", "reread.example.com")
			// The test's own change is the directory's state from here.
			before = listing(t, dir)
		},
		reread + 1: func() {
			rereadShown = strings.Contains(frameText(v.waitShows("reread.example.com")), "reread.example.com")
		},
		len(keys) - 1: v.settle,
	})
	opened(t, h, code)
	text := screenText(h.stdout.String())
	// The session opened a row's detail. Every file is read at open and again by r, whatever
	// tabs are visited, so the checks below cover all of them.
	if !strings.Contains(text, "last_seen:") {
		t.Error("the session never drew a row's detail")
	}
	if !rereadShown {
		t.Error("r never showed the row added to scope.csv, so the files were not read again")
	}
	if after := listing(t, dir); !slices.Equal(before, after) {
		t.Errorf("the directory changed:\nbefore %q\nafter  %q", before, after)
	}
	if after := readBytes(t, filepath.Join(dir, ".nyx", "state.db")); !bytes.Equal(db, after) {
		t.Errorf("the state database changed: %d bytes before, %d after", len(db), len(after))
	}
	if n := h.network(); n != 0 {
		t.Errorf("nyx view reached a network canary %d times", n)
	}
}

// nyx view opens, and r re-reads the files, while a run holds the engagement's lock, and the
// lock stays held.
func TestView_OpensWhileTheEngagementIsLocked(t *testing.T) {
	t.Parallel()
	h := viewHarness(t)
	dir := resultsDir(t, "locked-run.example.com")
	stateDB(t, dir)
	lockPath := filepath.Join(dir, ".nyx", "lock")
	lock, err := flock.Try(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Release() })
	before := listing(t, dir)
	v := newViewSession(h)
	var rereadShown bool
	code := v.run([]string{dir}, []string{"r", "q"}, map[int]func(){
		0: func() {
			v.shows("locked-run.example.com")()
			addRow(t, filepath.Join(dir, "scope.csv"), "locked-run.example.com", "locked-reread.example.com")
			before = listing(t, dir) // the test's own change is the directory's state from here
		},
		1: func() {
			rereadShown = strings.Contains(frameText(v.waitShows("locked-reread.example.com")), "locked-reread.example.com")
		},
	})
	opened(t, h, code)
	if !rereadShown {
		t.Error("r never showed the row added to scope.csv while the engagement was locked")
	}
	if again, err := flock.Try(lockPath); err == nil {
		_ = again.Release()
		t.Error("the engagement's lock is no longer held after nyx view")
	}
	if after := listing(t, dir); !slices.Equal(before, after) {
		t.Errorf("the directory changed:\nbefore %q\nafter  %q", before, after)
	}
}

// A state database that cannot be opened does not stop nyx view, as it never opens it.
func TestView_OpensWithAnUnreadableStateDatabase(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root reads a file with mode 000")
	}
	h := viewHarness(t)
	dir := resultsDir(t, "sealed-db.example.com")
	db := stateDB(t, dir)
	if err := os.Chmod(db, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(db, 0o600) })
	code := h.view([]string{dir}, "sealed-db.example.com", "q")
	opened(t, h, code)
}

// The viewer never reads the files again on its own: a change made while nyx view is open is not
// shown, even after leaving the tab and coming back. Only r reads them again.
func TestView_ShowsTheFilesAsTheyWereWhenOpened(t *testing.T) {
	t.Parallel()
	h := viewHarness(t)
	dir := resultsDir(t, "a.example.com", "b.example.com", "c.example.com")
	v := newViewSession(h)
	keys := []string{keyRight, keyLeft, "q"}
	code := v.run([]string{dir}, keys, map[int]func(){
		0: func() {
			v.shows("c.example.com")()
			writeResults(t, dir, map[string]string{"scope.csv": scopeCSV("a.example.com", "b.example.com", "c.example.com",
				"late-1.example.com", "late-2.example.com")})
		},
		2: v.settle,
	})
	opened(t, h, code)
	text := screenText(h.stdout.String())
	if !regexp.MustCompile(`(^|[^0-9])3 *rows`).MatchString(text) {
		t.Errorf("scope.csv's heading never showed 3 rows:\n%q", text)
	}
	if regexp.MustCompile(`(^|[^0-9])5 *rows`).MatchString(text) || strings.Contains(text, "late-1.example.com") {
		t.Errorf("a change made after opening was drawn:\n%q", text)
	}
}

// q and ctrl+c exit 0, and the terminal is given back with nothing of the viewer drawn after.
func TestView_QuitExitsZeroAndGivesBackTheTerminal(t *testing.T) {
	t.Parallel()
	for name, key := range map[string]string{"q": "q", "ctrl+c": keyCtrlC} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := viewHarness(t)
			code := h.view([]string{resultsDir(t, "quit.example.com")}, "quit.example.com", key)
			opened(t, h, code)
			leftTheTerminal(t, h.stdout.String())
		})
	}
}

// The root help lists nyx view with its directory argument and its first example; its own help
// works without a terminal, gives both examples, describes the argument and names the ? key.
func TestView_HelpDescribesTheCommand(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if code := h.execRoot("--help"); code != 0 {
		t.Fatalf("nyx --help: exit %d, stderr %q", code, h.stderr.String())
	}
	root := h.stdout.String()
	for _, want := range []string{"nyx view [directory]", "Example: nyx view"} {
		if !strings.Contains(root, want) {
			t.Errorf("the root help does not hold %q", want)
		}
	}
	if code := h.execRoot("view", "--help"); code != 0 {
		t.Fatalf("nyx view --help: exit %d, stderr %q", code, h.stderr.String())
	}
	own := h.stdout.String()
	for _, want := range []string{"nyx view [directory]", "  nyx view\n", "  nyx view ./output/acme", "current directory"} {
		if !strings.Contains(own, want) {
			t.Errorf("nyx view --help does not hold %q", want)
		}
	}
	if !regexp.MustCompile("(^|[\\s`'\"(])\\?([\\s`'\"),.]|$)").MatchString(own) {
		t.Error("nyx view --help does not name the ? key")
	}
	if flat := strings.Join(strings.Fields(own), " "); strings.Contains(flat, "once, when it opens") {
		t.Error("nyx view --help still says the files are read once, when it opens, though r reads them again")
	}
	if t.Failed() {
		t.Logf("nyx view --help:\n%s", own)
	}
	if h.stderr.Len() != 0 {
		t.Errorf("stderr %q", h.stderr.String())
	}
}

// Completion offers directories for nyx view's argument, and nothing after it.
func TestView_CompletionOffersDirectories(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	for _, c := range []struct {
		args      []string
		directive string
	}{
		{[]string{"view", ""}, ":16"},
		{[]string{"view", "some-dir", ""}, ":4"},
	} {
		got, directive := completions(t, h, c.args...)
		if len(got) != 0 || directive != c.directive {
			t.Errorf("%q: offered %q with directive %s, want nothing with %s", c.args, got, directive, c.directive)
		}
	}
	h.untouched()
}

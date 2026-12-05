package ghauth

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
)

// scripts is the directory TestMain fills with fake gh programs, one directory per fake, so a
// test puts a fake on the PATH by naming its directory.
var scripts string

// marker is text the fakes write; it must never reach a Result's Problem.
const marker = "MARKER-gh-raw-output"

// recorder makes a fake write what it was given to files beside $NYXGH_REC: its $0, its
// arguments (one per line), selected environment variables, and whether stdin was at EOF. It uses
// only shell builtins, because the PATH a test gives holds nothing but fake gh directories.
const recorder = `printf '%s\n' "$0" > "$NYXGH_REC.zero"
printf '%s\n' "$*" >> "$NYXGH_REC.calls"
: > "$NYXGH_REC.args"
for a in "$@"; do printf '%s\n' "$a" >> "$NYXGH_REC.args"; done
{
  printf 'GH_NO_UPDATE_NOTIFIER=%s\n' "${GH_NO_UPDATE_NOTIFIER-<unset>}"
  printf 'GH_NO_EXTENSION_UPDATE_NOTIFIER=%s\n' "${GH_NO_EXTENSION_UPDATE_NOTIFIER-<unset>}"
  printf 'GH_PROMPT_DISABLED=%s\n' "${GH_PROMPT_DISABLED-<unset>}"
  printf 'GH_TELEMETRY=%s\n' "${GH_TELEMETRY-<unset>}"
  printf 'GH_TOKEN=%s\n' "${GH_TOKEN-<unset>}"
  printf 'GH_CONFIG_DIR=%s\n' "${GH_CONFIG_DIR-<unset>}"
} > "$NYXGH_REC.env"
if IFS= read -r line || [ -n "$line" ]; then printf 'data' > "$NYXGH_REC.stdin"; else printf 'eof' > "$NYXGH_REC.stdin"; fi
`

// oldGH answers like a gh older than 2.103: it rejects --no-refresh as cobra does (F4).
const oldGH = `for a in "$@"; do
  if [ "$a" = --no-refresh ]; then printf 'unknown flag: --no-refresh\n\nUsage:  gh auth token [flags]\n' >&2; exit 1; fi
done
`

// shebang starts every runnable fake. Its second line ends a warm-up run (see warmFakes) before
// the fake does or writes anything; no test sets NYXGH_WARM.
const shebang = "#!/bin/sh\n[ \"$NYXGH_WARM\" = 1 ] && exit 0\n"

// fakes maps a directory name under scripts to the body of its gh, after shebang.
var fakes = map[string]string{
	"record":       recorder + "printf 'rec-token\\n'\n",
	"first":        recorder + "printf 'first-token\\n'\n",
	"second":       "printf 'second-token\\n'\n",
	"lf":           "printf 'tok-lf\\n'\n",
	"crlf":         "printf 'tok-crlf\\r\\n'\n",
	"punct":        "printf 'ghp_A9-._~!#$%%^&*()+=\\n'\n",
	"stderr-ok":    "printf '" + marker + " warning\\n' >&2\nprintf 'tok-stderr\\n'\n",
	"max":          "printf '" + strings.Repeat("a", 1024) + "\\n'\n",
	"two-lines":    "printf 'tok\\n" + marker + "\\n'\n",
	"double-lf":    "printf 'tok\\n\\n'\n",
	"empty":        "exit 0\n",
	"newline-only": "printf '\\n'\n",
	"stderr-only":  "printf '" + marker + "\\n' >&2\n",
	"space":        "printf 'tok " + marker + "\\n'\n",
	"control":      "printf 'tok\\033" + marker + "\\n'\n",
	"too-long":     "printf '" + strings.Repeat("a", 1025) + "\\n'\n",
	"non-ascii":    "printf 'tok\\303\\266\\n'\n",
	"signed-out":   "printf 'no oauth token found for github.com\\n' >&2\nexit 1\n",
	"exit4":        "printf '" + marker + "\\n' >&2\nexit 4\n",
	"exit1":        "printf '" + marker + " out\\n'\nprintf '" + marker + " err\\n' >&2\nexit 1\n",
	"exit7":        "printf '" + marker + "\\n' >&2\nexit 7\n",
	"signal":       "printf '" + marker + "\\n' >&2\nkill -KILL $$\n/bin/sleep 5\n",
	"old":          recorder + oldGH + "printf 'old-token\\n'\n",
	"old-out":      recorder + oldGH + "printf 'no oauth token found for github.com\\n' >&2\nexit 1\n",
	"old-always":   recorder + "printf 'unknown flag: --no-refresh\\n' >&2\nexit 1\n",
	"other-flag":   recorder + "printf 'unknown flag: --hostname\\n' >&2\nexit 1\n",
	"out-calls":    recorder + "printf 'no oauth token found for github.com\\n' >&2\nexit 1\n",
	"exit7-calls":  recorder + "exit 7\n",
	"unknown-ok":   recorder + "printf 'unknown flag: --no-refresh\\n' >&2\nprintf 'ok-token\\n'\n",
	"old-slow":     recorder + "/bin/sleep 0.6\n" + oldGH + "printf 'slow-token\\n'\n",
	"sleep":        "exec /bin/sleep 30\n",
	"hold-killed":  "printf started > \"$NYXGH_REC.started\"\n/bin/sleep 10 &\nexec /bin/sleep 30\n",
	"hold-exited":  "printf started > \"$NYXGH_REC.started\"\nprintf 'hold-token\\n'\n/bin/sleep 10 &\nexit 0\n",
	"cwd":          "printf ran > \"$NYXGH_REC.cwd\"\nprintf 'cwd-token\\n'\n",
}

// TestMain writes every fake before any test runs: writing an executable while another goroutine
// forks gives ETXTBSY on Linux (Go issue 22315).
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "nyx-ghauth-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	scripts = dir
	if err := writeFakes(dir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	warmFakes(dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func writeFakes(dir string) error {
	write := func(path, body string, mode os.FileMode) error {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		return os.WriteFile(path, []byte(body), mode)
	}
	for name, body := range fakes {
		if err := write(filepath.Join(dir, name, "gh"), shebang+body, 0o755); err != nil {
			return err
		}
	}
	steps := []error{
		// A gh that can't be run: not executable, a directory, or only reachable as gh.exe.
		write(filepath.Join(dir, "noexec", "gh"), "#!/bin/sh\nprintf 'noexec-token\\n'\n", 0o644),
		os.MkdirAll(filepath.Join(dir, "dir", "gh"), 0o755),
		write(filepath.Join(dir, "exe", "gh.exe"), "#!/bin/sh\nprintf 'exe-token\\n'\n", 0o755),
		// A directory with other programs and no gh.
		write(filepath.Join(dir, "none", "git"), "#!/bin/sh\nprintf 'git-token\\n'\n", 0o755),
		// A gh that is a symlink to a program of another name, as Homebrew and snap install it.
		write(filepath.Join(dir, "targets", "real-gh"), shebang+recorder+"printf 'link-token\\n'\n", 0o755),
		os.MkdirAll(filepath.Join(dir, "link"), 0o755),
		os.Symlink(filepath.Join(dir, "targets", "real-gh"), filepath.Join(dir, "link", "gh")),
		os.MkdirAll(filepath.Join(dir, "broken"), 0o755),
		os.Symlink(filepath.Join(dir, "targets", "no-such-gh"), filepath.Join(dir, "broken", "gh")),
		// A gh whose interpreter does not exist, so it can't be started.
		write(filepath.Join(dir, "bad-interp", "gh"), "#!/nonexistent/nyx-test-sh\nprintf 'x\\n'\n", 0o755),
	}
	for _, err := range steps {
		if err != nil {
			return err
		}
	}
	return nil
}

// warmFakes runs every runnable fake once, all at once and with no time limit, so each test's
// run of one is not its first. macOS checks a newly written executable the first time it is run,
// which takes a tenth of a second on an idle machine and several seconds while every package's
// tests run at once: longer than the budgets the tests give gh. A warm-up run exits at once (see
// shebang), so it records nothing.
func warmFakes(dir string) {
	paths := []string{filepath.Join(dir, "link", "gh")}
	for name := range fakes {
		paths = append(paths, filepath.Join(dir, name, "gh"))
	}
	var wg sync.WaitGroup
	for _, p := range paths {
		wg.Go(func() {
			cmd := exec.Command(p)
			cmd.Env = []string{"NYXGH_WARM=1"}
			_ = cmd.Run() // a fake that fails here fails its test too, with a message of its own
		})
	}
	wg.Wait()
}

// fake is the directory holding the named fake gh.
func fake(name string) string { return filepath.Join(scripts, name) }

// world is one lookup's environment: a PATH and a place for the recorder's files.
type world struct {
	t   *testing.T
	rec string
}

func newWorld(t *testing.T) world {
	t.Helper()
	return world{t: t, rec: filepath.Join(t.TempDir(), "rec")}
}

// env gives the lookup the PATH made of dirs, $NYXGH_REC and any extra NAME=value entries.
func (w world) env(dirs []string, extra ...string) config.Env {
	return append(config.Env{"PATH=" + strings.Join(dirs, ":"), "NYXGH_REC=" + w.rec}, extra...)
}

// read returns a recorder file's contents, or "" (and false) if the fake never wrote it.
func (w world) read(suffix string) (string, bool) {
	w.t.Helper()
	b, err := os.ReadFile(w.rec + "." + suffix)
	if os.IsNotExist(err) {
		return "", false
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return string(b), true
}

// calls returns the argument lists of each run of a recording fake, in order.
func (w world) calls() []string {
	w.t.Helper()
	s, _ := w.read("calls")
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")[:strings.Count(s, "\n")]
}

// testBudget is the budget for a gh that is meant to answer. It is generous so that a loaded
// machine is not taken for a timeout; the tests of the timeout give a budget of their own.
const testBudget = 15 * time.Second

func run(t *testing.T, env config.Env) Result {
	t.Helper()
	return lookup(context.Background(), env, testBudget)
}

func wantSignedIn(t *testing.T, r Result, token string) {
	t.Helper()
	if r.State != SignedIn || r.Token.Reveal() != token || r.Problem != "" {
		t.Errorf("got %s, want SignedIn with token %q and no problem", describe(r), token)
	}
}

func wantState(t *testing.T, r Result, s State) {
	t.Helper()
	if r.State != s || r.Token != "" || r.Problem != "" {
		t.Errorf("got %s, want state %d with no token or problem", describe(r), s)
	}
}

func wantFailed(t *testing.T, r Result, problem string) {
	t.Helper()
	if r.State != Failed || r.Token != "" || r.Problem != problem {
		t.Errorf("got %s, want Failed with problem %q and no token", describe(r), problem)
	}
	if strings.Contains(r.Problem, marker) || strings.Contains(strings.ToLower(r.Problem), "unknown flag") ||
		strings.Contains(r.Problem, "oauth") {
		t.Errorf("problem %q holds text gh wrote", r.Problem)
	}
}

func describe(r Result) string {
	return fmt.Sprintf("state %d, token %q, problem %q", r.State, r.Token.Reveal(), r.Problem)
}

func TestLookupBudgetIs15Seconds(t *testing.T) {
	t.Parallel()
	if lookupBudget != 15*time.Second {
		t.Errorf("lookupBudget = %v, want 15s", lookupBudget)
	}
}

// Lookup is lookup with the 15-second budget.
func TestLookupRunsGH(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	r := Lookup(context.Background(), w.env([]string{fake("record")}))
	wantSignedIn(t, r, "rec-token")
	if got := fmt.Sprintf("%v %+v %#v", r, r, r); strings.Contains(got, "rec-token") {
		t.Errorf("formatting the result shows the token: %s", got)
	}
}

// B1, D2: only a regular, executable file named exactly gh, in an absolute PATH entry, counts.
func TestPathSearch(t *testing.T) {
	t.Parallel()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(cwd, fake("first"))
	if err != nil || filepath.IsAbs(rel) {
		t.Fatalf("no relative path from %s to %s: %v", cwd, fake("first"), err)
	}
	cases := []struct {
		name  string
		path  []string
		token string // "" means Missing
	}{
		{"no PATH entries", nil, ""},
		{"no gh on the PATH", []string{fake("none")}, ""},
		{"non-executable gh", []string{fake("noexec")}, ""},
		{"non-executable gh is skipped", []string{fake("noexec"), fake("second")}, "second-token"},
		{"directory named gh", []string{fake("dir")}, ""},
		{"directory named gh is skipped", []string{fake("dir"), fake("second")}, "second-token"},
		{"gh.exe alone", []string{fake("exe")}, ""},
		{"gh.exe is not gh", []string{fake("exe"), fake("second")}, "second-token"},
		{"broken symlink", []string{fake("broken")}, ""},
		{"relative entry", []string{rel}, ""},
		{"relative entry is skipped", []string{rel, fake("second")}, "second-token"},
		{"empty entries are skipped", []string{"", fake("none"), "", fake("second"), ""}, "second-token"},
		{"first match wins", []string{fake("none"), fake("first"), fake("second")}, "first-token"},
		{"first match wins, reversed", []string{fake("second"), fake("first")}, "second-token"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			r := run(t, w.env(c.path))
			if c.token == "" {
				wantState(t, r, Missing)
			} else {
				wantSignedIn(t, r, c.token)
			}
			if _, ran := w.read("calls"); ran != (c.token == "first-token") {
				t.Errorf("the relative or first fake ran = %v, want %v", ran, c.token == "first-token")
			}
		})
	}
}

// B1, D2: a lookup with no PATH at all finds nothing.
func TestPathUnset(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	wantState(t, run(t, config.Env{"NYXGH_REC=" + w.rec, "HOME=" + t.TempDir()}), Missing)
}

// D2: a gh in the working directory is not run through an empty or "." entry. It changes the
// working directory (t.Chdir), so it can't run in parallel.
func TestPathSkipsWorkingDirectory(t *testing.T) {
	t.Chdir(fake("cwd"))
	for _, path := range []string{"", ":", ".", "./", "::.", ".:" + fake("second"), ":" + fake("second")} {
		w := newWorld(t)
		r := lookup(context.Background(), config.Env{"PATH=" + path, "NYXGH_REC=" + w.rec}, testBudget)
		if strings.Contains(path, fake("second")) {
			wantSignedIn(t, r, "second-token")
		} else {
			wantState(t, r, Missing)
		}
		if _, ran := w.read("cwd"); ran {
			t.Errorf("PATH=%q ran the gh in the working directory", path)
		}
	}
}

// D2: a gh that is a symlink is run by the path the PATH gave, not by the symlink's target.
func TestPathSymlinkRunsPathEntry(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	wantSignedIn(t, run(t, w.env([]string{fake("link")})), "link-token")
	zero, ok := w.read("zero")
	if want := filepath.Join(fake("link"), "gh") + "\n"; !ok || zero != want {
		t.Errorf("the script's $0 = %q (written %v), want %q", zero, ok, want)
	}
}

// B4, D2: nyx asks only for the token it holds, for github.com, without a refresh, with stdin
// empty, and runs the path it found.
func TestArgumentsAndStdin(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	wantSignedIn(t, run(t, w.env([]string{fake("record")})), "rec-token")
	args, _ := w.read("args")
	if want := "auth\ntoken\n--hostname\ngithub.com\n--no-refresh\n"; args != want {
		t.Errorf("gh's arguments = %q, want %q", args, want)
	}
	if calls := w.calls(); len(calls) != 1 {
		t.Errorf("gh ran %d times (%q), want once", len(calls), calls)
	}
	if stdin, ok := w.read("stdin"); !ok || stdin != "eof" {
		t.Errorf("gh's stdin = %q (recorded %v), want it at EOF", stdin, ok)
	}
	if zero, _ := w.read("zero"); zero != filepath.Join(fake("record"), "gh")+"\n" {
		t.Errorf("gh's $0 = %q, want the path on the PATH", zero)
	}
}

// B4, D2: the four overrides keep gh quiet and win over the caller's values; everything else
// passes through.
func TestEnvironment(t *testing.T) {
	t.Parallel()
	overrides := []string{
		"GH_NO_UPDATE_NOTIFIER=1", "GH_NO_EXTENSION_UPDATE_NOTIFIER=1",
		"GH_PROMPT_DISABLED=1", "GH_TELEMETRY=off",
	}
	cases := []struct {
		name  string
		extra []string
	}{
		{"caller sets none", []string{"GH_TOKEN=caller-gh-token", "GH_CONFIG_DIR=/nyx-test/gh-config"}},
		{"caller conflicts", []string{
			"GH_NO_UPDATE_NOTIFIER=0", "GH_NO_EXTENSION_UPDATE_NOTIFIER=", "GH_PROMPT_DISABLED=0",
			"GH_TELEMETRY=on", "GH_TOKEN=caller-gh-token", "GH_CONFIG_DIR=/nyx-test/gh-config",
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			wantSignedIn(t, run(t, w.env([]string{fake("record")}, c.extra...)), "rec-token")
			got, _ := w.read("env")
			lines := strings.Split(got, "\n")
			for _, want := range append(overrides, "GH_TOKEN=caller-gh-token", "GH_CONFIG_DIR=/nyx-test/gh-config") {
				if !slices.Contains(lines, want) {
					t.Errorf("gh's environment lacks %s; it recorded:\n%s", want, got)
				}
			}
		})
	}
}

// B1, B3, D4: how gh's answer is classified.
func TestClassification(t *testing.T) {
	t.Parallel()
	const notToken = "printed something other than a single token"
	cases := []struct {
		fake    string
		state   State
		token   string
		problem string
	}{
		{"lf", SignedIn, "tok-lf", ""},
		{"crlf", SignedIn, "tok-crlf", ""},
		{"punct", SignedIn, "ghp_A9-._~!#$%^&*()+=", ""},
		{"stderr-ok", SignedIn, "tok-stderr", ""},
		{"max", SignedIn, strings.Repeat("a", 1024), ""},
		{"two-lines", Failed, "", notToken},
		{"double-lf", Failed, "", notToken},
		{"empty", Failed, "", notToken},
		{"newline-only", Failed, "", notToken},
		{"stderr-only", Failed, "", notToken},
		{"space", Failed, "", notToken},
		{"control", Failed, "", notToken},
		{"too-long", Failed, "", notToken},
		{"non-ascii", Failed, "", notToken},
		{"signed-out", SignedOut, "", ""},
		{"exit4", SignedOut, "", ""},
		{"exit1", Failed, "", "exited with status 1"},
		{"exit7", Failed, "", "exited with status 7"},
		{"signal", Failed, "", "was stopped by a signal"},
		{"bad-interp", Failed, "", "could not be started"},
	}
	for _, c := range cases {
		t.Run(c.fake, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			r := run(t, w.env([]string{fake(c.fake)}))
			switch c.state {
			case SignedIn:
				wantSignedIn(t, r, c.token)
			case Failed:
				wantFailed(t, r, c.problem)
			default:
				wantState(t, r, c.state)
			}
		})
	}
}

// D3: a gh that rejects --no-refresh is run once more without it, and that answer is final; no
// other failure is retried.
func TestOldGHRetry(t *testing.T) {
	t.Parallel()
	const withFlag, without = "auth token --hostname github.com --no-refresh", "auth token --hostname github.com"
	cases := []struct {
		fake  string
		calls []string
		check func(*testing.T, Result)
	}{
		{"old", []string{withFlag, without}, func(t *testing.T, r Result) { wantSignedIn(t, r, "old-token") }},
		{"old-out", []string{withFlag, without}, func(t *testing.T, r Result) { wantState(t, r, SignedOut) }},
		{"old-always", []string{withFlag, without}, func(t *testing.T, r Result) { wantFailed(t, r, "exited with status 1") }},
		{"other-flag", []string{withFlag}, func(t *testing.T, r Result) { wantFailed(t, r, "exited with status 1") }},
		{"out-calls", []string{withFlag}, func(t *testing.T, r Result) { wantState(t, r, SignedOut) }},
		{"exit7-calls", []string{withFlag}, func(t *testing.T, r Result) { wantFailed(t, r, "exited with status 7") }},
		{"unknown-ok", []string{withFlag}, func(t *testing.T, r Result) { wantSignedIn(t, r, "ok-token") }},
	}
	for _, c := range cases {
		t.Run(c.fake, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			c.check(t, run(t, w.env([]string{fake(c.fake)})))
			if got := w.calls(); !slices.Equal(got, c.calls) {
				t.Errorf("gh ran with %q, want %q", got, c.calls)
			}
		})
	}
}

// D3, D5: the retry gets what is left of the one budget, not a budget of its own. Each attempt
// fits in the budget; both together don't.
func TestOldGHRetrySharesDeadline(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	r := lookup(context.Background(), w.env([]string{fake("old-slow")}), time.Second)
	wantFailed(t, r, "timed out after 1s")
}

// D5: a gh that doesn't answer within the budget is killed and reported as timed out.
func TestTimeout(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	start := time.Now()
	r := lookup(context.Background(), w.env([]string{fake("sleep")}), time.Second)
	if took := time.Since(start); took > 4*time.Second {
		t.Errorf("lookup took %v with a 1s budget", took)
	}
	wantFailed(t, r, "timed out after 1s")
}

// A caller's deadline shorter than the budget is reported as a time-out without the budget, which
// is not the limit that ran out.
func TestCallerDeadline(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	r := lookup(ctx, w.env([]string{fake("sleep")}), lookupBudget)
	wantFailed(t, r, "timed out")
}

// D4, D5: an interrupt ends the wait promptly and is reported as cancelled, not as gh's exit.
func TestCancel(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan Result, 1)
	go func() { done <- lookup(ctx, w.env([]string{fake("sleep")}), lookupBudget) }()
	time.Sleep(300 * time.Millisecond)
	cancel()
	select {
	case r := <-done:
		wantFailed(t, r, "cancelled")
	case <-time.After(3 * time.Second):
		t.Fatal("lookup still waiting 3s after its context was cancelled")
	}
}

// D5: a grandchild that holds gh's stdout open, as gh.exe under a WSL wrapper may, keeps lookup
// waiting no longer than WaitDelay (1s), whether gh is killed or exits.
func TestGrandchildHoldingPipes(t *testing.T) {
	t.Parallel()
	t.Run("gh killed at the deadline", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		start := time.Now()
		r := lookup(context.Background(), w.env([]string{fake("hold-killed")}), time.Second)
		if took := time.Since(start); took > 4*time.Second {
			t.Errorf("lookup took %v with a 1s budget and a 1s WaitDelay", took)
		}
		if _, ok := w.read("started"); !ok {
			t.Error("the fake gh never ran")
		}
		wantFailed(t, r, "timed out after 1s")
	})
	t.Run("gh exits", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		start := time.Now()
		lookup(context.Background(), w.env([]string{fake("hold-exited")}), lookupBudget)
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("lookup took %v after gh exited, past a 1s WaitDelay", took)
		}
		if _, ok := w.read("started"); !ok {
			t.Error("the fake gh never ran")
		}
	})
}

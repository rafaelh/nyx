package cli_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// The error has one exact layout in each mode.
func TestContract_ErrorLayout(t *testing.T) {
	t.Parallel()
	const msg = `invalid domain "co.uk": it is a public suffix, not a registrable domain`
	h := clitest.New(t, testkit.Noop())
	h.Failed(h.Recon("co.uk"), 2, false)
	if got, want := h.Stderr.String(), "error: "+msg+" (INVALID_INPUT)\nhint: nyx recon --help\n"; got != want {
		t.Errorf("human error:\n got %q\nwant %q", got, want)
	}
	h.Failed(h.Recon("co.uk", "--json"), 2, true)
	if got, want := h.Stderr.String(), `{"error":"invalid domain \"co.uk\": it is a public suffix, not a registrable domain","code":"INVALID_INPUT","hint":"nyx recon --help","input":{"domain":["co.uk"]},"transient":false}`+"\n"; got != want {
		t.Errorf("JSON error:\n got %s\nwant %s", got, want)
	}

	// Preserve characters without HTML escaping.
	h.Failed(h.Recon("a<b>&c.com", "--json"), 2, true)
	if !strings.Contains(h.Stderr.String(), `"input":{"domain":["a<b>&c.com"]}`) {
		t.Errorf("JSON error escapes HTML: %s", h.Stderr.String())
	}

	// LOCKED is retryable and names no invalid input, so its JSON input is null.
	if code := h.Recon("a.com"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	eng, err := engagement.Open(h.Engagement("a.com"), engagement.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	f := h.Failed(h.Recon("-e", "a.com", "--json"), 1, true)
	if f.Code != "LOCKED" || !f.Transient {
		t.Errorf("%+v", f)
	}
	if !strings.HasSuffix(h.Stderr.String(), `,"code":"LOCKED","hint":"another run holds this engagement; wait for it to finish, or use another -e","input":null,"transient":true}`+"\n") {
		t.Errorf("hint, input and transient: %s", h.Stderr.String())
	}
	f = h.Failed(h.Recon("-e", "a.com"), 1, false)
	if f.Hint != "another run holds this engagement; wait for it to finish, or use another -e" || f.Code != "LOCKED" || !f.Transient {
		t.Errorf("%+v", f)
	}
}

// --json applies even when the arguments fail to parse, wherever it is.
func TestContract_JSONModeWhenParsingFails(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"recon", "--bogus", "--json"},
		{"--json", "recon", "--bogus"},
		{"-J", "recon", "a.com", "--bogus"},
		{"recon", "-qJ", "--bogus"},
		{"recon", "--json=true", "--bogus"},
		{"recon", "export", "--bogus", "-J"},
	} {
		h := clitest.New(t, testkit.Noop())
		f := h.Failed(h.Run(args...), 2, true)
		if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "--bogus") || !slices.Equal(f.InputOf("flag"), []string{"--bogus"}) {
			t.Errorf("nyx %v: %+v", args, f)
		}
		h.Untouched()
	}
	// --json=false and a --json after -- leave the error in human mode.
	for _, args := range [][]string{{"recon", "--json=false", "--bogus"}, {"recon", "--bogus", "--", "--json"}} {
		h := clitest.New(t, testkit.Noop())
		h.Failed(h.Run(args...), 2, false)
	}
}

// Fatal JSON recon failures leave stdout empty; completed runs emit one envelope.
func TestContract_FailedRunWritesNothingToStdout(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	h.Failed(h.Recon("--json", "--cidr", "10.0.0.0/16", "--netblock-limit", "1000"), 2, true)
	if f := h.TheError(true); f.Code != "INVALID_INPUT" {
		t.Errorf("%+v", f)
	}
	if len(clitest.OfType(h.Events(), "run_start")) != 1 {
		t.Error("the run started, so the tap saw its run_start event")
	}
	// A successful run ends with the envelope and exit code 0.
	h = clitest.New(t, testkit.Noop())
	if code := h.Recon("--json", "a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	h.Envelope()
}

// An API key in the config file never reaches the error, in either mode, also
// when the configuration fails to load.
func TestContract_KeysAreMaskedInTheError(t *testing.T) {
	t.Parallel()
	const fakeKey, otherKey = "fakesecret4242", "othersecret777"
	for _, jsonMode := range []bool{false, true} {
		for _, broken := range []bool{false, true} {
			h := clitest.New(t, testkit.Noop())
			cfg := clitest.WriteFile(t, t.TempDir(), "config.yaml", "keys:\n  fake: "+fakeKey+"\n  other: "+otherKey+"\n")
			args := []string{"--config", cfg, "--asn", fakeKey, "--cidr", otherKey}
			if broken {
				args = append(args, "--concurrency", "abc")
			}
			if jsonMode {
				args = append(args, "--json")
			}
			f := h.Failed(h.Recon(args...), 2, jsonMode)
			all := h.Stderr.String()
			if strings.Contains(all, fakeKey) || strings.Contains(all, otherKey) {
				t.Errorf("json %v, broken config %v: a key reached stderr: %s", jsonMode, broken, all)
			}
			if !strings.Contains(f.Message, "invalid ASN") || !strings.Contains(f.Message, "****") {
				t.Errorf("json %v, broken config %v: %+v", jsonMode, broken, f)
			}
		}
	}
}

// Terminal-acting characters in an error are stripped in human mode.
func TestContract_TerminalCharactersStripped(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	h.Failed(h.Recon("a\x1b[2Jb\x07\u202e.com"), 2, false)
	if s := h.Stderr.String(); strings.ContainsAny(s, "\x1b\x07\u202e") {
		t.Errorf("stderr = %q", s)
	}
}

// Every problem with the values and the settings is reported in one error,
// and nothing is created or contacted.
func TestContract_EveryProblemInOneError(t *testing.T) { //nolint:paralleltest // it changes the working directory, which a parallel test cannot
	for _, jsonMode := range []bool{false, true} {
		h := clitest.New(t, clitest.DefaultProcedureList()...)
		cwd := clitest.EmptyDir(t)
		missing := filepath.Join(t.TempDir(), "absent.txt")
		args := []string{"--concurrency", "abc", "--redo", "nope", "--skip", "resolve", "bad_domain.com",
			"-d", missing, "--quiet", "--debug"}
		if jsonMode {
			args = append(args, "--json")
		}
		f := h.Failed(h.Recon(args...), 2, jsonMode)
		for _, want := range []string{`concurrency: invalid value "abc": not an integer`, `"nope"`, `"resolve" cannot be skipped`,
			`"bad_domain.com"`, missing, "--quiet", "--debug"} {
			if !strings.Contains(f.Message, want) {
				t.Errorf("json %v: the error does not name %q: %s", jsonMode, want, f.Message)
			}
		}
		if !strings.Contains(f.Hint, "resolve") == strings.Contains(f.Hint, "asn,") {
			t.Errorf("json %v: the hint does not give the valid procedures: %q", jsonMode, f.Hint)
		}
		if jsonMode {
			for name, want := range map[string]string{"concurrency": "abc", "redo": "nope", "skip": "resolve", "domain": "bad_domain.com", "domains-file": missing} {
				if got := f.InputOf(name); !slices.Contains(got, want) {
					t.Errorf("input[%s] = %v, want %q in it", name, got, want)
				}
			}
			if !f.HasInput("quiet") {
				t.Errorf("input does not name --quiet: %v", f.Input)
			}
		}
		h.Untouched()
		cwd()
	}

	// A config file problem is reported with a flag's.
	h := clitest.New(t, testkit.Noop())
	cfg := clitest.WriteFile(t, t.TempDir(), "config.yaml", "concurency: 3\n")
	f := h.Failed(h.Recon("a.com", "--config", cfg, "--rate-dns", "-1"), 2, false)
	if !strings.Contains(f.Message, "concurency") || !strings.Contains(f.Message, "rate.dns") {
		t.Errorf("%+v", f)
	}
	h.Untouched()
	// So is a config file that cannot be read.
	f = h.Failed(h.Recon("a.com", "--config", filepath.Join(t.TempDir(), "absent.yaml"), "--rate-dns", "-1"), 2, false)
	if !strings.Contains(f.Message, "absent.yaml") || !strings.Contains(f.Message, "rate.dns") {
		t.Errorf("%+v", f)
	}
	h.Untouched()

	// export reports a missing -e with an unknown --kind.
	h = clitest.New(t, testkit.Noop())
	f = h.Failed(h.ExportExec("--kind", "nope", "--output", filepath.Join(t.TempDir(), "no", "x.jsonl"), "--json"), 2, true)
	if !strings.Contains(f.Message, "-e") || !strings.Contains(f.Message, `"nope"`) || !strings.Contains(f.Message, "--output") ||
		!slices.Contains(f.InputOf("kind"), "nope") || !f.HasInput("engagement") || !strings.Contains(f.Hint, "finding") {
		t.Errorf("%+v", f)
	}
	h.Untouched()
}

// Repeated missing-engagement invocations create no state, even in an existing empty directory.
func TestContract_NewEngagementWithoutInputsCreatesNothing(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	f := h.Failed(h.Recon("-e", "fresh"), 3, false)
	if !strings.Contains(f.Message, "fresh") || f.Code != "NOT_FOUND" {
		t.Errorf("%+v", f)
	}
	h.Untouched()
	if again := h.Failed(h.Recon("-e", "fresh"), 3, false); !reflect.DeepEqual(again, f) {
		t.Errorf("the second call differs: %+v", again)
	}

	if err := os.Mkdir(h.Engagement("fresh"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.Failed(h.Recon("-e", "fresh"), 3, false)
	if entries, _ := os.ReadDir(h.Engagement("fresh")); len(entries) != 0 {
		t.Errorf("the call created %d entries in the empty engagement directory", len(entries))
	}
	// An engagement that exists resumes as before.
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if code := h.Recon("-e", "a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
}

// A context the caller cancels is SIGINT, and recon's hint says the completed
// work is saved.
func TestContract_CancelledContextIsAnInterrupt(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		st := &testkit.Procedure{ProcedureName: "s", Kind: run.ThirdParty, JobsFn: func(run.View) []run.Job { return testkit.Keys("c", 2) },
			RunFn: func(ctx context.Context, _ run.Job, _ egress.Clients) ([]run.Observation, error) {
				cancel()
				<-ctx.Done()
				return nil, ctx.Err()
			}}
		h := clitest.New(t, st)
		args := []string{"a.com", "--concurrency", "1"}
		if jsonMode {
			args = append(args, "--json")
		}
		code := h.ReconContext(ctx, args...)
		if code != 130 {
			t.Fatalf("exit %d", code)
		}
		f := h.TheError(jsonMode)
		if f.Code != "INTERRUPTED" || f.Message != "interrupted by SIGINT" || !strings.Contains(f.Hint, "completed work is saved") {
			t.Errorf("%+v", f)
		}
		if !jsonMode && h.Stdout.Len() != 0 {
			t.Errorf("stdout %q", h.Stdout.String())
		}
		if len(h.LogMsgs("WARN")) != 0 {
			t.Errorf("the interrupt is still a warning: %q", h.LogMsgs("WARN"))
		}
	}
	// A deadline is not an interrupt.
	h := clitest.New(t, &testkit.Procedure{ProcedureName: "slow", Kind: run.ThirdParty, JobsFn: func(run.View) []run.Job { return testkit.Keys("c", 1) },
		RunFn: func(ctx context.Context, _ run.Job, _ egress.Clients) ([]run.Observation, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}})
	dctx, dcancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer dcancel()
	if code := h.ReconContext(dctx, "a.com"); code == 130 || code == 0 {
		t.Errorf("a deadline exited %d", code)
	}
}

// boomFile is an output file whose rows panic.
func boomFile() output.File {
	return output.File{Name: "boom.csv", Format: output.CSV, Columns: []string{"x"},
		Rows: func(output.Snapshot) []output.Row { panic("row boom") }}
}

// Exit-path panics become unexpected errors, show stacks only in debug and release engagement
// locks.
func TestContract_PanicIsAnUnexpectedFailure(t *testing.T) {
	t.Parallel()
	for _, debug := range []bool{false, true} {
		h := clitest.New(t, testkit.Noop())
		h.Files = append(output.Default(), boomFile())
		args := []string{"a.com"}
		if debug {
			args = append(args, "--debug")
		}
		code := h.Recon(args...)
		if code != 1 {
			t.Fatalf("debug %v: exit %d\n%s", debug, code, h.Stderr.String())
		}
		if h.Stdout.Len() != 0 {
			t.Errorf("debug %v: stdout %q", debug, h.Stdout.String())
		}
		stderr := h.Stderr.String()
		lines := strings.Split(strings.TrimRight(stderr, "\n"), "\n")
		hasStack := strings.Contains(stderr, "goroutine ") && strings.Contains(stderr, ".go:")
		if hasStack != debug {
			t.Errorf("debug %v: a stack on stderr: %v\n%s", debug, hasStack, stderr)
		}
		last := lines[len(lines)-1]
		if debug {
			if last != "error: unexpected failure: row boom (UNEXPECTED_ERROR)" {
				t.Errorf("the error is not the last line: %q", last)
			}
		} else if f := h.TheError(false); f.Code != "UNEXPECTED_ERROR" || f.Message != "unexpected failure: row boom" || f.Hint != "add --debug for the stack trace" {
			t.Errorf("%+v", f)
		}
		// Not locked: the next run opens it.
		h.Files = nil
		if code := h.Recon("-e", "a.com"); code != 0 {
			t.Errorf("debug %v: the next run: exit %d\n%s", debug, code, h.Stderr.String())
		}
	}
	// In JSON mode too; the event lines written before it stay on stdout.
	h := clitest.New(t, testkit.Noop())
	h.Files = append(output.Default(), boomFile())
	if code := h.Recon("a.com", "--json"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if f := h.TheError(true); f.Code != "UNEXPECTED_ERROR" {
		t.Errorf("%+v", f)
	}
}

// Job panics do not stop other jobs and remain pending for retry next run.
func TestContract_PanicInAJobFailsOnlyThatJob(t *testing.T) {
	t.Parallel()
	panics := map[string]bool{"c001": true, "c003": true, "c005": true}
	var armed = true
	st := &testkit.Procedure{ProcedureName: "s", Kind: run.ThirdParty, JobsFn: func(run.View) []run.Job { return testkit.Keys("c", 6) },
		RunFn: func(_ context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			if armed && panics[c.Key] {
				panic("job boom " + c.Key)
			}
			return []run.Observation{testkit.Obs("hostname", c.Key+".a.com")}, nil
		}}
	h := clitest.New(t, st)
	if code := h.Recon("a.com", "--concurrency", "1", "--debug"); code != 7 {
		t.Fatalf("exit %d, want 7: a panicking job is a failed job\n%s", code, h.Stderr.String())
	}
	if got := h.Completed("a.com", "s"); !slices.Equal(got, []string{"c000", "c002", "c004"}) {
		t.Errorf("completed = %v", got)
	}
	debug := strings.Join(h.DebugLines(), "\n")
	if !strings.Contains(debug, "s job c001 failed: panic: job boom c001") || !strings.Contains(debug, "goroutine ") {
		t.Errorf("DEBUG lines lack the panic and its stack:\n%s", debug)
	}
	armed = false
	st.Reset()
	if code := h.Recon("-e", "a.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := clitest.Sorted(st.Executed()); !slices.Equal(got, []string{"c001", "c003", "c005"}) {
		t.Errorf("retried %v", got)
	}

	// A panic while a procedure lists its jobs fails the enumeration, and the run
	// carries on to the next procedure.
	enum := &testkit.Procedure{ProcedureName: "enum", Kind: run.ThirdParty, JobsFn: func(run.View) []run.Job { panic("enum boom") }}
	after := &testkit.Procedure{ProcedureName: "after", Kind: run.ThirdParty, JobsFn: func(run.View) []run.Job { return testkit.Keys("a", 1) }}
	h = clitest.New(t, enum, after)
	if code := h.Recon("a.com", "--json"); code != 7 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	if len(after.Executed()) != 1 {
		t.Error("the next procedure did not run")
	}
	if s := clitest.LastState(h.Events(), "enum"); s.StringValue("state") != "failed" {
		t.Errorf("enum = %v", s)
	}
}

// Recon doesn't prompt for authorisation when stdin is not a terminal. Explicit acknowledgement
// enables and persists target contact.
func TestContract_NoPrompt(t *testing.T) {
	t.Parallel()
	st := testkit.AckProcedure()
	h := clitest.New(t, st)
	h.StdoutTTY, h.StderrTTY = true, true
	h.SetEnv("NO_COLOR", "1") // terminals, with plain lines to read
	h.SetEnv("COLUMNS", "60") // the warning is wider than that, so it wraps; logLines folds it back
	if code := h.Recon("a.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	if strings.Contains(h.Stderr.String(), "[y/N]") || strings.Contains(h.Stderr.String(), "Confirm") {
		t.Errorf("a prompt: %q", h.Stderr.String())
	}
	if !slices.ContainsFunc(h.LogLines(), func(l clitest.LogLine) bool { return strings.Contains(l.Message, "not-configured (no authorisation)") }) {
		t.Errorf("the procedure is not not-configured (no authorisation):\n%s", h.Stderr.String())
	}
	if w := h.LogMsgs("WARN"); len(w) != 1 || !strings.Contains(w[0], "--authorised") {
		t.Errorf("WARN lines %q", w)
	}
	if strings.Count(h.Stderr.String(), "\n"+strings.Repeat(" ", 19)) == 0 {
		t.Errorf("the warning did not wrap, so the folding of logLines was not needed:\n%s", h.Stderr.String())
	}
	if len(st.Executed()) != 0 || h.Network() != 0 {
		t.Errorf("the target procedure ran: %v", st.Executed())
	}
	if code := h.Recon("-e", "a.com", "--authorised"); code != 0 || len(st.Executed()) != 3 {
		t.Fatalf("--authorised: exit %d, executed %v", code, st.Executed())
	}
	st.Reset()
	if code := h.Recon("-e", "a.com", "b.com"); code != 0 || !slices.Equal(st.Executed(), []string{"r:b.com"}) {
		t.Errorf("a later run without --authorised: exit %d, executed %v", code, st.Executed())
	}
}

// On a terminal, recon without --authorised asks whether the run is authorised. Yes is remembered
// as --authorised is; no, or end of input, runs without target contact.
func TestContract_AuthorisationPrompt(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, answer string
		executed     int
	}{{"yes", "y\n", 3}, {"Yes word", " YES \n", 3}, {"no", "n\n", 0}, {"empty", "\n", 0}, {"end of input", "", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st := testkit.AckProcedure()
			h := clitest.New(t, st)
			h.StdinTTY, h.StderrTTY = true, true
			h.SetEnv("NO_COLOR", "1")
			h.Stdin = strings.NewReader(tc.answer)
			if code := h.Recon("a.com"); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.Stderr.String())
			}
			if !strings.Contains(h.Stderr.String(), "Are you authorised to test the scope of engagement a.com?") {
				t.Errorf("no prompt: %q", h.Stderr.String())
			}
			if len(st.Executed()) != tc.executed {
				t.Fatalf("executed %v, want %d jobs", st.Executed(), tc.executed)
			}
			if w := h.LogMsgs("WARN"); (len(w) == 0) != (tc.executed > 0) {
				t.Errorf("WARN lines %q", w)
			}
			st.Reset()
			h.Stdin = strings.NewReader("")
			if code := h.Recon("-e", "a.com"); code != 0 {
				t.Fatalf("second run: exit %d\n%s", code, h.Stderr.String())
			}
			if asked := strings.Contains(h.Stderr.String(), "[y/N]"); asked != (tc.executed == 0) {
				t.Errorf("second run asked %v: %q", asked, h.Stderr.String())
			}
		})
	}
}

// An interrupt while the prompt waits ends the run with exit 130 and runs no procedure.
func TestContract_AuthorisationPromptInterrupted(t *testing.T) {
	t.Parallel()
	st := testkit.AckProcedure()
	h := clitest.New(t, st)
	h.StdinTTY, h.StderrTTY = true, true
	h.Signals = make(chan os.Signal, 1)
	h.Stdin = interruptingReader{h.Signals}
	if code := h.Recon("a.com"); code != 130 {
		t.Fatalf("exit %d, want 130\n%s", code, h.Stderr.String())
	}
	if len(st.Executed()) != 0 {
		t.Errorf("executed %v", st.Executed())
	}
}

// interruptingReader sends an interrupt when read and then waits forever, as a person at the
// prompt who presses Ctrl-C does.
type interruptingReader struct{ signals chan os.Signal }

func (r interruptingReader) Read([]byte) (int, error) {
	r.signals <- os.Interrupt
	select {}
}

// The authorisation prompt is not shown under --json, --passive or --authorised, when stderr is
// not a terminal, or when no target procedure would run.
func TestContract_AuthorisationPromptSkipped(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		args      []string
		stderrTTY bool
	}{
		{"json", []string{"--json"}, true},
		{"passive", []string{"--passive"}, true},
		{"authorised", []string{"--authorised"}, true},
		{"stderr not a terminal", nil, false},
		{"target procedure skipped", []string{"--skip", "probe"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t, testkit.AckProcedure())
			h.StdinTTY, h.StderrTTY = true, tc.stderrTTY
			h.SetEnv("NO_COLOR", "1")
			h.Stdin = strings.NewReader("y\n")
			if code := h.Recon(append([]string{"a.com"}, tc.args...)...); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.Stderr.String())
			}
			if strings.Contains(h.Stderr.String(), "[y/N]") {
				t.Errorf("a prompt: %q", h.Stderr.String())
			}
		})
	}
}

// A .env file in the working directory changes nothing.
func TestContract_DotEnvIsNotLoaded(t *testing.T) {
	keyed := &testkit.Procedure{ProcedureName: "keyed", Kind: run.ThirdParty, JobsFn: func(run.View) []run.Job { return testkit.Keys("k", 1) },
		ConfiguredFn: func(e run.Env) (bool, string) {
			if e.Settings.Keys["fake"].Reveal() == "" {
				return false, "no key"
			}
			return true, ""
		}}
	h := clitest.New(t, keyed)
	dir := t.TempDir()
	t.Chdir(dir)
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	clitest.WriteFile(t, dir, ".env", "NYX_OUTPUT_DIR="+elsewhere+"\nNYX_KEYS_FAKE=dotenvkey\n")
	if code := h.Recon("a.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	if _, err := os.Stat(elsewhere); err == nil {
		t.Error("the .env output directory was used")
	}
	if len(keyed.Executed()) != 0 {
		t.Error("the .env key was used")
	}
	if _, err := os.Stat(filepath.Join(h.OutputDir, "a.com", ".nyx", "state.db")); err != nil {
		t.Error("the engagement is not under --output-dir")
	}
}

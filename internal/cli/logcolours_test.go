package cli_test

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/testkit"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

const esc = "\x1b"

// anyLayout is a log line of either layout, once its escapes are removed.
var anyLayout = regexp.MustCompile(`^\d\d:\d\d:\d\d [|│] {1,2}(DEBUG|INFO|WARN|ERROR|CRIT) {1,3}[|│] `)

func findingObs(key, severity string) run.Observation {
	return testkit.Obs("finding", key, "category", "exposed", "severity", severity, "target", "https://a.com/"+key, "detail", "d"+key)
}

func someFindings() *testkit.Procedure {
	return testkit.Finder("s", testkit.Obs("hostname", "www.a.com"), findingObs("h", "high"), findingObs("m", "medium"), findingObs("l", "low"))
}

func targetProcedure(name string) *testkit.Procedure {
	return &testkit.Procedure{ProcedureName: name, Kind: run.Target, JobsFn: func(run.View) []run.Job { return testkit.Keys("t", 1) }}
}

// summaryOnly says stdout holds the summary and nothing else.
func summaryOnly(t *testing.T, h *clitest.Harness) {
	t.Helper()
	out := h.Stdout.String()
	if !strings.HasPrefix(out, "Summary\n") {
		t.Fatalf("stdout does not start with the summary:\n%s", out)
	}
	for l := range strings.SplitSeq(out, "\n") {
		if clitest.LogLayout.MatchString(l) || strings.HasPrefix(l, "nyx ") || strings.HasPrefix(l, "+ ") || strings.HasPrefix(l, "error:") {
			t.Errorf("a log line on stdout: %q", l)
		}
	}
}

// With a completed run stdout is the summary; the log is on stderr.
func TestLog_StreamsOfACompletedRun(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, someFindings())
	if code := h.Recon("a.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	summaryOnly(t, h)
	err := h.Stderr.String()
	for _, want := range []string{"| INFO  | nyx a.com  ", "| INFO  | s              running", "| INFO  | s              done (1 jobs, 0 failed)",
		"| INFO  | + host: www.a.com", "| INFO  |   hosts: 1"} {
		if !strings.Contains(err, want) {
			t.Errorf("stderr lacks %q:\n%s", want, err)
		}
	}
	if strings.Contains(err, "Summary") {
		t.Errorf("the summary is on stderr:\n%s", err)
	}
}

// A run with no summary writes nothing to stdout, and ends with its own line on stderr.
func TestLog_RunsWithoutASummaryWriteNothingToStdout(t *testing.T) {
	t.Parallel()
	t.Run("error", func(t *testing.T) {
		h := clitest.New(t, testkit.Noop())
		if code := h.Recon(); code != 2 {
			t.Fatalf("exit %d", code)
		}
		if h.Stdout.Len() != 0 || !strings.HasPrefix(h.Stderr.String(), "error: no inputs") {
			t.Errorf("stdout %q, stderr %q", h.Stdout.String(), h.Stderr.String())
		}
	})
	t.Run("netblock limit", func(t *testing.T) {
		h := clitest.New(t, testkit.Noop())
		if code := h.Recon("--cidr", "10.0.0.0/16", "--netblock-limit", "1000"); code != 2 {
			t.Fatalf("exit %d\n%s", code, h.Stderr.String())
		}
		if h.Stdout.Len() != 0 || !strings.Contains(h.Stderr.String(), "error: in-scope IPv4 netblocks cover 65536 addresses") {
			t.Errorf("stdout %q, stderr %q", h.Stdout.String(), h.Stderr.String())
		}
	})
	t.Run("interrupted", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		st := &testkit.Procedure{ProcedureName: "s", Kind: run.ThirdParty, JobsFn: func(run.View) []run.Job { return testkit.Keys("c", 2) },
			RunFn: func(ctx context.Context, _ run.Job, _ egress.Clients) ([]run.Observation, error) {
				cancel()
				<-ctx.Done()
				return nil, ctx.Err()
			}}
		h := clitest.New(t, st)
		if code := h.ReconContext(ctx, "a.com", "--concurrency", "1"); code != 130 {
			t.Fatalf("exit %d", code)
		}
		if h.Stdout.Len() != 0 {
			t.Errorf("stdout %q", h.Stdout.String())
		}
		if f := h.TheError(false); f.Code != "INTERRUPTED" || !strings.Contains(f.Hint, "completed work is saved") {
			t.Errorf("error = %+v", f)
		}
	})
}

// On a coloured stderr only the error: prefix of the closing line is styled.
func TestLog_ErrorLineColour(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	clitest.ColourAt(t, h, palette.TrueColor)
	h.Recon()
	want := "\x1b[38;2;240;138;146merror:\x1b[0m no inputs"
	got := clitest.Unmargined(t, h.Stderr.String())
	if !strings.HasPrefix(got, want) || strings.Contains(got[len(want):], esc) {
		t.Errorf("stderr = %q, want a line starting %q and no other escape", got, want)
	}
	// Plain on a terminal that is not coloured: no escape at all.
	h = clitest.New(t, testkit.Noop())
	h.StderrTTY = true
	h.SetEnv("NO_COLOR", "1")
	h.Recon()
	if got := clitest.Unmargined(t, h.Stderr.String()); strings.Contains(got, esc) || !strings.HasPrefix(got, "error: no inputs") {
		t.Errorf("stderr = %q", got)
	}
}

// Every log line has the layout, in the local time zone.
func TestLog_LineLayoutAndTimeZone(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, someFindings())
	h.Loc = time.FixedZone("AEDT", 11*3600)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(h.Stderr.String()), "\n")
	if len(lines) < 5 {
		t.Fatalf("stderr = %q", lines)
	}
	for _, l := range lines {
		if !clitest.LogLayout.MatchString(l) {
			t.Errorf("not a log line: %q", l)
		}
		if !strings.HasPrefix(l, "20:00:00 | ") { // 09:00 UTC
			t.Errorf("time is not in the configured zone: %q", l)
		}
	}
}

// Warnings are WARN lines with no flag; a failed procedure is ERROR; a job failure is DEBUG only.
func TestLog_Levels(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	warner := &testkit.Procedure{ProcedureName: "warner", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job {
			n := calls.Add(1)
			v.Warn("technology detection is off")
			v.Warn("seen %d passes", n)
			return testkit.Keys("w", 1)
		},
		RunFn: func(ctx context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			run.Warnf(ctx, "result for %s was truncated", c.Key)
			return nil, nil
		}}
	quota := &testkit.Procedure{ProcedureName: "quota", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("q", 2) },
		RunFn: func(context.Context, run.Job, egress.Clients) ([]run.Observation, error) {
			return nil, fmt.Errorf("429: %w", run.ErrQuota)
		}}
	failing := &testkit.Procedure{ProcedureName: "failing", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("f", 2) },
		RunFn: func(context.Context, run.Job, egress.Clients) ([]run.Observation, error) {
			return nil, errors.New("source unavailable")
		}}
	h := clitest.New(t, warner, quota, failing)
	if code := h.Recon("a.com", "--concurrency", "1"); code != 7 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	if calls.Load() < 2 {
		t.Fatalf("Jobs ran %d times; the test needs a repeated pass", calls.Load())
	}
	warns := h.LogMsgs("WARN")
	count := func(sub string) (n int) {
		for _, w := range warns {
			if strings.Contains(w, sub) {
				n++
			}
		}
		return n
	}
	if count("technology detection is off") != 1 {
		t.Errorf("a warning raised on every pass is written once: %q", warns)
	}
	if got := count("seen "); got != int(calls.Load()) {
		t.Errorf("a warning whose text changes is written again: %d lines for %d passes: %q", got, calls.Load(), warns)
	}
	if count("result for w000 was truncated") != 1 || count("quota: quota spent or key rejected; 2 jobs will be retried next run") != 1 {
		t.Errorf("Warnf and quota warnings: %q", warns)
	}
	// A completely failed procedure uses ERROR severity.
	if msgs := h.LogMsgs("ERROR"); len(msgs) != 2 || !strings.HasPrefix(msgs[0], "quota          failed") || !strings.HasPrefix(msgs[1], "failing        failed") {
		t.Errorf("ERROR lines = %q", msgs)
	}
	for _, w := range warns {
		if strings.Contains(w, " job ") && strings.Contains(w, "failed:") {
			t.Errorf("a job failure is a WARN line: %q", w)
		}
	}
	if len(h.DebugLines()) != 0 {
		t.Errorf("DEBUG lines without --debug: %q", h.DebugLines())
	}
	for _, l := range h.LogLines() {
		if strings.HasPrefix(l.Message, "+ ") && l.Level != "INFO" {
			t.Errorf("found line at %s", l.Level)
		}
	}
}

// An isolated failed job is counted while others succeed; details appear only in debug
// output.
func TestLog_FailedJobIsDebugOnly(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.FailingJob("boom"))
	if code := h.Recon("a.com"); code != 7 {
		t.Fatal(h.Stderr.String())
	}
	if strings.Contains(h.Stderr.String(), "m001") || strings.Contains(h.Stdout.String(), "m001") {
		t.Errorf("the failure is shown without --debug:\n%s", h.Stderr.String())
	}
	if !strings.Contains(h.Stderr.String(), "| mixed          done (3 jobs, 1 failed)") {
		t.Errorf("procedure line:\n%s", h.Stderr.String())
	}
	if !strings.Contains(h.Stdout.String(), "Failed jobs (retried on the next run; --debug shows each failure)\n  mixed            1") {
		t.Errorf("summary:\n%s", h.Stdout.String())
	}
	if got := h.ReadOut("a.com", "subdomains.txt"); !strings.Contains(got, "m000.a.com") || !strings.Contains(got, "m002.a.com") {
		t.Errorf("the other jobs completed: %q", got)
	}

	if code := h.Recon("-e", "a.com", "--debug"); code != 7 {
		t.Fatal(h.Stderr.String())
	}
	if d := h.DebugLines(); len(d) != 1 || d[0] != "mixed job m001 failed: boom" {
		t.Errorf("DEBUG lines = %q", d)
	}
	for _, w := range h.LogMsgs("WARN") {
		t.Errorf("WARN line %q", w)
	}
}

// notAuthorisedWarnings are the WARN lines of the authorisation warning.
func notAuthorisedWarnings(h *clitest.Harness) []string {
	var out []string
	for _, w := range h.LogMsgs("WARN") {
		if strings.HasPrefix(w, "not authorised") {
			out = append(out, w)
		}
	}
	return out
}

// The authorisation warning names the procedures left out, once, before any procedure line.
func TestLog_AuthorisationWarning(t *testing.T) {
	t.Parallel()
	const tail = "; --authorised confirms authorisation"
	mk := func() []run.Procedure {
		return []run.Procedure{testkit.Finder("src"), targetProcedure("probe"), targetProcedure("crawl2")}
	}

	t.Run("names the procedures, after the header and before any procedure line", func(t *testing.T) {
		h := clitest.New(t, mk()...)
		if code := h.Recon("a.com"); code != 0 {
			t.Fatal(h.Stderr.String())
		}
		if got := notAuthorisedWarnings(h); len(got) != 1 || got[0] != "not authorised, so these procedures are left out: probe, crawl2"+tail {
			t.Fatalf("warnings = %q", got)
		}
		lines := h.LogLines()
		if !strings.HasPrefix(lines[0].Message, "nyx a.com") || lines[1].Level != "WARN" || !strings.HasPrefix(lines[2].Message, "src ") {
			t.Errorf("order: %v", lines[:3])
		}
	})
	t.Run("a procedure left out by --skip is not named", func(t *testing.T) {
		h := clitest.New(t, mk()...)
		h.Recon("a.com", "--skip", "crawl2")
		if got := notAuthorisedWarnings(h); len(got) != 1 || got[0] != "not authorised, so these procedures are left out: probe"+tail {
			t.Errorf("warnings = %q", got)
		}
		if !strings.Contains(h.Stderr.String(), "crawl2         not-configured (skipped)") {
			t.Errorf("the skipped procedure's line:\n%s", h.Stderr.String())
		}
	})
	t.Run("no line when nothing is left out for lack of authorisation", func(t *testing.T) {
		for name, args := range map[string][]string{
			"passive":    {"a.com", "--passive"},
			"authorised": {"a.com", "--authorised"},
			"all skip":   {"a.com", "--skip", "probe", "--skip", "crawl2"},
		} {
			h := clitest.New(t, mk()...)
			h.Recon(args...)
			if got := notAuthorisedWarnings(h); len(got) != 0 {
				t.Errorf("%s: warnings = %q", name, got)
			}
		}
	})
	t.Run("an interrupted run still shows it", checkInterruptedRunWarns)
	t.Run("every unauthorised run shows it; --authorised removes it", func(t *testing.T) {
		h := clitest.New(t, mk()...)
		h.Recon("a.com")
		h.Recon("-e", "a.com")
		if got := notAuthorisedWarnings(h); len(got) != 1 {
			t.Errorf("second run: warnings = %q", got)
		}
		h.Recon("-e", "a.com", "--authorised")
		if got := notAuthorisedWarnings(h); len(got) != 0 {
			t.Errorf("after --authorised: warnings = %q", got)
		}
	})
	t.Run("a warning event under --json", func(t *testing.T) {
		h := clitest.New(t, mk()...)
		h.Recon("a.com", "--json")
		got := h.Messages("warning", "")
		if len(got) != 1 || got[0] != "not authorised, so these procedures are left out: probe, crawl2"+tail {
			t.Errorf("warning events = %q", got)
		}
	})
}

// checkInterruptedRunWarns checks that a run interrupted during its first
// job still shows the authorisation warning.
func checkInterruptedRunWarns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := &testkit.Procedure{ProcedureName: "src", Kind: run.ThirdParty, JobsFn: func(run.View) []run.Job { return testkit.Keys("c", 1) },
		RunFn: func(ctx context.Context, _ run.Job, _ egress.Clients) ([]run.Observation, error) {
			cancel()
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	h := clitest.New(t, first, targetProcedure("probe"))
	if code := h.ReconContext(ctx, "a.com"); code != 130 {
		t.Fatalf("exit %d", code)
	}
	if got := notAuthorisedWarnings(h); len(got) != 1 {
		t.Errorf("warnings = %q", got)
	}
}

// --quiet, --debug and the flags that are gone.
func TestLog_Flags(t *testing.T) {
	t.Parallel()
	procedures := func() []run.Procedure {
		return []run.Procedure{
			&testkit.Procedure{ProcedureName: "warns", Kind: run.ThirdParty, JobsFn: func(v run.View) []run.Job { v.Warn("careful"); return testkit.Keys("w", 1) }},
			testkit.FailingJob("boom"),
		}
	}
	levels := func(h *clitest.Harness) string {
		seen := map[string]bool{}
		for _, l := range h.LogLines() {
			seen[l.Level] = true
		}
		var out []string
		for _, l := range []string{"DEBUG", "INFO", "WARN", "ERROR"} {
			if seen[l] {
				out = append(out, l)
			}
		}
		return strings.Join(out, ",")
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "INFO,WARN"},
		{[]string{"--quiet"}, "WARN"},
		{[]string{"-q"}, "WARN"},
		{[]string{"--debug"}, "DEBUG,INFO,WARN"},
	} {
		h := clitest.New(t, procedures()...)
		if code := h.Recon(append([]string{"a.com"}, c.args...)...); code != 7 {
			t.Fatalf("%v: exit %d\n%s", c.args, code, h.Stderr.String())
		}
		if got := levels(h); got != c.want {
			t.Errorf("%v: levels %s, want %s\n%s", c.args, got, c.want, h.Stderr.String())
		}
		summaryOnly(t, h) // the summary is printed whatever the level
	}

	h := clitest.New(t, procedures()...)
	if code := h.Recon("a.com", "--quiet", "--debug"); code != 2 || h.Stdout.Len() != 0 || !strings.HasPrefix(h.Stderr.String(), "error: ") {
		t.Errorf("--quiet --debug: exit %d, stdout %q, stderr %q", code, h.Stdout.String(), h.Stderr.String())
	}
	if code := h.Recon("a.com", "--verbose"); code != 2 || !strings.Contains(h.Stderr.String(), "unknown flag: --verbose") {
		t.Errorf("--verbose: exit %d, stderr %q", code, h.Stderr.String())
	}

	// Neither is a setting.
	h = clitest.New(t, procedures()...)
	h.SetEnv("NYX_QUIET", "1")
	h.SetEnv("NYX_DEBUG", "1")
	if code := h.Recon("a.com"); code != 7 {
		t.Fatal(h.Stderr.String())
	}
	if got := levels(h); got != "INFO,WARN" {
		t.Errorf("NYX_QUIET and NYX_DEBUG changed the levels: %s", got)
	}
	for _, key := range []string{"quiet", "debug"} {
		cfg := clitest.WriteFile(t, t.TempDir(), "config.yaml", key+": true\n")
		h := clitest.New(t, procedures()...)
		if code := h.Recon("a.com", "--config", cfg); code != 2 || !strings.Contains(h.Stderr.String(), key) {
			t.Errorf("%s in a config file: exit %d, stderr %q", key, code, h.Stderr.String())
		}
	}
}

// Header, procedure and count messages keep their text; found lines carry the severity badge.
func TestLog_FoundLinesPlain(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, someFindings())
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	var found []string
	for _, l := range h.LogLines() {
		if strings.HasPrefix(l.Message, "+ ") {
			found = append(found, l.Message)
		}
	}
	for _, want := range []string{
		"+ host: www.a.com",
		"+ high     finding exposed: https://a.com/h",
		"+ medium   finding exposed: https://a.com/m",
		"+ low      finding exposed: https://a.com/l",
	} {
		if !slices.Contains(found, want) {
			t.Errorf("missing %q in %q", want, found)
		}
	}
	if strings.Contains(h.Stderr.String(), "[high]") || strings.Contains(h.Stdout.String(), "[high]") {
		t.Error("the [severity] suffix is back")
	}
	if want := "nyx a.com  1 roots, 0 orgs, 0 asns, 0 cidrs, 0 exclusions"; h.LogLines()[0].Message != want {
		t.Errorf("header = %q, want %q", h.LogLines()[0].Message, want)
	}
}

// Found-event styles use palette-only escapes with DEBUG fallback for unknown severity.
func TestLog_FoundLinesColoured(t *testing.T) {
	t.Parallel()
	st := testkit.Finder("s", testkit.Obs("hostname", "www.a.com"), findingObs("h", "high"), findingObs("m", "medium"), findingObs("l", "low"), findingObs("w", "weird"))
	for _, d := range []palette.Depth{palette.TrueColor, palette.Color256, palette.Color16} {
		h := clitest.New(t, st)
		clitest.ColourAt(t, h, d)
		if code := h.Recon("a.com"); code != 0 {
			t.Fatal(h.Stderr.String())
		}
		out := h.Stderr.String()
		plus := d.Text(palette.Semantic, "success", "+")
		category := d.Text(palette.Semantic, "info", "finding exposed")
		for _, sev := range []string{"high", "medium", "low", "weird"} {
			badge := d.Value(palette.Severity, sev)
			if !strings.Contains(out, "│ \x1b[0m"+plus+" "+badge+" "+category+": https://a.com/"+sev[:1]) {
				t.Errorf("depth %d: no %s found line in\n%q", d, sev, out)
			}
		}
		if !strings.Contains(out, "│ \x1b[0m"+plus+" "+d.Text(palette.Semantic, "info", "host")+": www.a.com") {
			t.Errorf("depth %d: no host found line in\n%q", d, out)
		}
		if strings.Contains(out, "[high]") {
			t.Errorf("depth %d: brackets", d)
		}
		testkit.OnlyPaletteEscapes(t, d, out)
	}
	// Unknown severity uses the DEBUG style.
	h := clitest.New(t, st)
	clitest.ColourAt(t, h, palette.TrueColor)
	h.Recon("a.com")
	if !strings.Contains(h.Stderr.String(), "\x1b[38;2;169;177;198;48;2;42;47;58m weird    \x1b[0m") {
		t.Errorf("unknown severity is not in the DEBUG style:\n%q", h.Stderr.String())
	}
	// A finding line with text of its own, and a procedure line, colour only what the layout names.
	h = clitest.New(t, st)
	clitest.ColourAt(t, h, palette.TrueColor)
	h.Recon("a.com")
	d := palette.TrueColor
	for _, want := range []string{
		" " + d.Text(palette.Semantic, "info", "running"),
		" " + d.Text(palette.Semantic, "success", "done") + " (1 jobs, 0 failed)",
	} {
		if !strings.Contains(h.Stderr.String(), want) {
			t.Errorf("procedure line lacks %q:\n%q", want, h.Stderr.String())
		}
	}
}

// The summary is printed with --quiet, its findings carry badges, its headings
// are bold on a coloured stdout and nothing else is styled.
func TestLog_Summary(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, someFindings(), testkit.FailingJob("boom"))
	if code := h.Recon("a.com", "--quiet"); code != 7 {
		t.Fatal(h.Stderr.String())
	}
	summaryOnly(t, h)
	out := h.Stdout.String()
	for _, want := range []string{"Findings (high and medium)\n  high     exposed https://a.com/h - dh\n  medium   exposed https://a.com/m - dm\n",
		"Failed jobs (retried on the next run; --debug shows each failure)\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "[high]") || strings.Contains(out, "(retried on the next run)") || strings.Contains(out, "low ") {
		t.Errorf("summary:\n%s", out)
	}

	// Terminal summary headings/tables use semantic palette roles plus finding badges.
	d := palette.TrueColor
	h = clitest.New(t, someFindings(), testkit.FailingJob("boom"))
	clitest.ColourAt(t, h, d)
	h.StderrTTY = false
	h.SetEnv("COLUMNS", "80")
	h.Recon("a.com")
	out = h.Stdout.String()
	rule := d.Text(palette.Chrome, "SEPARATOR", strings.Repeat("─", 80))
	for _, heading := range []string{"Summary", "Failed jobs (retried on the next run; --debug shows each failure)", "Findings (high and medium)"} {
		if !strings.Contains(out, d.BoldText(palette.Semantic, "info", heading)+"\n"+rule+"\n") {
			t.Errorf("heading %q has no rule beneath it:\n%q", heading, out)
		}
	}
	for _, header := range []string{"SEVERITY", "CATEGORY", "TARGET", "DETAIL"} {
		if !strings.Contains(out, d.BoldText(palette.Semantic, "muted", header)) {
			t.Errorf("table header %s is not bold in the timestamp colour:\n%q", header, out)
		}
	}
	for _, sev := range []string{"high", "medium"} {
		if !strings.Contains(out, d.Value(palette.Severity, sev)) {
			t.Errorf("no %s badge:\n%q", sev, out)
		}
	}
	testkit.OnlyPaletteEscapes(t, d, out)
	if strings.Contains(h.Stderr.String(), esc) {
		t.Errorf("stderr is not a terminal here, yet it has an escape:\n%q", h.Stderr.String())
	}
	// Uncoloured, the rule is - and the table has no escape.
	h = clitest.New(t, someFindings(), testkit.FailingJob("boom"))
	h.StdoutTTY = true
	h.SetEnv("NO_COLOR", "1")
	h.SetEnv("COLUMNS", "80")
	h.Recon("a.com")
	if got := clitest.Unmargined(t, h.Stdout.String()); !strings.HasPrefix(got, "Summary\n"+strings.Repeat("-", 80)+"\n") || strings.Contains(got, esc) {
		t.Errorf("uncoloured terminal summary:\n%q", got)
	}
}

// stdout and stderr are coloured separately, and only on a terminal.
func TestLog_ColourDecision(t *testing.T) {
	t.Parallel()
	run1 := func(t *testing.T, stdout, stderr bool, env map[string]string) *clitest.Harness {
		t.Helper()
		h := clitest.New(t, someFindings())
		h.SetEnv("COLORTERM", "truecolor")
		for k, v := range env {
			h.SetEnv(k, v)
		}
		h.StdoutTTY, h.StderrTTY = stdout, stderr
		if code := h.Recon("a.com"); code != 0 {
			t.Fatal(h.Stderr.String())
		}
		return h
	}
	h := run1(t, true, false, nil) // nyx example.com 2> run.log
	if strings.Contains(h.Stderr.String(), esc) || !strings.Contains(h.Stdout.String(), palette.TrueColor.BoldText(palette.Semantic, "info", "Summary")) {
		t.Errorf("redirected log: stderr %q, stdout %q", h.Stderr.String(), h.Stdout.String())
	}
	h = run1(t, false, true, nil) // nyx example.com > summary.txt
	if !strings.Contains(h.Stderr.String(), "\x1b[38;2;124;129;145m") || strings.Contains(h.Stdout.String(), esc) {
		t.Errorf("redirected summary: stderr %q, stdout %q", h.Stderr.String(), h.Stdout.String())
	}
	for name, env := range map[string]map[string]string{
		"NO_COLOR":    {"NO_COLOR": "1"},
		"dumb":        {"TERM": "dumb"},
		"FORCE_COLOR": {"FORCE_COLOR": "1", "CLICOLOR_FORCE": "1"},
	} {
		tty := name != "FORCE_COLOR" // the forcing variables are tried on a pipe
		h := run1(t, tty, tty, env)
		if strings.Contains(h.Stdout.String()+h.Stderr.String(), esc) {
			t.Errorf("%s: an escape byte\n%q", name, h.Stdout.String()+h.Stderr.String())
		}
	}
}

// The depth variables choose the depth only on a terminal.
func TestLog_ColourDepth(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		d    palette.Depth
		env  map[string]string
		want string
	}{
		{palette.TrueColor, map[string]string{"COLORTERM": "24bit"}, "\x1b[38;2;143;179;255;48;2;31;44;77m INFO  "},
		{palette.Color256, map[string]string{"TERM": "xterm-256color"}, "\x1b[38;5;111;48;5;236m INFO  "},
		{palette.Color16, map[string]string{"TERM": "xterm"}, "\x1b[94;40m INFO  "},
	} {
		h := clitest.New(t, testkit.Noop())
		for k, v := range c.env {
			h.SetEnv(k, v)
		}
		h.StderrTTY = true
		h.Recon("a.com")
		if !strings.Contains(h.Stderr.String(), c.want) {
			t.Errorf("depth %d: stderr %q lacks %q", c.d, h.Stderr.String(), c.want)
		}
	}
	h := clitest.New(t, testkit.Noop())
	h.SetEnv("COLORTERM", "truecolor")
	h.SetEnv("TERM", "xterm-256color")
	h.Recon("a.com") // not a terminal
	if strings.Contains(h.Stdout.String()+h.Stderr.String(), esc) {
		t.Error("the depth variables turned colour on")
	}
}

// JSON stdout stays one envelope; warnings remain metadata and stderr contains only debug/error
// lines.
func TestLog_JSON(t *testing.T) {
	t.Parallel()
	const key = "sekret-key-4242"
	mk := func() []run.Procedure {
		warns := &testkit.Procedure{ProcedureName: "warns", Kind: run.ThirdParty, JobsFn: func(v run.View) []run.Job { v.Warn("careful"); return testkit.Keys("w", 1) }}
		bad := &testkit.Procedure{ProcedureName: "bad", Kind: run.ThirdParty,
			JobsFn: func(run.View) []run.Job { return testkit.Keys("b", 1) },
			RunFn: func(context.Context, run.Job, egress.Clients) ([]run.Observation, error) {
				return nil, errors.New("GET /x?key=" + key + " failed")
			}}
		return []run.Procedure{warns, bad, someFindings()}
	}
	var base string
	for i, args := range [][]string{{}, {"--debug"}, {"--quiet"}} {
		h := clitest.New(t, mk()...)
		h.SetKey("fake", key)
		f := h.Partial(h.Recon(append([]string{"a.com", "--json"}, args...)...), true)
		if f.Message != "1 jobs failed: bad 1" {
			t.Errorf("%v: error = %+v", args, f)
		}
		env := h.Envelope()
		got := strings.ReplaceAll(h.Stdout.String(), h.OutputDir, "OUT")
		if i == 0 {
			base = got
			if len(env.Meta.Warnings) != 1 || env.Meta.Warnings[0] != "careful" {
				t.Errorf("a warning needs no flag to be in meta.warnings: %q", env.Meta.Warnings)
			}
		} else if got != base {
			t.Errorf("%v: stdout differs from the default run:\n got %q\nwant %q", args, got, base)
		}
		if slices.Contains(args, "--debug") {
			if d := h.DebugLines(); len(d) != 1 || d[0] != "bad job b000 failed: GET /x?key=**** failed" {
				t.Errorf("DEBUG lines = %q", d)
			}
		} else if len(h.DebugLines()) != 0 {
			t.Errorf("%v: DEBUG lines without --debug: %q", args, h.DebugLines())
		}
		for _, l := range h.LogLines() {
			if l.Level != "DEBUG" {
				t.Errorf("%v: a %s line on stderr under --json: %q", args, l.Level, l.Message)
			}
		}
		if strings.Contains(h.Stdout.String()+h.Stderr.String(), key) {
			t.Errorf("%v: the key leaked", args)
		}
	}
	// JSON debug stderr follows ordinary stream colour detection.
	h := clitest.New(t, mk()...)
	clitest.ColourAt(t, h, palette.TrueColor)
	h.Recon("a.com", "--json", "--debug")
	if !strings.Contains(h.Stderr.String(), "\x1b[38;2;169;177;198;48;2;42;47;58m DEBUG ") || strings.Contains(h.Stdout.String(), esc) {
		t.Errorf("stderr %q", h.Stderr.String())
	}
	// An error is the one JSON error on stderr, and stdout is empty.
	h = clitest.New(t, mk()...)
	if f := h.Failed(h.Recon("--json", "--debug"), 2, true); !strings.HasPrefix(f.Message, "no inputs") {
		t.Errorf("error = %+v", f)
	}
}

// Clean/redact before wrapping so neither control sequences nor secret fragments reach either
// stream.
func TestLog_MessageHandling(t *testing.T) {
	t.Parallel()
	const key = "sekret-key-4242"
	evil := "x\x1b[2J\x1b]0;pwn\x07y\u202ez\nnext\r"
	long := strings.Repeat("w", 800)
	atBreaks := strings.Repeat("ab ", 25) + evil + " " + strings.Repeat("cd ", 12) + evil + strings.Repeat(" ef", 20)
	hardBroken := strings.Repeat("h", 70) + key + strings.Repeat("j", 70)
	splitByBell := "sekret-\x07key-4242"
	splitByCSI := "tail " + strings.Repeat("s", 40) + " sekret-\x1b[2Jkey-4242 " + strings.Repeat("s", 40)
	splitInLongWord := strings.Repeat("q", 60) + "sekret-\x1b]0;t\x07key-4242" + strings.Repeat("q", 60)
	st := &testkit.Procedure{ProcedureName: "s", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job {
			v.Warn("warned %s %s", evil, key)
			v.Warn("%s", long)
			for _, m := range []string{atBreaks, hardBroken, splitByBell, splitByCSI, splitInLongWord} {
				v.Warn("%s", m)
			}
			return testkit.Keys("c", 2)
		},
		RunFn: func(ctx context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			if c.Key == "c001" {
				return nil, errors.New("failed " + evil + " " + key + " " + splitByBell)
			}
			run.Warnf(ctx, "inside %s", evil)
			return []run.Observation{testkit.Obs("hostname", "x.a.com"), findingObs("h", "high"),
				testkit.Obs("finding", "e", "category", "exposed", "severity", "high", "target", evil+" "+atBreaks, "detail", evil+" "+splitByCSI)}, nil
		}}
	for _, c := range []struct {
		name   string
		tune   func(*testing.T, *clitest.Harness)
		depth  palette.Depth
		indent int // the message column of a wrapped line, or 0 when a line is never wrapped
		width  int
	}{
		{"not a terminal", func(*testing.T, *clitest.Harness) {}, palette.None, 0, 0},
		{"plain terminal", func(_ *testing.T, h *clitest.Harness) {
			h.StdoutTTY, h.StderrTTY = true, true
			h.SetEnv("NO_COLOR", "1")
		}, palette.None, 19, 80},
		{"truecolor terminal", func(t *testing.T, h *clitest.Harness) { clitest.ColourAt(t, h, palette.TrueColor) }, palette.TrueColor, 21, 80},
		{"16-colour terminal, narrow", func(t *testing.T, h *clitest.Harness) { clitest.ColourAt(t, h, palette.Color16) }, palette.Color16, 21, 60},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t, st)
			h.SetKey("fake", key)
			c.tune(t, h)
			if c.width > 0 {
				h.SetEnv("COLUMNS", strconv.Itoa(c.width))
			}
			if code := h.Recon("a.com", "--debug", "--concurrency", "1"); code != 7 {
				t.Fatal(h.Stderr.String())
			}
			all := h.Stdout.String() + h.Stderr.String()
			// The only escapes are the palette's, and no control byte is left.
			testkit.OnlyPaletteEscapes(t, c.depth, all)
			rest := fixture.StripSGR(all)
			for _, bad := range []string{esc, "\x07", "\u202e", "\r", key, "[2J", "]0;"} {
				if strings.Contains(rest, bad) {
					t.Errorf("%q reached the output:\n%s", bad, rest)
				}
			}
			clitest.AssertNoKeyPieces(t, key, rest)
			if !strings.Contains(rest, "****") {
				t.Error("the key was not masked")
			}
			assertLongWarning(t, rest, long, c.indent)
			log := withoutErrorLines(h.Stderr.String())
			if c.indent > 0 && clitest.MaxCells(log) > c.width {
				t.Errorf("a line of %d cells at width %d:\n%s", clitest.MaxCells(log), c.width, rest)
			}
			assertLogLayout(t, h.Stderr.String(), c.indent)
		})
	}
}

// assertLongWarning verifies every character survives an 800-character warning's expected
// wrapping.
func assertLongWarning(t *testing.T, out, long string, indent int) {
	t.Helper()
	ws := 0
	for l := range strings.SplitSeq(out, "\n") {
		body := strings.TrimLeft(l, " ")
		if loc := anyLayout.FindStringIndex(l); loc != nil {
			body = l[loc[1]:]
		}
		if body != "" && strings.Trim(body, "w") == "" && len(body) >= 5 {
			ws += len(body)
			if indent == 0 && body != long {
				t.Errorf("a long message was cut or wrapped: %d bytes", len(body))
			}
		}
	}
	if ws != len(long) {
		t.Errorf("%d of the %d characters of the long warning are on lines of their own", ws, len(long))
	}
}

// assertLogLayout accepts only log prefixes, aligned continuations and closing error lines.
func assertLogLayout(t *testing.T, stderr string, indent int) {
	t.Helper()
	for l := range strings.SplitSeq(strings.TrimSpace(stderr), "\n") {
		p := fixture.StripSGR(l)
		closing := strings.HasPrefix(p, "error:") || strings.HasPrefix(l, "hint:") || l == "retry: may succeed after a wait"
		continued := indent > 0 && strings.HasPrefix(p, strings.Repeat(" ", indent)) && !strings.HasPrefix(p, strings.Repeat(" ", indent+1))
		if !anyLayout.MatchString(p) && !closing && !continued {
			t.Errorf("a line outside the layout (an injected newline?): %q", l)
		}
	}
}

// --palette prints every table through the formatter and touches nothing.
func TestLog_Palette(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if code := h.Recon("--palette"); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	out := h.Stdout.String()
	for _, c := range palette.Categories() {
		for _, l := range palette.Labels(c) {
			if !strings.Contains(out, l) {
				t.Errorf("sheet lacks %s %s", c, l)
			}
		}
	}
	for _, g := range palette.Groups() {
		for _, n := range palette.Names(g) {
			if !strings.Contains(out, n) {
				t.Errorf("sheet lacks %s %s", g, n)
			}
		}
	}
	levels := 0
	for l := range strings.SplitSeq(out, "\n") {
		if clitest.LogLayout.MatchString(l) {
			levels++
		}
	}
	if levels != 6 { // five levels and the first line of the two-line message
		t.Errorf("%d log lines in the sheet, want 6:\n%s", levels, out)
	}
	if !strings.Contains(out, "\n"+strings.Repeat(" ", 19)+"continued") || strings.Contains(out, esc) {
		t.Errorf("plain sheet:\n%q", out)
	}
	if h.Stderr.Len() != 0 {
		t.Errorf("stderr %q", h.Stderr.String())
	}
	h.Untouched()

	// Inputs, a missing scope and a broken config are ignored.
	bad := clitest.WriteFile(t, t.TempDir(), "config.yaml", "not: [valid\n")
	if code := h.Recon("--palette", "a.com", "--org", "Acme", "--config", bad); code != 0 || h.Stdout.String() != out {
		t.Errorf("with inputs: exit %d, same sheet = %v", code, h.Stdout.String() == out)
	}
	h.Untouched()

	// Coloured it follows the colour rule, and the continuation is at 21.
	clitest.ColourAt(t, h, palette.TrueColor)
	h.Recon("--palette")
	col := h.Stdout.String()
	if !strings.Contains(col, esc) || !strings.Contains(fixture.StripSGR(col), "\n"+strings.Repeat(" ", 21)+"continued") {
		t.Errorf("coloured sheet:\n%q", col)
	}
	// Terminal palette previews exercise tables, badges, procedure states, findings and
	// wrapping.
	d := palette.TrueColor
	for _, want := range []string{
		"\n" + d.BoldText(palette.Semantic, "info", "layout") + "\n",
		d.BoldText(palette.Semantic, "muted", "SEVERITY"),
		strings.TrimSuffix(d.BadgeText(palette.Severity, "HIGH", "x"), "x\x1b[0m") + " CVE-2021-44228 ",
		strings.TrimSuffix(d.BadgeText(palette.Severity, "NONE", "x"), "x\x1b[0m") + " CVE-2021-44228 ",
		" " + d.Text(palette.Semantic, "success", "done-previously"),
		" " + d.Text(palette.Semantic, "error", "failed"),
		" " + d.Text(palette.Semantic, "muted", "not-configured"),
		d.Text(palette.Semantic, "success", "+") + " " + d.Value(palette.Severity, "high"),
		d.Text(palette.Semantic, "info", "host") + ": www.example.com",
	} {
		if !strings.Contains(col, want) {
			t.Errorf("coloured sheet lacks %q:\n%q", want, col)
		}
	}
	testkit.OnlyPaletteEscapes(t, d, col)
	h.Recon("--palette", "--json")
	if strings.Contains(h.Stdout.String(), esc) || strings.Contains(h.Stdout.String(), "\nlayout\n") {
		t.Error("under --json the sheet is today's sheet: uncoloured and without the layout part")
	}

	// It is not in --help.
	h.Recon("--help")
	if strings.Contains(h.Stdout.String(), "palette") {
		t.Error("--palette is listed in --help")
	}
}

// Help exposes current flags and their streams; full console behaviour belongs in the guide.
func TestLog_Help(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	if code := h.Recon("--help"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	help := h.Stdout.String()
	for _, want := range []string{"--quiet", "-q", "--debug", "stderr", "stdout"} {
		if !strings.Contains(help, want) {
			t.Errorf("--help lacks %q", want)
		}
	}
	for _, bad := range []string{"--verbose", "--palette", "Console:"} {
		if strings.Contains(help, bad) {
			t.Errorf("--help names %q", bad)
		}
	}
}

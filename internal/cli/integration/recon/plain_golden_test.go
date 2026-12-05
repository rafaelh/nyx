package recon_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// noting is a procedure that adds lines to the summary's notes.
type noting struct {
	*clitest.Src
	notes []string
}

func (n noting) Notes(run.View) []string { return n.notes }

// longHost is a host name long enough to push a finding line past 100 columns.
const longHost = "customer-portal-staging-environment-eu-west.internal-services.division-alpha.example-holdings.a.com"

// summaryWorld supplies two-run fixtures, with a single initial discovery and no first-run
// comparison.
type summaryWorld struct {
	h                          *clitest.Harness
	crtsh, otx, wayback, spots *clitest.Src
	shodan                     *clitest.Src
}

func newSummaryWorld(t *testing.T, tune func(*clitest.Harness)) *summaryWorld {
	t.Helper()
	w := &summaryWorld{
		crtsh:   clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("www.a.com"), host("old.a.com"), certSvc("old.a.com", "2026-10-15")))),
		otx:     clitest.NewSrc("otx", clitest.Finds()),
		wayback: clitest.NewSrc("wayback", clitest.Finds()),
		spots:   clitest.NewSrc("certspotter", clitest.Finds()),
		shodan:  clitest.NewSrc("shodan-host", clitest.Finds()),
	}
	flaky := testkit.Erring("flaky", 2, errors.New("source unavailable"))
	spread := budgeted(2, func(run.View) []run.Job { return costed(1, 1, 1, 1, 1) })
	notes := noting{Src: clitest.NewSrc("notes", clitest.Finds()), notes: []string{
		"shodan: 3 hosts were not looked up (quota)", "permutations: the list was cut at 1000 names"}}
	w.h = clitest.New(t, w.crtsh, w.otx, w.wayback, w.spots, w.shodan, flaky, spread, notes)
	tune(w.h)
	return w
}

// secondDay adds findings and enough high-confidence candidates to exercise overflow output.
func (w *summaryWorld) secondDay() {
	w.crtsh.Finds = clitest.Finds(
		"k1", clitest.List(host("www.a.com"), host("old.a.com"), certSvc("old.a.com", "2026-10-15")),
		"k2", clitest.List(host(longHost), certSvc(longHost, "2026-09-30"), host("shop.a.com"), webSvc("https://shop.a.com", "shop.a.com")),
		"mail", clitest.List(testkit.Obs("email_posture", "a.com", "mx", "mail.a.com", "spf", "v=spf1 +all", "spf_all", "+all", "dmarc", "", "mta_sts", "present")),
		"cands", w.candidates(23, "crtsh"))
	w.otx.Finds = clitest.Finds("cands", w.candidates(23, "otx"))
	w.wayback.Finds = clitest.Finds("cands", w.candidates(23, "wayback"))
	w.spots.Finds = clitest.Finds("cands", w.candidates(23, "certspotter"))
	w.shodan.Finds = clitest.Finds("ports", clitest.List(
		testkit.Obs("reported_port", "198.51.100.5:3389", "ip", "198.51.100.5", "port", 3389, "banner", "rdp"),
		testkit.Obs("reported_port", "198.51.100.6:445", "ip", "198.51.100.6", "port", 445, "banner", "smb")))
	w.h.Now = w.h.Now.Add(24 * time.Hour)
}

// candidates creates overlapping source evidence, with Cert Spotter adding support to only the
// first five roots.
func (w *summaryWorld) candidates(n int, source string) []run.Observation {
	var out []run.Observation
	for i := range n {
		if source == "certspotter" && i >= 5 {
			break
		}
		out = append(out, root(fmt.Sprintf("holding-%02d.example.org", i)))
	}
	for i := range n / 2 {
		if source == "certspotter" {
			break
		}
		out = append(out, block(fmt.Sprintf("203.0.%d.0/24", i)))
	}
	return out
}

func (w *summaryWorld) run(t *testing.T, want int, args ...string) {
	t.Helper()
	args = append([]string{"a.com", "--cidr", "198.51.100.0/24", "--concurrency", "1"}, args...)
	if code := w.h.Recon(args...); code != want {
		t.Fatalf("exit %d, want %d\nstdout %s\nstderr %s", code, want, w.h.Stdout.String(), w.h.Stderr.String())
	}
}

// The summary of a first run has no changes block.
func TestPlain_SummaryFirstRun(t *testing.T) {
	t.Parallel()
	clitest.GoldenPlain(t, "summary-first-run", func(tune func(*clitest.Harness)) (*clitest.Harness, string) {
		w := newSummaryWorld(t, tune)
		w.run(t, 7)
		return w.h, w.h.Stdout.String()
	})
}

// Exercise every second-run summary block, including failures, deferrals, long targets,
// candidate overflow and changes.
func TestPlain_SummaryEveryBlock(t *testing.T) {
	t.Parallel()
	clitest.GoldenPlain(t, "summary-every-block", func(tune func(*clitest.Harness)) (*clitest.Harness, string) {
		w := newSummaryWorld(t, tune)
		w.run(t, 7)
		w.secondDay()
		w.run(t, 7)
		out := w.h.Stdout.String()
		for _, block := range []string{"Summary", "risky ports reported by Shodan, unconfirmed", "permutations: the list was cut",
			"Failed jobs", "Deferred to the next run", "Findings (high and medium)", "Candidates worth promoting",
			"and 14 more in candidates.csv", "Since last run", "New findings (high and medium)"} {
			if !strings.Contains(out, block) {
				t.Errorf("the summary lacks %q:\n%s", block, out)
			}
		}
		return w.h, out
	})
}

// longWarning is a warning of 800 characters with a hostname and a URL in it.
var longWarning = func() string {
	w := "the source answered slowly for api.example.com and https://status.example.com/incidents/2026/11/01/degraded-performance-eu-west, so "
	for len(w) < 800 {
		w += "many of the lookups were retried after a long wait and a few were given up on; "
	}
	return w[:800]
}()

// newLogWorld exercises every log shape/state, multiline warnings and debug failures.
func newLogWorld(t *testing.T, tune func(*clitest.Harness)) *clitest.Harness {
	t.Helper()
	crtsh := clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(
		host("www.a.com"), host("old.a.com"), certSvc("old.a.com", "2026-10-15"), webSvc("https://www.a.com", "www.a.com"),
		testkit.Obs("third_party", "a.com|mx|google.com", "root", "a.com", "mechanism", "mx", "domain", "google.com", "provider", "Google Workspace", "depth", 0),
		testkit.Obs("open_port", "198.51.100.5:22", "ip", "198.51.100.5", "port", 22, "banner", "SSH-2.0-OpenSSH_9.6"),
		testkit.Obs("open_port", "198.51.100.5:3389", "ip", "198.51.100.5", "port", 3389, "banner", ""),
		testkit.Obs("email_posture", "a.com", "mx", "mail.a.com", "spf", "v=spf1 +all", "spf_all", "+all", "dmarc", "v=DMARC1; p=reject", "mta_sts", "present"))))
	warner := &testkit.Procedure{ProcedureName: "warner", Kind: run.ThirdParty,
		JobsFn: func(v run.View) []run.Job {
			v.Warn("quota is low")
			v.Warn("%s", longWarning)
			v.Warn("a warning with a line break\nand control characters\x07 that are sanitised away")
			return testkit.Keys("w", 1)
		}}
	keyless := &testkit.Procedure{ProcedureName: "shodan", Kind: run.ThirdParty,
		ConfiguredFn: func(run.Env) (bool, string) { return false, "no key" }}
	failing := testkit.Erring("flaky", 2, errors.New("source unavailable: HTTP 503"))
	h := clitest.New(t, crtsh, warner, failing, keyless)
	tune(h)
	return h
}

func logRun(t *testing.T, h *clitest.Harness, args ...string) {
	t.Helper()
	args = append([]string{"a.com", "--cidr", "198.51.100.0/24", "--concurrency", "1"}, args...)
	if code := h.Recon(args...); code != 7 {
		t.Fatalf("exit %d\nstderr %s", code, h.Stderr.String())
	}
}

// Capture first-run logs plus the final error across all procedure and finding states.
func TestPlain_LogFirstRun(t *testing.T) {
	t.Parallel()
	clitest.GoldenPlain(t, "log-first-run", func(tune func(*clitest.Harness)) (*clitest.Harness, string) {
		h := newLogWorld(t, tune)
		logRun(t, h)
		return h, h.Stderr.String()
	})
}

// The log lines of a second run: procedures whose jobs were all completed before are done
// previously.
func TestPlain_LogSecondRun(t *testing.T) {
	t.Parallel()
	clitest.GoldenPlain(t, "log-second-run", func(tune func(*clitest.Harness)) (*clitest.Harness, string) {
		h := newLogWorld(t, tune)
		logRun(t, h)
		logRun(t, h, "--resume")
		return h, h.Stderr.String()
	})
}

// --debug adds a line for each failed job, ahead of the rest.
func TestPlain_LogDebug(t *testing.T) {
	t.Parallel()
	clitest.GoldenPlain(t, "log-debug", func(tune func(*clitest.Harness)) (*clitest.Harness, string) {
		h := newLogWorld(t, tune)
		logRun(t, h, "--debug")
		return h, h.Stderr.String()
	})
}

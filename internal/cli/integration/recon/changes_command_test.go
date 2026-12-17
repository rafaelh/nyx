package recon_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// changesQ runs nyx recon changes -e a.com --json with args and decodes its data.
func changesQ(t *testing.T, h *clitest.Harness, args ...string) query.ChangeList {
	t.Helper()
	code := h.Run(append([]string{"recon", "changes", "--output-dir", h.OutputDir, "-e", "a.com", "--json"}, args...)...)
	if code != 0 {
		t.Fatalf("nyx recon changes %q: exit %d\nstderr %s", args, code, h.Stderr.String())
	}
	var env struct {
		Data query.ChangeList `json:"data"`
		Meta struct {
			Count int `json:"count"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(h.Stdout.Bytes(), &env); err != nil {
		t.Fatalf("decode %s: %v", h.Stdout.String(), err)
	}
	if env.Meta.Count != len(env.Data.Changes) {
		t.Errorf("meta.count = %d, want %d", env.Meta.Count, len(env.Data.Changes))
	}
	return env.Data
}

// netKeys are a change list's changes as "change kind key", sorted.
func netKeys(l query.ChangeList) []string {
	var out []string
	for _, c := range l.Changes {
		out = append(out, c.Change+" "+c.Kind+" "+c.Key)
	}
	slices.Sort(out)
	return out
}

func wantNet(t *testing.T, what string, l query.ChangeList, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := netKeys(l); !slices.Equal(got, want) {
		t.Errorf("%s: changes\n got %q\nwant %q", what, got, want)
	}
}

// nyx recon changes lists the last run's changes from the store, and with --since combines the
// runs after a run or from a date: what went and came back, or came and went, is no change.
func TestChangesCommand_CombinesRuns(t *testing.T) {
	t.Parallel()
	crtsh := clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("h1.a.com"), host("h2.a.com"))))
	h := clitest.New(t, crtsh)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	first := changesQ(t, h)
	if len(first.Changes) != 0 || first.Note != "run 1 was the engagement's first, so it had nothing to compare with" {
		t.Errorf("after a first run: %+v", first)
	}

	// Run 2: h2 goes, h3 comes. Run 3: h2 comes back, h3 goes and h4 comes.
	for _, hosts := range [][]string{{"h1.a.com", "h3.a.com"}, {"h1.a.com", "h2.a.com", "h4.a.com"}} {
		crtsh.Finds = clitest.Finds("k1", clitest.List(hostObs(hosts)...))
		h.Now = h.Now.Add(24 * time.Hour)
		if code := h.Recon("-e", "a.com", "--redo", "crtsh"); code != 0 {
			t.Fatal(h.Stderr.String())
		}
	}

	last := changesQ(t, h)
	wantNet(t, "the last run", last, "returned hostname h2.a.com", "gone hostname h3.a.com", "new hostname h4.a.com")
	if len(last.Runs) != 1 || last.Runs[0].Run != 3 || len(last.Log) != 3 || last.Since != "" {
		t.Errorf("the last run: runs %+v, log %+v", last.Runs, last.Log)
	}
	wantNet(t, "since run 1", changesQ(t, h, "--since", "1"), "new hostname h4.a.com")
	wantNet(t, "since run 2", changesQ(t, h, "--since", "2"), "returned hostname h2.a.com", "gone hostname h3.a.com", "new hostname h4.a.com")
	byDate := changesQ(t, h, "--since", "2026-11-02")
	wantNet(t, "since the day of run 2", byDate, "new hostname h4.a.com")
	if len(byDate.Runs) != 2 || byDate.Runs[0].Run != 2 || byDate.Since != "2026-11-02" {
		t.Errorf("since the day of run 2: runs %+v", byDate.Runs)
	}
	if l := changesQ(t, h, "--since", "3"); len(l.Changes) != 0 || l.Note != "no run has started since run 3" {
		t.Errorf("since the last run: %+v", l)
	}

	if code := h.Run("recon", "changes", "--output-dir", h.OutputDir, "-e", "a.com", "--since", "1"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	out := h.Stdout.String()
	for _, want := range []string{"Change log: runs 1 to 3", "Changes since 1: runs 2 to 3", "new (1)\n  hostname: h4.a.com (in-scope)\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("text lacks %q:\n%s", want, out)
		}
	}
}

// hostObs are hostname observations of names.
func hostObs(names []string) []run.Observation {
	var out []run.Observation
	for _, n := range names {
		out = append(out, host(n))
	}
	return out
}

// A --since that isn't a run number or a date, or names a run the log doesn't hold, is invalid
// input, and nothing is printed.
func TestChangesCommand_InvalidSince(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("h1.a.com")))))
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	for since, msg := range map[string]string{
		"yesterday": "give a run number, such as 3, or a date as YYYY-MM-DD",
		"7":         "run 7 is not in the change log, which holds runs 1 to 1",
	} {
		f := h.Failed(h.Run("recon", "changes", "--output-dir", h.OutputDir, "-e", "a.com", "--since", since, "--json"), 2, true)
		if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, msg) {
			t.Errorf("--since %s: %+v, want INVALID_INPUT %q", since, f, msg)
		}
	}
}

// An engagement whose state predates the change log says there's nothing logged to compare.
func TestChangesCommand_NoLog(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("h1.a.com")))))
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	db := h.OpenDB("a.com")
	if _, err := db.Exec("DELETE FROM runs"); err != nil {
		t.Fatal(err)
	}
	l := changesQ(t, h)
	if len(l.Changes) != 0 || len(l.Log) != 0 || !strings.HasPrefix(l.Note, "no run has logged its changes") {
		t.Errorf("no log: %+v", l)
	}
}

// An engagement with no saved baseline rebuilds it under the inputs it had before the run added
// any, so an entry shown only because of a new input is new, as it is with a saved baseline.
func TestChanges_BaselineFromStoredRecordsWithANewInput(t *testing.T) {
	t.Parallel()
	finds := func() map[string][]run.Observation {
		return clitest.Finds("k1", clitest.List(host("h1.a.com"), host("www.b.com")))
	}
	var got [2][]string
	for i, dropBaseline := range []bool{false, true} {
		h := clitest.New(t, clitest.NewSrc("crtsh", finds()))
		if code := h.Recon("a.com"); code != 0 {
			t.Fatal(h.Stderr.String())
		}
		if dropBaseline {
			db := h.OpenDB("a.com")
			for _, q := range []string{"DELETE FROM shown", "DELETE FROM meta WHERE key LIKE 'shown%'"} {
				if _, err := db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
		}
		if code := h.Recon("-e", "a.com", "b.com"); code != 0 {
			t.Fatal(h.Stderr.String())
		}
		got[i] = changeKeys(t, h)
	}
	if !slices.Contains(got[0], "new hostname www.b.com") {
		t.Fatalf("with a saved baseline, the new input's host is not new: %q", got[0])
	}
	if !slices.Equal(got[1], got[0]) {
		t.Errorf("a rebuilt baseline reports %q, a saved one %q", got[1], got[0])
	}
}

// A renewed certificate is the old one gone and the new one new.
func TestChanges_RenewedCertificate(t *testing.T) {
	t.Parallel()
	crtsh := clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("www.a.com"), certSvc("www.a.com", "2027-03-01"))))
	h := clitest.New(t, crtsh)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	crtsh.Finds = clitest.Finds("k1", clitest.List(host("www.a.com"), certSvc("www.a.com", "2027-06-01")))
	h.Now = h.Now.Add(24 * time.Hour)
	if code := h.Recon("-e", "a.com", "--redo", "crtsh"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	wantChanges(t, h, "gone certificate https://www.a.com|www.a.com||2027-03-01", "new certificate https://www.a.com|www.a.com||2027-06-01")
	wantNet(t, "nyx recon changes", changesQ(t, h), "gone certificate https://www.a.com|www.a.com||2027-03-01", "new certificate https://www.a.com|www.a.com||2027-06-01")
}

// A baseline saved before nyx compared certificates takes the certificates shown at the start,
// so upgrading doesn't report every certificate new.
func TestChanges_OlderBaselineHasNoCertificates(t *testing.T) {
	t.Parallel()
	crtsh := clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("www.a.com"), certSvc("www.a.com", "2027-03-01"))))
	h := clitest.New(t, crtsh)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	db := h.OpenDB("a.com")
	for _, q := range []string{"DELETE FROM shown WHERE kind='certificate'", "DELETE FROM meta WHERE key='shown_format'"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	crtsh.Finds = clitest.Finds("k1", clitest.List(host("www.a.com"), host("new.a.com"), certSvc("www.a.com", "2027-03-01")))
	if code := h.Recon("-e", "a.com", "--redo", "crtsh"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	wantChanges(t, h, "new hostname new.a.com")
}

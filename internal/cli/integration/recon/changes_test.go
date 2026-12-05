package recon_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

const changesHeader = "change,kind,key,scope,severity,current,first_seen,last_seen"

// changeKeys are the rows of changes.csv as "change kind key", sorted.
func changeKeys(t *testing.T, h *clitest.Harness) []string {
	t.Helper()
	body := h.ReadOut("a.com", "changes.csv")
	if body == "" {
		return nil
	}
	recs := clitest.CSVRows(t, body)
	if got := strings.Join(recs[0], ","); got != changesHeader {
		t.Fatalf("changes.csv header = %s", got)
	}
	var out []string
	for _, r := range recs[1:] {
		out = append(out, r[0]+" "+r[1]+" "+r[2])
	}
	slices.Sort(out)
	return out
}

// changeRow is the row of changes.csv for "change kind key", by column name.
func changeRow(t *testing.T, h *clitest.Harness, want string) map[string]string {
	t.Helper()
	body := h.ReadOut("a.com", "changes.csv")
	if body == "" {
		t.Fatalf("no changes.csv, want a row %q", want)
	}
	for _, r := range h.Table("a.com", "changes.csv") {
		if r["change"]+" "+r["kind"]+" "+r["key"] == want {
			return r
		}
	}
	t.Fatalf("no changes.csv row %q in\n%s", want, body)
	return nil
}

func wantChanges(t *testing.T, h *clitest.Harness, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := changeKeys(t, h); !slices.Equal(got, want) {
		t.Errorf("changes.csv rows\n got %q\nwant %q", got, want)
	}
}

func webSvc(url, host string) run.Observation {
	return testkit.Obs("web_service", url, "url", url, "host", host, "scheme", "https", "port", 443, "status", 200)
}

// certSvc is a web service whose certificate expires on expiry.
func certSvc(host, expiry string) run.Observation {
	return testkit.Obs("web_service", "https://"+host, "url", "https://"+host, "host", host, "scheme", "https", "port", 443, "status", 200,
		"tls_subject", host, "tls_expiry", expiry, "tls_trust", "trusted")
}

// A first run has nothing to compare with: no changes.csv, null changes in the envelope and no
// block in the console summary.
func TestChanges_FirstRunReportsNothing(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("h1.a.com"), webSvc("https://h1.a.com", "h1.a.com")))))
	if code := h.Recon("a.com", "--json"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if body := h.ReadOut("a.com", "changes.csv"); body != "" {
		t.Errorf("a first run wrote changes.csv:\n%s", body)
	}
	if ch := h.Envelope().Data.Changes; ch != nil {
		t.Errorf("the envelope of a first run has changes: %+v", ch)
	}
	if !strings.Contains(h.Stdout.String(), `"changes":null`) {
		t.Errorf("changes is not null: %s", h.Stdout.String())
	}

	h2 := clitest.New(t, clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("h1.a.com")))))
	if code := h2.Recon("a.com"); code != 0 {
		t.Fatal(h2.Stderr.String())
	}
	if strings.Contains(h2.Stdout.String(), "Since last run") {
		t.Errorf("a first run printed the block:\n%s", h2.Stdout.String())
	}
}

// Compare new, returned and gone rows using current placement or saved placement for gone
// entries.
func TestChanges_NewReturnedAndGone(t *testing.T) {
	t.Parallel()
	crtsh := clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("h1.a.com"), host("h2.a.com"), webSvc("https://h2.a.com", "h2.a.com"))))
	h := clitest.New(t, crtsh)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}

	// Run 2: h2 and its web service disappear, h3 appears.
	crtsh.Finds = clitest.Finds("k1", clitest.List(host("h1.a.com"), host("h3.a.com")))
	h.Now = h.Now.Add(24 * time.Hour)
	if code := h.Recon("-e", "a.com", "--redo", "crtsh"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	wantChanges(t, h, "new hostname h3.a.com", "gone hostname h2.a.com", "gone web service https://h2.a.com")
	if r := changeRow(t, h, "new hostname h3.a.com"); r["scope"] != "in-scope" || r["current"] != "true" || r["first_seen"] != "2026-11-02" || r["last_seen"] != "2026-11-02" || r["severity"] != "" {
		t.Errorf("new row = %v", r)
	}
	if r := changeRow(t, h, "gone hostname h2.a.com"); r["scope"] != "in-scope" || r["current"] != "false" || r["first_seen"] != "2026-11-01" {
		t.Errorf("gone row = %v", r)
	}
	if r := changeRow(t, h, "gone web service https://h2.a.com"); r["scope"] != "in-scope" || r["current"] != "false" {
		t.Errorf("gone web service row = %v", r)
	}

	// Run 3: h2 and its web service come back, h3 goes.
	crtsh.Finds = clitest.Finds("k1", clitest.List(host("h1.a.com"), host("h2.a.com"), webSvc("https://h2.a.com", "h2.a.com")))
	h.Now = h.Now.Add(24 * time.Hour)
	if code := h.Recon("-e", "a.com", "--redo", "crtsh"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	wantChanges(t, h, "returned hostname h2.a.com", "returned web service https://h2.a.com", "gone hostname h3.a.com")
	if r := changeRow(t, h, "returned hostname h2.a.com"); r["current"] != "true" || r["first_seen"] != "2026-11-01" || r["last_seen"] != "2026-11-03" {
		t.Errorf("returned row = %v", r)
	}
}

// No-change runs remove stale changes.csv output and keep an empty comparison summary without
// change events.
func TestChanges_NoChangesRemovesTheFile(t *testing.T) {
	t.Parallel()
	crtsh := clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("h1.a.com"))))
	h := clitest.New(t, crtsh)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	crtsh.Finds = clitest.Finds("k1", clitest.List(host("h2.a.com")))
	if code := h.Recon("-e", "a.com", "--redo", "crtsh"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if h.ReadOut("a.com", "changes.csv") == "" {
		t.Fatal("run 2 has changes and wrote no file")
	}
	if code := h.Recon("-e", "a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if body := h.ReadOut("a.com", "changes.csv"); body != "" {
		t.Errorf("a run with no changes left changes.csv:\n%s", body)
	}
	if out := h.Stdout.String(); !strings.Contains(out, "Since last run\n  new hostnames    0") {
		t.Errorf("the block of a run with no changes:\n%s", out)
	}
	if code := h.Recon("-e", "a.com", "--json"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	ch := h.Envelope().Data.Changes
	if ch == nil {
		t.Fatal("a run after a first run has null changes")
	}
	if len(ch.Counts) != 0 || ch.Findings == nil || len(ch.Findings) != 0 {
		t.Errorf("a run with no changes has changes %+v, want empty lists", ch)
	}
}

// Date-only certificate changes update findings and comparison counts without new contact.
func TestChanges_CertificateCrossesItsExpiryWithNoContact(t *testing.T) {
	t.Parallel()
	crtsh := clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("old.a.com"), certSvc("old.a.com", "2026-11-20"))))
	h := clitest.New(t, crtsh)
	if code := h.Recon("a.com"); code != 0 { // 19 days from the fixed clock: expiring, low
		t.Fatal(h.Stderr.String())
	}
	crtsh.Reset()
	h.Now = time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC) // the certificate has expired
	if code := h.Recon("--resume", "-e", "a.com", "--json"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if got := ran(crtsh); len(got) != 0 {
		t.Errorf("the second run executed %v; it was to be a run with no work", got)
	}
	if h.Network() != 0 {
		t.Error("the second run made network contact")
	}
	wantChanges(t, h, "new finding certificates|expired|https://old.a.com", "gone finding certificates|expiring|https://old.a.com")
	if r := changeRow(t, h, "new finding certificates|expired|https://old.a.com"); r["severity"] != "medium" || r["current"] != "true" {
		t.Errorf("new finding = %v", r)
	}
	if r := changeRow(t, h, "gone finding certificates|expiring|https://old.a.com"); r["severity"] != "low" || r["current"] != "false" {
		t.Errorf("gone finding = %v", r)
	}
	ch := h.Envelope().Data.Changes
	if ch == nil {
		t.Fatal("changes is null")
	}
	for _, want := range []report.ChangeCount{{Kind: "finding", Change: "gone", N: 1}, {Kind: "finding", Change: "new", N: 1}} {
		if !slices.Contains(ch.Counts, want) {
			t.Errorf("changes.counts = %+v, want %+v among them", ch.Counts, want)
		}
	}
	if len(ch.Findings) != 1 {
		t.Fatalf("changes.findings = %+v", ch.Findings)
	}
	if f := ch.Findings[0]; f.Severity != "medium" || f.Category != "certificates" || f.Target != "https://old.a.com" {
		t.Errorf("listed finding = %+v", f)
	}

	// The same comparison on the console: a third day, a fresh baseline.
	h2 := clitest.New(t, clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("old.a.com"), certSvc("old.a.com", "2026-11-20")))))
	if code := h2.Recon("--resume", "a.com"); code != 0 {
		t.Fatal(h2.Stderr.String())
	}
	h2.Now = time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC)
	if code := h2.Recon("--resume", "-e", "a.com"); code != 0 {
		t.Fatal(h2.Stderr.String())
	}
	out := h2.Stdout.String()
	for _, w := range []string{"Since last run\n", "  new findings     1\n", "  gone findings    1", "New findings (high and medium)\n  medium   certificates https://old.a.com"} {
		if !strings.Contains(out, w) {
			t.Errorf("console summary lacks %q:\n%s", w, out)
		}
	}
}

// A changed setting changes findings with no contact: a longer expiry horizon
// makes a certificate's finding new.
func TestChanges_ChangedSetting(t *testing.T) {
	t.Parallel()
	crtsh := clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("w.a.com"), certSvc("w.a.com", "2026-12-15"))))
	h := clitest.New(t, crtsh)
	if code := h.Recon("a.com"); code != 0 { // 44 days out, beyond the 30-day horizon
		t.Fatal(h.Stderr.String())
	}
	if code := h.Recon("-e", "a.com", "--cert-expiry-days", "60"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	wantChanges(t, h, "new finding certificates|expiring|https://w.a.com")
	if code := h.Recon("-e", "a.com"); code != 0 { // back to the default: the finding goes
		t.Fatal(h.Stderr.String())
	}
	wantChanges(t, h, "gone finding certificates|expiring|https://w.a.com")
}

// A new exclusion moves a visible hostname between categories and hides its web service.
func TestChanges_NewExclusion(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("h1.a.com"), host("h2.a.com"), webSvc("https://h2.a.com", "h2.a.com")))))
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if code := h.Recon("-e", "a.com", "-x", "h2.a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	wantChanges(t, h, "gone hostname h2.a.com", "gone web service https://h2.a.com", "new excluded h2.a.com")
	if r := changeRow(t, h, "new excluded h2.a.com"); r["scope"] != "excluded" {
		t.Errorf("excluded row = %v", r)
	}
}

// Passive runs defer target-only disappearance reports until active jobs can verify them.
func TestChanges_PassiveRunDoesNotReportTargetRecordsGone(t *testing.T) {
	t.Parallel()
	for _, passive := range []bool{true, false} {
		crtsh := clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("h1.a.com"))))
		probe := clitest.NewSrc("httpprobe", clitest.Finds("p1", clitest.List(webSvc("https://h1.a.com", "h1.a.com"))))
		probe.Kind = run.Target
		h := clitest.New(t, crtsh, probe)
		if code := h.Recon("a.com"); code != 0 {
			t.Fatal(h.Stderr.String())
		}
		args := []string{"-e", "a.com", "-x", "h1.a.com"}
		if passive {
			args = append(args, "--passive")
		}
		if code := h.Recon(args...); code != 0 {
			t.Fatal(h.Stderr.String())
		}
		want := []string{"gone hostname h1.a.com", "new excluded h1.a.com"}
		if !passive {
			want = append(want, "gone web service https://h1.a.com")
		}
		wantChanges(t, h, want...)
		if passive {
			// The web service was left out, not forgotten: the next run that makes contact
			// reports it gone.
			if code := h.Recon("-e", "a.com"); code != 0 {
				t.Fatal(h.Stderr.String())
			}
			wantChanges(t, h, "gone web service https://h1.a.com")
		}
	}
}

// Budget deferral preserves previous records rather than making them appear gone.
func TestChanges_DeferredJobsAreNotGone(t *testing.T) {
	t.Parallel()
	jobs := []run.Job{{Key: "c0", Cost: 1}}
	st := &retiringBudgeted{testkit.Budgeted{Procedure: &testkit.Procedure{ProcedureName: "budgeted", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return jobs },
		RunFn: func(_ context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
			return []run.Observation{host(c.Key + ".a.com")}, nil
		}}, Limit: 1}}
	h := clitest.New(t, st)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	jobs = []run.Job{{Key: "c0", Cost: 1}, {Key: "c1", Cost: 1}, {Key: "c2", Cost: 1}}
	if code := h.Recon("--resume", "-e", "a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	wantChanges(t, h, "new hostname c1.a.com")
}

// Older engagements reconstruct one baseline so upgrading reports changes rather than every
// stored record.
func TestChanges_BaselineFromStoredRecords(t *testing.T) {
	t.Parallel()
	crtsh := clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("h1.a.com"), host("h2.a.com"))))
	h := clitest.New(t, crtsh)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	db := h.OpenDB("a.com")
	for _, q := range []string{"DELETE FROM shown", "DELETE FROM meta WHERE key LIKE 'shown%'"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	crtsh.Finds = clitest.Finds("k1", clitest.List(host("h1.a.com"), host("h3.a.com")))
	if code := h.Recon("-e", "a.com", "--redo", "crtsh"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	wantChanges(t, h, "new hostname h3.a.com", "gone hostname h2.a.com")
}

// Envelope changes count CSV rows; found events remain the only discovery events.
func TestChanges_EnvelopeCountsTheRowsOfTheFile(t *testing.T) {
	t.Parallel()
	crtsh := clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("h1.a.com"), host("h2.a.com"))))
	h := clitest.New(t, crtsh)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	crtsh.Finds = clitest.Finds("k1", clitest.List(host("h1.a.com"), host("h3.a.com")))
	if code := h.Recon("-e", "a.com", "--redo", "crtsh", "--json"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	wantChanges(t, h, "new hostname h3.a.com", "gone hostname h2.a.com")
	ch := h.Envelope().Data.Changes
	if ch == nil {
		t.Fatal("changes is null")
	}
	want := []report.ChangeCount{{Kind: "hostname", Change: "gone", N: 1}, {Kind: "hostname", Change: "new", N: 1}}
	if !slices.Equal(ch.Counts, want) {
		t.Errorf("changes.counts = %+v, want %+v", ch.Counts, want)
	}
	evs := h.Events()
	if len(clitest.OfType(evs, "change")) != 0 {
		t.Error("a change event: the rows are in changes.csv and in nyx recon export")
	}
	// Ordinary found events remain available during comparison runs.
	found := false
	for _, e := range clitest.OfType(evs, "found") {
		found = found || e.StringValue("value") == "h3.a.com"
	}
	if !found {
		t.Error("no found event for the new hostname")
	}
}

// The comparison block counts returned entries as new and includes only its supported output
// kinds.
func TestChanges_BlockCountsReturnedAsNew(t *testing.T) {
	t.Parallel()
	crtsh := clitest.NewSrc("crtsh", clitest.Finds("k1", clitest.List(host("h1.a.com"), host("h2.a.com"))))
	h := clitest.New(t, crtsh)
	if code := h.Recon("a.com"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	crtsh.Finds = clitest.Finds("k1", clitest.List(host("h1.a.com")))
	if code := h.Recon("-e", "a.com", "--redo", "crtsh"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	crtsh.Finds = clitest.Finds("k1", clitest.List(host("h1.a.com"), host("h2.a.com"), host("h3.a.com")))
	if code := h.Recon("-e", "a.com", "--redo", "crtsh"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	if out := h.Stdout.String(); !strings.Contains(out, "  new hostnames    2\n") { // h2 returned, h3 new
		t.Errorf("the block does not count the returned and the new:\n%s", out)
	}
}

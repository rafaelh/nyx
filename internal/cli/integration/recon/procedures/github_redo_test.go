package procedures_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/ghauth"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// Engagements recorded before nyx checked that a repository was public hold legacy code_mention
// records. A fake procedure named github writes them as the old procedure did, under its job
// keys, and the real procedure then takes its place.

// legacyMention is one code mention the old procedure recorded.
type legacyMention struct {
	repo, path string
	hostnames  []string
}

func (m legacyMention) url() string { return ghURL(m.repo, m.path) }

// legacyGitHub is the old github procedure: one job per in-scope root, keyed as the real one's,
// recording what mentions holds for the root as legacy code mentions and hostnames.
type legacyGitHub struct {
	mu       sync.Mutex
	mentions map[string][]legacyMention // by root
	proc     *testkit.Procedure
}

func newLegacyGitHub() *legacyGitHub {
	l := &legacyGitHub{mentions: map[string][]legacyMention{}}
	l.proc = &testkit.Procedure{ProcedureName: "github", Kind: run.ThirdParty, Src: []string{"api.github.com"},
		JobsFn: func(v run.View) []run.Job {
			var jobs []run.Job
			for _, r := range v.InScopeRoots() {
				jobs = append(jobs, run.Job{Key: ghJobKey(r, 500), Input: r})
			}
			return jobs
		},
		RunFn: func(_ context.Context, j run.Job, _ egress.Clients) ([]run.Observation, error) {
			root := j.Input.(string)
			l.mu.Lock()
			defer l.mu.Unlock()
			var out []run.Observation
			for _, m := range l.mentions[root] {
				out = append(out, kinds.LegacyCodeMention.Obs(m.url(), kinds.CodeMentionAttrs{
					Root: root, Repository: m.repo, Path: m.path, Hostnames: strings.Join(m.hostnames, ";")}))
				for _, n := range m.hostnames {
					out = append(out, kinds.Hostname.Obs(n, kinds.HostnameAttrs{}))
				}
			}
			return out, nil
		}}
	return l
}

func (l *legacyGitHub) set(root string, ms ...legacyMention) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.mentions[root] = ms
}

// legacyWorld is a world with keys.github set, api.github.com served by g, and the legacy
// procedure in the real github procedure's place until useReal.
type legacyWorld struct {
	*world
	legacy *legacyGitHub
	real   run.Procedure
	g      *ghFake
}

func newLegacyWorld(t *testing.T) *legacyWorld {
	t.Helper()
	g := newGH(map[string][]ghFile{})
	w := &legacyWorld{world: ghWorld(t, g), legacy: newLegacyGitHub(), g: g}
	i := slices.IndexFunc(w.h.Procedures, func(p run.Procedure) bool { return p.Name() == "github" })
	if i < 0 {
		t.Fatal("the world has no github procedure")
	}
	w.real = w.h.Procedures[i]
	w.h.Procedures[i] = w.legacy.proc
	return w
}

// useReal puts the real github procedure back in its place.
func (w *legacyWorld) useReal() {
	i := slices.IndexFunc(w.h.Procedures, func(p run.Procedure) bool { return p.Name() == "github" })
	w.h.Procedures[i] = w.real
}

// on sets the date of the runs that follow, so first_seen tells runs apart.
func (w *legacyWorld) on(day int) { w.h.Now = time.Date(2026, 11, day, 9, 0, 0, 0, time.UTC) }

// changeRows are changes.csv's rows as "<change> <kind> <key>".
func changeRows(w *world) []string {
	var out []string
	for _, r := range w.table(clitest.Engagement, "changes.csv") {
		out = append(out, r["change"]+" "+r["kind"]+" "+r["key"])
	}
	return out
}

// outputFilesContaining lists the files under the engagement's directory, leaving out .nyx, that
// contain s.
func outputFilesContaining(t *testing.T, w *world, s string) []string {
	t.Helper()
	var hits []string
	dir := w.h.Engagement(clitest.Engagement)
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".nyx" {
			return filepath.SkipDir
		}
		if !d.IsDir() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), s) {
				hits = append(hits, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hits
}

func recordCurrent(t *testing.T, w *world, kind, key string) []string {
	t.Helper()
	return clitest.QueryStrings(t, w.h.OpenDB(clitest.Engagement), "SELECT CAST(current AS TEXT) FROM records WHERE kind=? AND key=?", kind, key)
}

// The rows of P (private), Q and S (public): S is gone before the upgrade's first run, and only P
// names priv-only.example.com.
var (
	mentionP = legacyMention{repo: "acme/secret-infra", path: "private/hosts.yml", hostnames: []string{"priv-only.example.com"}}
	mentionQ = legacyMention{repo: "acme/open", path: "docs/hosts.md"}
	mentionS = legacyMention{repo: "acme/old", path: "old.yml"}
)

// seedLegacy records P, Q and S on 1 November, then P and Q only on 2 November with --redo
// github, so S is no longer current.
func seedLegacy(t *testing.T, w *legacyWorld) {
	t.Helper()
	w.on(1)
	w.legacy.set("example.com", mentionP, mentionQ, mentionS)
	if code := w.run("--passive", "--no-permutations", "example.com"); code != 0 {
		t.Fatalf("run 1: exit %d", code)
	}
	w.on(2)
	w.legacy.set("example.com", mentionP, mentionQ)
	if code := w.run("--passive", "-e", clitest.Engagement, "--redo", "github"); code != 0 {
		t.Fatalf("run 2: exit %d", code)
	}
	// A legacy match that has gone leaves silently, where it was once reported gone.
	if got := changeRows(w.world); slices.Contains(got, "gone code mention "+mentionS.url()) {
		t.Errorf("run 2 changes = %v: a legacy mention that went is not reported gone", got)
	}
}

// After an upgrade, earlier rows that are current stay until --redo github; then only public
// matches are listed, a public match found again keeps its first_seen and change history, and no
// output file names the private repository.
func TestGitHub_RedoClearsEarlierPrivateRows(t *testing.T) {
	t.Parallel()
	w := newLegacyWorld(t)
	seedLegacy(t, w)

	// The real procedure, without a redo: the earlier rows that are current stay, the one
	// already gone is not listed, and nothing is searched again.
	w.useReal()
	w.on(3)
	if code := w.run("--passive", "-e", clitest.Engagement); code != 0 {
		t.Fatalf("run 3: exit %d", code)
	}
	rows := w.table(clitest.Engagement, "code-mentions.csv")
	if len(rows) != 2 || clitest.Find(rows, "url", mentionP.url()) == nil || clitest.Find(rows, "url", mentionQ.url()) == nil {
		t.Errorf("before the redo, code-mentions.csv = %s, want P and Q", w.file(clitest.Engagement, "code-mentions.csv"))
	}
	if n := len(w.requests("api.github.com")); n != 0 {
		t.Errorf("before the redo, %d searches were sent, want none", n)
	}
	if n := w.h.Total("code mentions"); n != 2 {
		t.Errorf("before the redo, %d code mentions counted, want 2", n)
	}

	// The redo: GitHub reports Q as public and no longer finds P.
	w.on(4)
	w.g.set("example.com", []ghFile{{repo: mentionQ.repo, path: mentionQ.path, fragments: []string{"x"}}})
	if code := w.run("--passive", "-e", clitest.Engagement, "--redo", "github"); code != 0 {
		t.Fatalf("run 4: exit %d", code)
	}
	rows = w.table(clitest.Engagement, "code-mentions.csv")
	if len(rows) != 1 || rows[0]["url"] != mentionQ.url() || rows[0]["current"] != "true" || rows[0]["first_seen"] != "2026-11-01" {
		t.Errorf("after the redo, code-mentions.csv = %s, want only Q, current and first seen 2026-11-01", w.file(clitest.Engagement, "code-mentions.csv"))
	}
	changes := changeRows(w.world)
	for _, bad := range []string{"gone code mention " + mentionP.url(), "new code mention " + mentionQ.url(), "returned code mention " + mentionQ.url()} {
		if slices.Contains(changes, bad) {
			t.Errorf("changes.csv holds %q: %v", bad, changes)
		}
	}
	for _, s := range []string{mentionP.repo, mentionP.path, mentionP.url()} {
		if hits := outputFilesContaining(t, w.world, s); len(hits) > 0 {
			t.Errorf("%q, of the private match, is in %v", s, hits)
		}
	}
	if n := w.h.Total("code mentions"); n != 1 {
		t.Errorf("after the redo, %d code mentions counted, want 1", n)
	}
	checkPrivateOnlyName(t, w.world)
	checkRedoExport(t, w.world)

	// A URL that reappears as public after leaving silently is new, not returned.
	w.on(5)
	w.g.set("example.com", []ghFile{
		{repo: mentionQ.repo, path: mentionQ.path, fragments: []string{"x"}},
		{repo: mentionP.repo, path: mentionP.path, fragments: []string{"x"}},
	})
	if code := w.run("--passive", "-e", clitest.Engagement, "--redo", "github"); code != 0 {
		t.Fatalf("run 5: exit %d", code)
	}
	changes = changeRows(w.world)
	if !slices.Contains(changes, "new code mention "+mentionP.url()) || slices.Contains(changes, "returned code mention "+mentionP.url()) {
		t.Errorf("changes.csv = %v, want P reported new, not returned", changes)
	}
}

// checkPrivateOnlyName checks that the name only P gave stays on record, no longer current.
func checkPrivateOnlyName(t *testing.T, w *world) {
	t.Helper()
	if got := recordCurrent(t, w, "hostname", "priv-only.example.com"); !slices.Equal(got, []string{"0"}) {
		t.Errorf("priv-only.example.com current = %v, want on record and not current", got)
	}
	if slices.Contains(w.lines(clitest.Engagement, "subdomains.txt"), "priv-only.example.com") {
		t.Error("priv-only.example.com is still listed as current in subdomains.txt")
	}
	exp := clitest.Export(w.h, "-e", clitest.Engagement, "--kind", "hostname")
	if exp.Code != 0 {
		t.Fatalf("export: exit %d: %s", exp.Code, exp.Stderr)
	}
	if l := clitest.ExportLine(t, exp.Lines(t), "hostname", "priv-only.example.com"); l["current"] != false {
		t.Errorf("exported %v, want priv-only.example.com listed as not current", l)
	}
}

// checkRedoExport checks that the export keeps the output's rules after the redo: no line holds
// P's URL, and Q is one code_mention, first seen by the first run.
func checkRedoExport(t *testing.T, w *world) {
	t.Helper()
	for _, args := range [][]string{{"-e", clitest.Engagement}, {"-e", clitest.Engagement, "--kind", "code_mention"}} {
		e := clitest.Export(w.h, args...)
		if e.Code != 0 {
			t.Fatalf("export %v: exit %d: %s", args, e.Code, e.Stderr)
		}
		if strings.Contains(e.Stdout, mentionP.url()) {
			t.Errorf("export %v holds P's URL", args)
		}
		lines := e.Lines(t)
		for _, l := range lines {
			if l.StringValue("kind") == "public_code_mention" {
				t.Errorf("export %v names the kind public_code_mention: %v", args, l)
			}
		}
		if l := clitest.ExportLine(t, lines, "code_mention", mentionQ.url()); l["current"] != true || l.StringValue("first_seen") != "2026-11-01" {
			t.Errorf("export %v: Q = %v, want current, first seen 2026-11-01", args, l)
		}
	}
}

// A file that mentions two roots, the second of whose redo searches fails, is held as a public
// mention by the first and a legacy one by the second: it is one row and counted once, and the
// second root's other legacy rows stay until a search of it succeeds.
func TestGitHub_BothKindsOnOneURL(t *testing.T) {
	t.Parallel()
	w := newLegacyWorld(t)
	shared := legacyMention{repo: "acme/shared", path: "roots.txt"}
	onlyB := legacyMention{repo: "acme/b-only", path: "b.txt"}
	w.on(1)
	w.legacy.set("example.com", shared)
	w.legacy.set("example.org", shared, onlyB)
	if code := w.run("--passive", "--no-permutations", "example.com", "example.org"); code != 0 {
		t.Fatalf("run 1: exit %d", code)
	}

	w.useReal()
	w.on(2)
	w.g.set("example.com", []ghFile{{repo: shared.repo, path: shared.path, fragments: []string{"x"}}})
	bFails := true
	w.g.before = func(rw http.ResponseWriter, root string, _, _ int) bool {
		if root == "example.org" && bFails {
			http.Error(rw, "oops", http.StatusInternalServerError)
			return true
		}
		return false
	}
	w.h.Partial(w.run("--passive", "--concurrency", "1", "-e", clitest.Engagement, "--redo", "github"), true)
	rows := w.table(clitest.Engagement, "code-mentions.csv")
	var sharedRows int
	for _, r := range rows {
		if r["url"] == shared.url() {
			sharedRows++
		}
	}
	if sharedRows != 1 {
		t.Errorf("%d rows for the shared URL, want 1: %s", sharedRows, w.file(clitest.Engagement, "code-mentions.csv"))
	}
	if r := clitest.Find(rows, "url", onlyB.url()); r == nil || r["current"] != "true" {
		t.Errorf("the failed root's other row = %v, want it kept: %s", r, w.file(clitest.Engagement, "code-mentions.csv"))
	}
	if n := w.h.Total("code mentions"); n != 2 {
		t.Errorf("%d code mentions counted, want 2: the shared URL once, and the failed root's other row", n)
	}
	e := clitest.Export(w.h, "-e", clitest.Engagement, "--kind", "code_mention")
	if e.Code != 0 {
		t.Fatalf("export: exit %d: %s", e.Code, e.Stderr)
	}
	lines := e.Lines(t)
	clitest.ExportLine(t, lines, "code_mention", shared.url()) // one line
	clitest.ExportLine(t, lines, "code_mention", onlyB.url())

	// A later run searches the failed root again; once that succeeds, its earlier rows go.
	bFails = false
	w.on(3)
	if code := w.run("--passive", "-e", clitest.Engagement); code != 0 {
		t.Fatalf("run 3: exit %d", code)
	}
	rows = w.table(clitest.Engagement, "code-mentions.csv")
	if clitest.Find(rows, "url", onlyB.url()) != nil {
		t.Errorf("after the root's search succeeded, code-mentions.csv = %s, want its legacy row gone", w.file(clitest.Engagement, "code-mentions.csv"))
	}
	if r := clitest.Find(rows, "url", shared.url()); r == nil || r["current"] != "true" || r["first_seen"] != "2026-11-01" {
		t.Errorf("shared row = %v, want current and first seen 2026-11-01", r)
	}
	if strings.Contains(clitest.Export(w.h, "-e", clitest.Engagement).Stdout, onlyB.url()) {
		t.Error("the export still holds the failed root's legacy row after its search succeeded")
	}
}

// Switching between a PAT and the gh sign-in repeats no completed search.
func TestGitHub_SwitchingCredentialsRepeatsNothing(t *testing.T) {
	t.Parallel()
	for name, patFirst := range map[string]bool{"PAT then gh": true, "gh then PAT": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := newGH(map[string][]ghFile{"example.com": ghMany("example.com", 1)})
			w := newWorld(t)
			w.handle("api.github.com", func(rw http.ResponseWriter, r *http.Request) {
				// Either credential is accepted.
				g.mu.Lock()
				if r.Header.Get("Authorization") == "Bearer "+clitest.GitHubKey {
					g.token = clitest.GitHubKey
				} else {
					g.token = ghBorrowedToken
				}
				g.mu.Unlock()
				g.serve(rw, r)
			})
			usePAT := func() { w.h.SetKey("github", clitest.GitHubKey); w.h.GH = nil }
			useGH := func() {
				w.h.SetKey("github", "")
				w.h.UseGH(ghauth.Result{State: ghauth.SignedIn, Token: config.Secret(ghBorrowedToken)})
			}
			first, second := useGH, usePAT
			if patFirst {
				first, second = usePAT, useGH
			}
			first()
			if code := w.run("--passive", "example.com"); code != 0 {
				t.Fatalf("run 1: exit %d", code)
			}
			if n := len(w.requests("api.github.com")); n != 1 {
				t.Fatalf("run 1 sent %d searches, want 1", n)
			}
			second()
			if code := w.run("--passive", "-e", clitest.Engagement); code != 0 {
				t.Fatalf("run 2: exit %d", code)
			}
			if n := len(w.requests("api.github.com")); n != 1 {
				t.Errorf("after the switch, %d searches in all, want the first run's 1", n)
			}
			if st, reason := stateOf(w, "github"); st == "not-configured" {
				t.Errorf("after the switch, github = %s (%s), want it configured", st, reason)
			}
		})
	}
}

// --kind accepts code_mention for every code mention, and public_code_mention is no name a user
// can give.
func TestExport_PublicCodeMentionIsNoKindName(t *testing.T) {
	t.Parallel()
	w := newLegacyWorld(t)
	w.legacy.set("example.com", mentionQ)
	if code := w.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	e := clitest.Export(w.h, "-e", clitest.Engagement, "--kind", "public_code_mention")
	if e.Code != 2 || e.Stdout != "" || !strings.Contains(e.Stderr, "public_code_mention") {
		t.Errorf("--kind public_code_mention: exit %d, stdout %q, stderr %q, want 2 naming the kind", e.Code, e.Stdout, e.Stderr)
	}
	help := clitest.Export(w.h, "--help")
	if strings.Contains(help.Stdout, "public_code_mention") || !strings.Contains(help.Stdout, "code_mention") {
		t.Errorf("export help lists the kinds as:\n%s", help.Stdout)
	}
	if got := fmt.Sprint(clitest.ExportLine(t, clitest.Export(w.h, "-e", clitest.Engagement, "--kind", "code_mention").Lines(t), "code_mention", mentionQ.url())["current"]); got != "true" {
		t.Errorf("a current legacy mention exported with current = %s", got)
	}
}

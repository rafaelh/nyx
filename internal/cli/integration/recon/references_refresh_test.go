package recon_test

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// The addresses a refresh world checks. Each is in the engagement's netblock, so a port check
// may contact it, and each has its own loopback service.
const (
	refreshA = "198.51.100.5"
	refreshB = "198.51.100.6"
	refreshC = "198.51.100.7"
	refreshD = "198.51.100.8"
)

// refreshPort is the port every check asks about: a risky port, so an open one is a finding.
const refreshPort = 3389

// refreshFinding is the key of the risky-port finding on addr.
func refreshFinding(addr string) string {
	return "ports|risky-port|" + net.JoinHostPort(addr, strconv.Itoa(refreshPort))
}

// refreshWorld is an engagement "a.com" with the netblock 198.51.100.0/24, whose procedures
// check the risky port of some of its addresses through egress and observe each one open.
type refreshWorld struct {
	h     *clitest.Harness
	stops map[string]func() // stops the loopback service of each address, refusing later checks
	quiet sync.Map          // the addresses whose checks complete having found nothing
	hold  atomic.Pointer[refreshHold]
}

// refreshHold holds one procedure's job for one address inside its run, after its check.
type refreshHold struct {
	procedure, addr        string
	started, release       chan struct{}
	startOnce, releaseOnce sync.Once
}

func refreshHoldOf(procedure, addr string) *refreshHold {
	return &refreshHold{procedure: procedure, addr: addr, started: make(chan struct{}), release: make(chan struct{})}
}

func (hd *refreshHold) letGo() { hd.releaseOnce.Do(func() { close(hd.release) }) }

// refreshWorldWith builds the world with the procedures build gives and runs it once.
func refreshWorldWith(t *testing.T, build func(w *refreshWorld) []run.Procedure) *refreshWorld {
	t.Helper()
	w := &refreshWorld{stops: map[string]func(){}}
	w.h = clitest.New(t, build(w)...)
	w.h.Egress.DialMap = map[string]string{}
	for _, a := range []string{refreshA, refreshB, refreshC, refreshD} {
		dial, stop := refreshListener(t)
		w.h.Egress.DialMap[net.JoinHostPort(a, strconv.Itoa(refreshPort))] = dial
		w.stops[a] = stop
	}
	if code := w.h.Recon("a.com", "--cidr", "198.51.100.0/24", "--concurrency", "1"); code != 0 {
		t.Fatalf("first run: exit %d\n%s", code, w.h.Stderr.String())
	}
	return w
}

// refreshListener is a loopback TCP service that accepts each connection and closes it at once,
// so a port check finds the port open with no banner. stop closes it, after which a connection
// is refused.
func refreshListener(t *testing.T) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	var once sync.Once
	stop = func() { once.Do(func() { _ = ln.Close() }) }
	t.Cleanup(stop)
	return ln.Addr().String(), stop
}

// checker is a target procedure with one job per address, which checks the address's risky port
// through egress and observes it open. A check of a quiet address completes having found
// nothing; any other check that does not find the port open fails its job.
func (w *refreshWorld) checker(name string, addrs ...string) *testkit.Procedure {
	return &testkit.Procedure{ProcedureName: name, Kind: run.Target,
		JobsFn: func(run.View) []run.Job {
			var jobs []run.Job
			for _, a := range addrs {
				jobs = append(jobs, run.Job{Key: net.JoinHostPort(a, strconv.Itoa(refreshPort))})
			}
			return jobs
		},
		RunFn: func(ctx context.Context, j run.Job, e egress.Clients) ([]run.Observation, error) {
			if e.TCP == nil {
				return nil, fmt.Errorf("%s: no TCP client", name)
			}
			ap, err := netip.ParseAddrPort(j.Key)
			if err != nil {
				return nil, err
			}
			addr := ap.Addr().String()
			res, err := e.TCP.Connect(ctx, ap.Addr(), int(ap.Port()))
			if err != nil {
				return nil, err
			}
			if hd := w.hold.Load(); hd != nil && hd.procedure == name && hd.addr == addr {
				hd.startOnce.Do(func() { close(hd.started) })
				select {
				case <-hd.release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			if _, quiet := w.quiet.Load(addr); quiet {
				return nil, nil
			}
			if _, open := res.(egress.Open); !open {
				return nil, fmt.Errorf("port %s is not open: %T", j.Key, res)
			}
			return []run.Observation{testkit.Obs("open_port", j.Key, "ip", addr, "port", refreshPort, "banner", "")}, nil
		}}
}

// refreshDowngrade turns the engagement's state database back into a version 1 database, as a
// version of nyx that recorded no requests left it: no attempts table, no attempt or evidence on
// observations, and user_version 1. What a version 1 database lacks is dropped only where present.
func refreshDowngrade(t *testing.T, h *clitest.Harness) {
	t.Helper()
	db := clitest.OpenDatabase(t, schema.StatePath(h.Engagement("a.com")))
	defer db.Close()
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("downgrade: %s: %v", q, err)
		}
	}
	for _, idx := range clitest.QueryStrings(t, db, "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='observations' "+
		"AND sql IS NOT NULL AND (sql LIKE '%attempt%' OR sql LIKE '%evidence%')") {
		exec(`DROP INDEX "` + idx + `"`)
	}
	cols := clitest.QueryStrings(t, db, "SELECT name FROM pragma_table_info('observations')")
	for _, c := range []string{"attempt", "evidence"} {
		if slices.Contains(cols, c) {
			exec("ALTER TABLE observations DROP COLUMN " + c)
		}
	}
	exec("DROP TABLE IF EXISTS attempts")
	exec("DROP TABLE IF EXISTS runs")
	exec("DROP TABLE IF EXISTS run_changes")
	exec("PRAGMA user_version=1")

	if got, want := clitest.QueryStrings(t, db, "SELECT name FROM pragma_table_info('observations')"),
		[]string{"attrs", "job_key", "key", "kind", "producer", "seen"}; !slices.Equal(got, want) {
		t.Fatalf("fixture: the downgraded observations table has columns %v, want version 1's %v", got, want)
	}
	if got, want := clitest.QueryStrings(t, db, "SELECT name FROM sqlite_master WHERE type='table'"),
		[]string{"inputs", "jobs", "meta", "observations", "records", "shown"}; !slices.Equal(got, want) {
		t.Fatalf("fixture: the downgraded database has tables %v, want version 1's %v", got, want)
	}
}

// refreshUserVersion is the engagement state database's schema version.
func refreshUserVersion(t *testing.T, h *clitest.Harness) string {
	t.Helper()
	db := clitest.OpenDatabase(t, schema.StatePath(h.Engagement("a.com")))
	defer db.Close()
	v := clitest.QueryStrings(t, db, "PRAGMA user_version")
	if len(v) != 1 {
		t.Fatalf("PRAGMA user_version gave %v", v)
	}
	return v[0]
}

// refreshVersion1Rows are the rows of a version 1 database's tables, as text: inputs, jobs,
// records and every version 1 column of observations.
func refreshVersion1Rows(t *testing.T, h *clitest.Harness) []string {
	t.Helper()
	db := clitest.OpenDatabase(t, schema.StatePath(h.Engagement("a.com")))
	defer db.Close()
	var out []string
	for _, q := range []string{
		"SELECT 'input|'||kind||'|'||value||'|'||added_at FROM inputs",
		"SELECT 'job|'||procedure||'|'||key||'|'||completed_at FROM jobs",
		"SELECT 'record|'||kind||'|'||key||'|'||first_seen||'|'||last_seen||'|'||current FROM records",
		"SELECT 'obs|'||kind||'|'||key||'|'||producer||'|'||job_key||'|'||attrs||'|'||seen FROM observations",
	} {
		out = append(out, clitest.QueryStrings(t, db, q)...)
	}
	return out
}

// refreshFindings exports the engagement's finding lines, current or not, by key.
func refreshFindings(t *testing.T, h *clitest.Harness) map[string]clitest.ExLine {
	t.Helper()
	e := clitest.Export(h, "-e", "a.com", "--kind", "finding")
	if e.Code != 0 {
		t.Fatalf("export: exit %d: %s", e.Code, e.Stderr)
	}
	out := map[string]clitest.ExLine{}
	for _, l := range e.Lines(t) {
		out[l.StringValue("key")] = l
	}
	return out
}

// refreshLine is the finding of key, which must be exported and current or not as current says.
func refreshLine(t *testing.T, lines map[string]clitest.ExLine, key string, current bool) clitest.ExLine {
	t.Helper()
	l, ok := lines[key]
	if !ok {
		t.Fatalf("precondition: no finding %s is exported; the findings are %v", key, slices.Sorted(maps.Keys(lines)))
	}
	if l["current"] != current {
		t.Fatalf("precondition: finding %s has current %v, want %v", key, l["current"], current)
	}
	return l
}

// refreshRefs is the line's references, failing the test when the line has no references array.
func refreshRefs(t *testing.T, l clitest.ExLine) []map[string]any {
	t.Helper()
	raw, ok := l["references"].([]any)
	if !ok {
		t.Errorf("finding %s: references = %#v, want an array", l.StringValue("key"), l["references"])
		return nil
	}
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		m, ok := r.(map[string]any)
		if !ok {
			t.Errorf("finding %s: reference %#v is not an object", l.StringValue("key"), r)
			continue
		}
		out = append(out, m)
	}
	return out
}

// refreshWantUnreferenced checks that the line says it has no references: an empty array and the
// marker "all".
func refreshWantUnreferenced(t *testing.T, l clitest.ExLine) {
	t.Helper()
	if refs := refreshRefs(t, l); len(refs) != 0 {
		t.Errorf("finding %s: references = %v, want none", l.StringValue("key"), refs)
	}
	if got := l["unreferenced"]; got != "all" {
		t.Errorf("finding %s: unreferenced = %#v, want \"all\"", l.StringValue("key"), got)
	}
}

// refreshWantReferenced checks that the line lists references, among them a port check of addr,
// and carries the marker (nil for none); it returns the references.
func refreshWantReferenced(t *testing.T, l clitest.ExLine, addr string, marker any) []map[string]any {
	t.Helper()
	key := l.StringValue("key")
	refs := refreshRefs(t, l)
	if len(refs) == 0 {
		t.Errorf("finding %s has no references", key)
	} else if !slices.ContainsFunc(refs, func(r map[string]any) bool {
		return r["type"] == "tcp" && r["address"] == addr && r["port"] == float64(refreshPort)
	}) {
		t.Errorf("finding %s: references %v lack the port check of %s:%d", key, refs, addr, refreshPort)
	}
	got, has := l["unreferenced"]
	switch {
	case marker == nil && has:
		t.Errorf("finding %s: unreferenced = %#v, want no marker", key, got)
	case marker != nil && got != marker:
		t.Errorf("finding %s: unreferenced = %#v, want %#v", key, got, marker)
	}
	return refs
}

// refreshWantNeither checks that the line has neither references nor the marker.
func refreshWantNeither(t *testing.T, l clitest.ExLine) {
	t.Helper()
	for _, f := range []string{"references", "unreferenced"} {
		if v, has := l[f]; has {
			t.Errorf("finding %s (current %v) has %s %#v, want none", l.StringValue("key"), l["current"], f, v)
		}
	}
}

// refreshSentAt is when each reference's request was sent.
func refreshSentAt(t *testing.T, key string, refs []map[string]any) []time.Time {
	t.Helper()
	var out []time.Time
	for _, r := range refs {
		s, _ := r["sent_at"].(string)
		at, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t.Errorf("finding %s: reference %v has sent_at %q: %v", key, r, s, err)
			continue
		}
		out = append(out, at)
	}
	return out
}

// refreshAllSentAt checks that every reference was sent at the time want, that of one attempt.
func refreshAllSentAt(t *testing.T, key string, refs []map[string]any, want time.Time, which string) {
	t.Helper()
	for i, at := range refreshSentAt(t, key, refs) {
		if !at.Equal(want) {
			t.Errorf("finding %s: reference %v was sent at %s, want %s (%s)", key, refs[i], at, want, which)
		}
	}
}

// refreshCurrent calls fn for each current finding.
func refreshCurrent(lines map[string]clitest.ExLine, fn func(clitest.ExLine)) int {
	n := 0
	for _, k := range slices.Sorted(maps.Keys(lines)) {
		if l := lines[k]; l["current"] == true {
			n++
			fn(l)
		}
	}
	return n
}

// refreshOldWorld is an engagement recorded by a version of nyx that kept no requests, holding:
//   - A's open port, observed by check and recheck;
//   - B's, observed by check and gone;
//   - C's, observed by gone only;
//   - D's, observed by check until it went quiet, so its finding is no longer current.
type refreshOldWorld struct {
	*refreshWorld
	check, recheck, gone *testkit.Procedure
}

func refreshOldEngagement(t *testing.T) *refreshOldWorld {
	t.Helper()
	o := &refreshOldWorld{}
	o.refreshWorld = refreshWorldWith(t, func(w *refreshWorld) []run.Procedure {
		o.check = w.checker("check", refreshA, refreshB, refreshD)
		o.recheck = w.checker("recheck", refreshA)
		o.gone = w.checker("gone", refreshB, refreshC)
		return []run.Procedure{o.check, o.recheck, o.gone}
	})
	h := o.h
	o.quiet.Store(refreshD, true)
	if code := h.Recon("-e", "a.com", "--redo", "check", "--concurrency", "1"); code != 0 {
		t.Fatalf("the run that makes D's finding not current: exit %d\n%s", code, h.Stderr.String())
	}
	refreshDowngrade(t, h)
	o.check.Reset()
	o.recheck.Reset()
	o.gone.Reset()
	return o
}

// Exporting an engagement whose state predates references marks every current finding as having
// none, without migrating the database, and gives a finding that is not current neither field.
func TestRefreshReferences_OldEngagementExportsUnreferenced(t *testing.T) {
	t.Parallel()
	o := refreshOldEngagement(t)
	lines := refreshFindings(t, o.h)
	for _, a := range []string{refreshA, refreshB, refreshC} {
		refreshLine(t, lines, refreshFinding(a), true)
	}
	refreshWantNeither(t, refreshLine(t, lines, refreshFinding(refreshD), false))
	if n := refreshCurrent(lines, func(l clitest.ExLine) { refreshWantUnreferenced(t, l) }); n == 0 {
		t.Error("no current finding was exported")
	}
	if v := refreshUserVersion(t, o.h); v != "1" {
		t.Errorf("after the export the state database is version %s, want it left at 1", v)
	}
}

// A --resume run that performs no work migrates the database, keeping what it held, and leaves
// every current finding marked as having no references.
func TestRefreshReferences_ResumeWithoutWorkKeepsTheMarker(t *testing.T) {
	t.Parallel()
	o := refreshOldEngagement(t)
	before := refreshVersion1Rows(t, o.h)
	if code := o.h.Recon("-e", "a.com", "--resume", "--concurrency", "1"); code != 0 {
		t.Fatalf("--resume: exit %d\n%s", code, o.h.Stderr.String())
	}
	for _, p := range []*testkit.Procedure{o.check, o.recheck, o.gone} {
		if got := p.Executed(); len(got) != 0 {
			t.Fatalf("precondition: --resume performed %s's jobs %v", p.Name(), got)
		}
	}
	if v := refreshUserVersion(t, o.h); v != "2" {
		t.Errorf("after a run the state database is version %s, want 2", v)
	}
	if after := refreshVersion1Rows(t, o.h); !slices.Equal(after, before) {
		t.Errorf("migrating changed what the database held:\nbefore %q\nafter  %q", before, after)
	}
	lines := refreshFindings(t, o.h)
	for _, a := range []string{refreshA, refreshB, refreshC} {
		refreshLine(t, lines, refreshFinding(a), true)
	}
	refreshCurrent(lines, func(l clitest.ExLine) { refreshWantUnreferenced(t, l) })
	refreshWantNeither(t, refreshLine(t, lines, refreshFinding(refreshD), false))
}

// A plain re-run on the same day performs every procedure again, and every current finding
// gains the references of the requests behind its evidence.
func TestRefreshReferences_PlainRerunGainsReferences(t *testing.T) {
	t.Parallel()
	o := refreshOldEngagement(t)
	if code := o.h.Recon("-e", "a.com", "--concurrency", "1"); code != 0 {
		t.Fatalf("re-run: exit %d\n%s", code, o.h.Stderr.String())
	}
	for _, p := range []*testkit.Procedure{o.check, o.recheck, o.gone} {
		if len(p.Executed()) == 0 {
			t.Fatalf("precondition: the plain re-run did not perform %s again", p.Name())
		}
	}
	lines := refreshFindings(t, o.h)
	for _, a := range []string{refreshA, refreshB, refreshC} {
		refreshWantReferenced(t, refreshLine(t, lines, refreshFinding(a), true), a, nil)
	}
	refreshCurrent(lines, func(l clitest.ExLine) {
		if len(refreshRefs(t, l)) == 0 {
			t.Errorf("finding %s has no references after the re-run", l.StringValue("key"))
		}
		if m, has := l["unreferenced"]; has {
			t.Errorf("finding %s: unreferenced = %#v after the re-run, want no marker", l.StringValue("key"), m)
		}
	})
	refreshWantNeither(t, refreshLine(t, lines, refreshFinding(refreshD), false))
}

// --redo of one procedure gives references to the evidence it gathers again: a finding whose
// evidence it shares with a procedure not redone is partly unreferenced, and one whose evidence
// only that other procedure gathered stays unreferenced.
func TestRefreshReferences_RedoOneProcedureIsPartlyReferenced(t *testing.T) {
	t.Parallel()
	o := refreshOldEngagement(t)
	if code := o.h.Recon("-e", "a.com", "--redo", "check", "--concurrency", "1"); code != 0 {
		t.Fatalf("--redo check: exit %d\n%s", code, o.h.Stderr.String())
	}
	if len(o.check.Executed()) == 0 || len(o.recheck.Executed())+len(o.gone.Executed()) != 0 {
		t.Fatalf("precondition: --redo check performed check %v, recheck %v and gone %v; want only check",
			o.check.Executed(), o.recheck.Executed(), o.gone.Executed())
	}
	lines := refreshFindings(t, o.h)
	refreshWantReferenced(t, refreshLine(t, lines, refreshFinding(refreshA), true), refreshA, "some")
	refreshWantReferenced(t, refreshLine(t, lines, refreshFinding(refreshB), true), refreshB, "some")
	refreshWantUnreferenced(t, refreshLine(t, lines, refreshFinding(refreshC), true))
}

// Evidence from a procedure nyx no longer has stays unreferenced while it is current, beside the
// references a re-run gives the evidence of the procedures it still has.
func TestRefreshReferences_UnregisteredProcedureStaysUnreferenced(t *testing.T) {
	t.Parallel()
	o := refreshOldEngagement(t)
	o.h.Procedures = []run.Procedure{o.check, o.recheck}
	if code := o.h.Recon("-e", "a.com", "--concurrency", "1"); code != 0 {
		t.Fatalf("re-run without gone: exit %d\n%s", code, o.h.Stderr.String())
	}
	if len(o.check.Executed()) == 0 || len(o.recheck.Executed()) == 0 {
		t.Fatalf("precondition: the re-run performed check %v and recheck %v, want both", o.check.Executed(), o.recheck.Executed())
	}
	lines := refreshFindings(t, o.h)
	refreshWantReferenced(t, refreshLine(t, lines, refreshFinding(refreshA), true), refreshA, nil)
	refreshWantReferenced(t, refreshLine(t, lines, refreshFinding(refreshB), true), refreshB, "some")
	refreshWantUnreferenced(t, refreshLine(t, lines, refreshFinding(refreshC), true))
}

// Work a plain re-run keeps rather than repeats, here that of a procedure in no_refresh, keeps
// its marker, while the work it repeats gains references.
func TestRefreshReferences_KeptWorkKeepsTheMarker(t *testing.T) {
	t.Parallel()
	o := refreshOldEngagement(t)
	o.h.Set("no_refresh", []string{"gone"})
	if code := o.h.Recon("-e", "a.com", "--concurrency", "1"); code != 0 {
		t.Fatalf("re-run keeping gone: exit %d\n%s", code, o.h.Stderr.String())
	}
	if len(o.check.Executed()) == 0 || len(o.recheck.Executed()) == 0 || len(o.gone.Executed()) != 0 {
		t.Fatalf("precondition: the re-run performed check %v, recheck %v and gone %v; want check and recheck only",
			o.check.Executed(), o.recheck.Executed(), o.gone.Executed())
	}
	lines := refreshFindings(t, o.h)
	refreshWantReferenced(t, refreshLine(t, lines, refreshFinding(refreshA), true), refreshA, nil)
	refreshWantReferenced(t, refreshLine(t, lines, refreshFinding(refreshB), true), refreshB, "some")
	refreshWantUnreferenced(t, refreshLine(t, lines, refreshFinding(refreshC), true))
}

// refreshPair is a world whose one procedure, check, observes A's and B's open ports, run
// once at the harness's time.
func refreshPair(t *testing.T) (*refreshWorld, *testkit.Procedure) {
	t.Helper()
	var check *testkit.Procedure
	w := refreshWorldWith(t, func(w *refreshWorld) []run.Procedure {
		check = w.checker("check", refreshA, refreshB)
		return []run.Procedure{check}
	})
	return w, check
}

// When a re-run's attempt at a job fails, the job's findings keep the references of the attempt
// that produced their evidence, while the jobs that succeed give theirs new ones, and the failed
// request appears in no reference.
func TestRefreshReferences_FailedLaterAttemptKeepsReferences(t *testing.T) {
	t.Parallel()
	w, _ := refreshPair(t)
	h := w.h
	first := h.Now
	w.stops[refreshB]()
	h.Now = h.Now.Add(time.Hour)
	if code := h.Recon("-e", "a.com", "--concurrency", "1"); code != 7 {
		t.Fatalf("precondition: the re-run with B refusing exited %d, want 7 for its failed job\n%s", code, h.Stderr.String())
	}
	lines := refreshFindings(t, h)
	a := refreshLine(t, lines, refreshFinding(refreshA), true)
	b := refreshLine(t, lines, refreshFinding(refreshB), true)
	refreshAllSentAt(t, a.StringValue("key"), refreshWantReferenced(t, a, refreshA, nil), h.Now, "the re-run's attempt")
	refreshAllSentAt(t, b.StringValue("key"), refreshWantReferenced(t, b, refreshB, nil), first, "the first run's attempt, as the re-run's failed")
	refreshCurrent(lines, func(l clitest.ExLine) {
		for _, r := range refreshRefs(t, l) {
			if o, has := r["outcome"]; has {
				t.Errorf("finding %s lists a reference with outcome %v: %v", l.StringValue("key"), o, r)
			}
		}
	})
}

// An export taken while a run is part-way through lists the references committed so far: a
// finding whose job is still running keeps those of the attempt that produced its evidence.
func TestRefreshReferences_ExportDuringARun(t *testing.T) {
	t.Parallel()
	w, check := refreshPair(t)
	h := w.h
	first := h.Now

	hold := refreshHoldOf("check", refreshB)
	w.hold.Store(hold)
	t.Cleanup(hold.letGo)
	h2 := clitest.New(t, check)
	h2.OutputDir = h.OutputDir
	h2.Egress.DialMap = h.Egress.DialMap
	h2.Now = first.Add(time.Hour)
	done := make(chan int, 1)
	go func() { done <- h2.Recon("-e", "a.com", "--concurrency", "1") }()
	select {
	case <-hold.started:
	case code := <-done:
		t.Fatalf("precondition: the run ended (exit %d) without reaching B's check\n%s", code, h2.Stderr.String())
	}

	lines := refreshFindings(t, h)
	a := refreshLine(t, lines, refreshFinding(refreshA), true)
	b := refreshLine(t, lines, refreshFinding(refreshB), true)
	refreshAllSentAt(t, b.StringValue("key"), refreshWantReferenced(t, b, refreshB, nil), first, "the first run's attempt, as the run's is still running")
	aRefs := refreshWantReferenced(t, a, refreshA, nil)
	if times := refreshSentAt(t, a.StringValue("key"), aRefs); len(times) > 0 {
		committed := times[0]
		if !committed.Equal(first) && !committed.Equal(h2.Now) {
			t.Errorf("finding %s: reference sent at %s, want the first run's (%s) or the running one's (%s)", a.StringValue("key"), committed, first, h2.Now)
		}
		refreshAllSentAt(t, a.StringValue("key"), aRefs, committed, "one committed attempt")
	}

	hold.letGo()
	if code := <-done; code != 0 {
		t.Fatalf("the held run: exit %d\n%s", code, h2.Stderr.String())
	}
}

// A finding that is no longer current carries neither references nor the marker.
func TestRefreshReferences_NonCurrentFindingHasNeither(t *testing.T) {
	t.Parallel()
	w, _ := refreshPair(t)
	h := w.h
	w.quiet.Store(refreshB, true)
	if code := h.Recon("-e", "a.com", "--concurrency", "1"); code != 0 {
		t.Fatalf("re-run with B quiet: exit %d\n%s", code, h.Stderr.String())
	}
	lines := refreshFindings(t, h)
	refreshWantNeither(t, refreshLine(t, lines, refreshFinding(refreshB), false))
	refreshWantReferenced(t, refreshLine(t, lines, refreshFinding(refreshA), true), refreshA, nil)
}

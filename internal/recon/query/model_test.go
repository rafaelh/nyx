package query_test

import (
	"encoding/csv"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/testkit"
)

// fixtureOptions vary the engagement modelFixture records.
type fixtureOptions struct {
	running    bool // a run holds the engagement
	noRunInfo  bool // the engagement is from before runs recorded themselves
	unfinished bool // the run ended without finishing
}

// modelFixture records a small engagement in a state database and builds the query model over a
// read-only view of it: the root a.com and the netblock 198.51.100.0/24 as inputs, www.a.com at
// 198.51.100.5 and one run that checked port 22 and skipped nothing.
func modelFixture(t *testing.T, o fixtureOptions) *query.Model {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.db")
	at := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	s, err := store.Open(path, store.Options{Clock: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	for kind, value := range map[string]string{"root": "a.com", "cidr": "198.51.100.0/24"} {
		if err := s.AddInput(kind, value); err != nil {
			t.Fatal(err)
		}
	}
	s.Complete("seed", "k", []store.Obs{
		testkit.Obs("hostname", "www.a.com"), testkit.ResolutionObs("www.a.com", "A", "198.51.100.5"), testkit.Obs("ip", "198.51.100.5"),
		testkit.Obs("web_service", "https://www.a.com", "url", "https://www.a.com", "host", "www.a.com", "port", float64(443),
			"title", "=SUM(1)\x1b[31m red"),
		kinds.Netblock.Obs("203.0.113.0/24", kinds.NetblockAttrs{}), kinds.Organisation.Obs("Initech Pty Ltd"),
	})
	if !o.noRunInfo {
		if err := s.StartRunWith(nil, store.RunSettings{Ports: []int{22}}); err != nil {
			t.Fatal(err)
		}
		if err := s.EndRun(); err != nil {
			t.Fatal(err)
		}
		if !o.unfinished {
			if err := s.FinishRun(nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	ro, err := store.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	var m *query.Model
	err = ro.View(func(r store.Reader) (err error) {
		m, err = query.Build(r, query.Options{Settings: config.Defaults(), Today: "2026-11-02",
			Running: func() (bool, error) { return o.running, nil }})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The model holds the rows of every output file as nyx writes them, the run, the settings, and
// what the engagement has a record of.
func TestBuildModel(t *testing.T) {
	t.Parallel()
	m := modelFixture(t, fixtureOptions{})

	if m.Run.Status != query.StatusCompleted || m.Run.Started == nil || *m.Run.Started != "2026-11-01T09:00:00Z" ||
		m.Run.Ended == nil || *m.Run.Ended != "2026-11-01T09:00:00Z" {
		t.Errorf("run = %+v, want the completed run of 2026-11-01", m.Run)
	}
	if m.Settings != query.SettingsRecorded || !slices.Equal(m.Policy.Ports, []int{22}) {
		t.Errorf("settings %q with ports %v, want the recorded ones: port 22", m.Settings, m.Policy.Ports)
	}
	if m.RecordedThrough != "2026-11-01" {
		t.Errorf("recorded through %q, want 2026-11-01", m.RecordedThrough)
	}
	if len(m.Files()) != len(output.Default()) {
		t.Errorf("%d files, want one for each of output.Default()'s %d", len(m.Files()), len(output.Default()))
	}
	hosts := m.Rows("subdomains.txt")
	if len(hosts) != 1 || hosts[0].Cells[0] != "www.a.com" {
		t.Errorf("subdomains.txt rows = %v, want www.a.com alone", hosts)
	}
	if ips := m.Rows("ips.csv"); len(ips) != 1 || ips[0].Cells[0] != "198.51.100.5" || !ips[0].Current {
		t.Errorf("ips.csv rows = %v, want the one current address", ips)
	}
	if m.Rows("no-such-file.csv") != nil {
		t.Error("an unknown file has rows")
	}

	if !m.HostRecorded("WWW.a.com") || !m.HostRecorded("a.com") || m.HostRecorded("other.a.com") {
		t.Error("HostRecorded: want www.a.com and the input root recorded, other.a.com not")
	}
	if !m.AddrRecorded(netip.MustParseAddr("198.51.100.5")) || m.AddrRecorded(netip.MustParseAddr("198.51.100.6")) {
		t.Error("AddrRecorded: want 198.51.100.5 recorded, .6 not")
	}
	if c, ok := m.Candidates.Netblock(netip.MustParsePrefix("203.0.113.64/26")); !ok || c.String() != "203.0.113.0/24" {
		t.Errorf("the candidate netblock holding 203.0.113.64/26 = %v, %v, want 203.0.113.0/24", c, ok)
	}
}

// The status is in progress while the run lock is held, whatever else is recorded; otherwise did
// not finish for a run marked unfinished, completed for one that finished, and unknown for an
// engagement from before runs recorded themselves, which is answered from the current settings.
func TestBuildModelStatusAndSettings(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, status, settings string
		o                      fixtureOptions
	}{
		{"held", query.StatusInProgress, query.SettingsRecorded, fixtureOptions{running: true}},
		{"held with no run info", query.StatusInProgress, query.SettingsCurrent, fixtureOptions{running: true, noRunInfo: true}},
		{"unfinished", query.StatusDidNotFinish, query.SettingsRecorded, fixtureOptions{unfinished: true}},
		{"finished", query.StatusCompleted, query.SettingsRecorded, fixtureOptions{}},
		{"no run info", query.StatusUnknown, query.SettingsCurrent, fixtureOptions{noRunInfo: true}},
	} {
		m := modelFixture(t, c.o)
		if m.Run.Status != c.status || m.Settings != c.settings {
			t.Errorf("%s: status %q settings %q, want %q and %q", c.name, m.Run.Status, m.Settings, c.status, c.settings)
		}
		if c.o.noRunInfo && (m.Run.Started != nil || m.Run.Ended != nil || !slices.Equal(m.Policy.Ports, config.Defaults().Ports)) {
			t.Errorf("%s: run %+v ports %v, want no times and the current ports", c.name, m.Run, m.Policy.Ports)
		}
	}
}

// A URL with a scheme nyx does not request is answered with its host's class, and the rule that
// refuses the scheme.
func TestCheckURLScheme(t *testing.T) {
	t.Parallel()
	m := modelFixture(t, fixtureOptions{})
	it, err := query.ParseItem("ftp://www.a.com/x")
	if err != nil {
		t.Fatal(err)
	}
	e, ok := m.Check(it).(*query.ContactEntry)
	if !ok {
		t.Fatalf("a URL's answer is %T, want a *ContactEntry", m.Check(it))
	}
	if e.Class != query.ClassInScope || !e.Recorded || e.Verdict.HTTP.Allowed || e.Verdict.HTTP.Rule == nil || *e.Verdict.HTTP.Rule != "scheme-not-requested" {
		t.Errorf("ftp URL answered %+v, want in scope, recorded, refused by scheme-not-requested", e)
	}
}

// Table is each CSV as nyx writes it: rendering the model's snapshot with the output writer gives
// files that a table reads back cell for cell, and a file nyx would not write has no rows.
func TestTableIsTheWrittenFile(t *testing.T) {
	t.Parallel()
	m := modelFixture(t, fixtureOptions{})
	dir := t.TempDir()
	if err := output.NewWriter(dir, false).Render(m.Files(), m.Snapshot); err != nil {
		t.Fatal(err)
	}
	written := 0
	for _, f := range m.Files() {
		if f.Format != output.CSV {
			continue
		}
		header, rows := m.Table(f.Name)
		fh, err := os.Open(filepath.Join(dir, f.Name))
		if errors.Is(err, os.ErrNotExist) {
			if len(rows) != 0 {
				t.Errorf("%s is not written, but its table has %d rows", f.Name, len(rows))
			}
			continue
		} else if err != nil {
			t.Fatal(err)
		}
		recs, err := csv.NewReader(fh).ReadAll()
		fh.Close()
		if err != nil {
			t.Fatal(err)
		}
		written++
		if !slices.Equal(recs[0], header) || len(recs)-1 != len(rows) {
			t.Errorf("%s: header %v with %d rows, want %v with %d", f.Name, header, len(rows), recs[0], len(recs)-1)
			continue
		}
		for i, row := range rows {
			if !slices.Equal(recs[i+1], row) {
				t.Errorf("%s row %d = %q, want %q", f.Name, i, row, recs[i+1])
			}
		}
	}
	if h, rows := m.Table("web-services.csv"); len(rows) != 1 || rows[0][slices.Index(h, "title")] != "'=SUM(1) red" {
		t.Errorf("web-services.csv rows = %q, want the title cleaned and its formula quoted", rows)
	}
	if written < 3 {
		t.Errorf("only %d files were written: the fixture compares too little", written)
	}
	if h, rows := m.Table("subdomains.txt"); h != nil || rows != nil {
		t.Errorf("a TXT file has a table: %v %v", h, rows)
	}
}

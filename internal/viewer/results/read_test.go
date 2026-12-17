package results

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/layout"
)

// wantTabs is every tab and its files, in order, with every file nyx recon writes present and
// two risk files it does not name.
var wantTabs = []struct {
	name  string
	files []string
}{
	{"Scope", []string{"scope.csv", "candidates.csv", "excluded.csv"}},
	{"Hosts", []string{"subdomains.txt", "unresolved.txt", "wildcard-excluded.txt", "resolutions.csv", "ips.csv", "provider-hosts.csv"}},
	{"Web", []string{"web-services.csv", "urls.csv", "technologies.csv", "unfetched-urls.csv"}},
	{"Services", []string{"open-ports.csv", "email-posture.csv"}},
	{"Third parties", []string{"third-parties.csv", "code-mentions.csv"}},
	{"Findings", []string{
		"risk-takeover.csv", "risk-exposure.csv", "risk-storage.csv", "risk-sensitive-paths.csv", "risk-email.csv", "risk-dns.csv", "risk-ports.csv",
		"risk-certificates.csv", "risk-web-posture.csv", "risk-shared-certificate.csv", "risk-code-secret.csv", "risk-wildcard.csv", "risk-same-page.csv", "risk-eol-software.csv", "risk-origin-exposure.csv",
		"risk-abusive-network.csv", "risk-threatfox.csv", "risk-aaa.csv", "risk-zzz.csv", "storage-unattributed.csv",
	}},
	{"Changes", []string{"changes.csv"}},
}

// writeEveryOutputFile writes each file schema.Files() names into dir, a CSV with its header
// and one row and a TXT file with one line.
func writeEveryOutputFile(t *testing.T, dir string) {
	t.Helper()
	for _, f := range schema.Files() {
		if f.Format == schema.TXT {
			write(t, dir, f.Name, "www.example.com\n")
			continue
		}
		header := slices.Concat(f.Names(), schema.RunColumns)
		row := make([]string, len(header))
		for i := range row {
			row[i] = "v"
		}
		write(t, dir, f.Name, csvFile(strings.Join(header, ","), strings.Join(row, ",")))
	}
}

// The tabs are the seven always shown, then Other.
func TestTabNames_AreTheEightTabsInOrder(t *testing.T) {
	t.Parallel()
	want := []string{"Scope", "Hosts", "Web", "Services", "Third parties", "Findings", "Changes"}
	if got := FixedTabs(); !slices.Equal(got, want) {
		t.Errorf("FixedTabs() = %q, want %q", got, want)
	}
	if got := TabNames(); !slices.Equal(got, append(want, "Other")) {
		t.Errorf("TabNames() = %q, want the fixed tabs and Other", got)
	}
}

// With every file present, the tabs and their sections follow the tab table, and unknown risk
// files go after the named ones and before storage-unattributed.csv.
func TestRead_EveryFileGoesInItsTabInOrder(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeEveryOutputFile(t, dir)
	write(t, dir, "risk-zzz.csv", sampleCSV)
	write(t, dir, "risk-aaa.csv", sampleCSV)
	stateDB(t, dir)
	r := mustRead(t, dir)
	var names []string
	for _, w := range wantTabs {
		names = append(names, w.name)
	}
	if got := tabNames(r); !slices.Equal(got, names) {
		t.Fatalf("tabs = %q, want %q (no Other without another file)", got, names)
	}
	for i, w := range wantTabs {
		if got := files(r.Tabs[i]); !slices.Equal(got, w.files) {
			t.Errorf("%s: files = %q, want %q", w.name, got, w.files)
		}
	}
}

// Every file nyx recon can write falls in exactly one of the first seven tabs, never in Other.
func TestRead_EveryOutputFileIsInExactlyOneOfTheFirstSevenTabs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeEveryOutputFile(t, dir)
	r := mustRead(t, dir)
	first7 := TabNames()
	if len(first7) > 7 {
		first7 = first7[:7]
	}
	in := map[string][]string{}
	for _, tab := range r.Tabs {
		for _, f := range files(tab) {
			in[f] = append(in[f], tab.Name)
		}
	}
	for _, f := range schema.Files() {
		tabs := in[f.Name]
		if len(tabs) != 1 || !slices.Contains(first7, tabs[0]) {
			t.Errorf("%s is in tabs %q, want exactly one of %q", f.Name, tabs, first7)
		}
	}
	if len(r.Tabs) != 7 {
		t.Errorf("tabs = %q, want the first seven and no Other", tabNames(r))
	}
}

// A directory with only the state database reads as seven tabs with no sections.
func TestRead_OnlyTheStateDatabaseGivesSevenEmptyTabs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stateDB(t, dir)
	r := mustRead(t, dir)
	if got, want := tabNames(r), TabNames(); len(want) < 7 || !slices.Equal(got, want[:7]) {
		t.Fatalf("tabs = %q, want the first seven of %q", got, want)
	}
	for _, tab := range r.Tabs {
		if len(tab.Sections) != 0 {
			t.Errorf("%s has sections %q, want none", tab.Name, files(tab))
		}
	}
}

// Other holds every other .csv and .txt file in name order, and nothing else: dot-names,
// other extensions and subdirectories are left out everywhere.
func TestRead_OtherHoldsUnknownCSVAndTXTFilesInNameOrder(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "scope.csv", sampleCSV)
	write(t, dir, "notes.txt", "a note\n")
	write(t, dir, "extra.csv", sampleCSV)
	write(t, dir, "assets.csv", sampleCSV)
	write(t, dir, "._scope.csv", sampleCSV)
	write(t, dir, "._risk-zzz.csv", sampleCSV)
	write(t, dir, ".hidden.txt", "hidden\n")
	write(t, dir, "._notes.txt", "hidden\n")
	write(t, dir, "readme.md", "# readme\n")
	write(t, dir, "data.json", "{}\n")
	write(t, dir, "scope.csv.bak", sampleCSV)
	mkdir(t, dir, "folder.csv")
	write(t, dir, "nested/inner.csv", sampleCSV)
	stateDB(t, dir)
	r := mustRead(t, dir)
	want := []string{"Scope", "Hosts", "Web", "Services", "Third parties", "Findings", "Changes", "Other"}
	if got := tabNames(r); !slices.Equal(got, want) {
		t.Fatalf("tabs = %q, want %q", got, want)
	}
	if got, want := files(r.Tabs[7]), []string{"assets.csv", "extra.csv", "notes.txt"}; !slices.Equal(got, want) {
		t.Errorf("Other: files = %q, want %q", got, want)
	}
	if got, want := files(r.Tabs[0]), []string{"scope.csv"}; !slices.Equal(got, want) {
		t.Errorf("Scope: files = %q, want %q", got, want)
	}
	for _, tab := range r.Tabs[1:7] {
		if len(tab.Sections) != 0 {
			t.Errorf("%s has sections %q, want none", tab.Name, files(tab))
		}
	}
}

// Other is not shown when the only other files are dot-named, not .csv or .txt, or the run file
// that names the run that wrote the others.
func TestRead_NoOtherTabWithoutAnUnknownFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "scope.csv", sampleCSV)
	write(t, dir, "run.txt", "run: 1\nstarted: 2026-11-01T09:00:00Z\nwritten: 2026-11-01T09:00:00Z\n")
	write(t, dir, "._scope.csv", sampleCSV)
	write(t, dir, ".notes.txt", "hidden\n")
	write(t, dir, "readme.md", "# readme\n")
	mkdir(t, dir, "folder.txt")
	r := mustRead(t, dir)
	if got := tabNames(r); len(got) != 7 || slices.Contains(got, "Other") {
		t.Errorf("tabs = %q, want the first seven and no Other", got)
	}
}

// A CSV's rows do not count its header line; its header is the file's own.
func TestRead_ACSVSectionHasItsHeaderAndRows(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "scope.csv", csvFile("type,value,source,current,first_seen,last_seen",
		"root,example.com,input,true,2026-10-01,2026-11-01",
		"hostname,www.example.com,crtsh,true,2026-10-02,2026-11-01",
		"netblock,192.0.2.0/24,input,false,2026-10-03,2026-10-04",
	))
	s := section(t, mustRead(t, dir), "scope.csv")
	if s.Format != CSV {
		t.Errorf("Format = %v, want CSV", s.Format)
	}
	if got, want := texts(s.Header), []string{"type", "value", "source", "current", "first_seen", "last_seen"}; !slices.Equal(got, want) {
		t.Errorf("Header = %q, want %q", got, want)
	}
	want := [][]string{
		{"root", "example.com", "input", "true", "2026-10-01", "2026-11-01"},
		{"hostname", "www.example.com", "crtsh", "true", "2026-10-02", "2026-11-01"},
		{"netblock", "192.0.2.0/24", "input", "false", "2026-10-03", "2026-10-04"},
	}
	if got := rowTexts(s.Rows); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("Rows = %q, want %q", got, want)
	}
	if s.Problem != "" {
		t.Errorf("Problem = %q, want none", s.Problem)
	}
}

func TestRead_ACSVWithOnlyAHeaderHasNoRows(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "excluded.csv", "value,reason,current,first_seen,last_seen\n")
	s := section(t, mustRead(t, dir), "excluded.csv")
	if len(s.Rows) != 0 || len(s.Header) != 5 || s.Problem != "" {
		t.Errorf("section = %+v, want the five header names and no rows", s)
	}
}

// A TXT file is one value per line: a trailing carriage return is trimmed, the final newline
// makes no line, and a file without a final newline keeps its last line.
func TestRead_ATXTSectionIsOneValuePerLine(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, content string
		want          []string
	}{
		{"newline ended", "a.example.com\nb.example.com\nc.example.com\n", []string{"a.example.com", "b.example.com", "c.example.com"}},
		{"carriage returns", "a.example.com\r\nb.example.com\r\n", []string{"a.example.com", "b.example.com"}},
		{"no final newline", "a.example.com\nb.example.com", []string{"a.example.com", "b.example.com"}},
		{"an empty line", "a.example.com\n\nb.example.com\n", []string{"a.example.com", "", "b.example.com"}},
		{"one line", "a.example.com\n", []string{"a.example.com"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, dir, "subdomains.txt", c.content)
			s := section(t, mustRead(t, dir), "subdomains.txt")
			if s.Format != TXT {
				t.Errorf("Format = %v, want TXT", s.Format)
			}
			if s.Header != nil {
				t.Errorf("Header = %q, want none for a TXT file", texts(s.Header))
			}
			var got []string
			for _, row := range s.Rows {
				if len(row) != 1 {
					t.Fatalf("a TXT line has %d cells, want 1: %q", len(row), texts(row))
				}
				got = append(got, row[0].Text)
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("lines = %q, want %q", got, c.want)
			}
		})
	}
}

// Each cell's width is its width in terminal cells, so wide characters count twice.
func TestRead_EachCellCarriesItsWidth(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "scope.csv", csvFile("type,値,current,first_seen,last_seen",
		"hostname,東京.example.jp,true,2026-10-01,2026-11-01"))
	write(t, dir, "subdomains.txt", "東京.example.jp\nwww.example.com\n")
	r := mustRead(t, dir)
	scope := section(t, r, "scope.csv")
	if len(scope.Rows) != 1 || len(scope.Rows[0]) < 2 {
		t.Fatalf("scope.csv rows = %q, want one row", rowTexts(scope.Rows))
	}
	if c := scope.Rows[0][1]; c.Text != "東京.example.jp" || c.Width != 15 {
		t.Errorf("CJK cell = %+v, want width 15", c)
	}
	if len(scope.Header) < 2 || scope.Header[1].Width != 2 {
		t.Errorf("header = %+v, want the CJK name 2 cells wide", scope.Header)
	}
	for _, s := range []Section{scope, section(t, r, "subdomains.txt")} {
		cells := slices.Clone(s.Header)
		for _, row := range s.Rows {
			cells = append(cells, row...)
		}
		if len(cells) == 0 {
			t.Errorf("%s has no cells", s.File)
		}
		for _, c := range cells {
			if c.Width != layout.Measure(c.Text) {
				t.Errorf("%s: cell %q has width %d, want %d", s.File, c.Text, c.Width, layout.Measure(c.Text))
			}
		}
	}
}

// A cancelled context stops Read with an error that wraps the context's.
func TestRead_ACancelledContextStopsReading(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeEveryOutputFile(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Read(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Errorf("Read with a cancelled context: %v, want an error wrapping %v", err, context.Canceled)
	}
}

// Read checks the context between files, so a cancel after the listing stops it too.
func TestRead_ACancelBetweenFilesStopsReading(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeEveryOutputFile(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listed := false
	_, err := new(Reader).read(ctx, dir, func() { listed = true; cancel() })
	if !listed {
		t.Errorf("the hook after listing never ran")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Read cancelled after listing: %v, want an error wrapping %v", err, context.Canceled)
	}
}

// A file listed but removed before it is read is absent, and the other files still read.
func TestRead_AFileRemovedAfterListingIsAbsent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "scope.csv", sampleCSV)
	write(t, dir, "candidates.csv", sampleCSV)
	write(t, dir, "subdomains.txt", "www.example.com\n")
	write(t, dir, "notes.csv", sampleCSV)
	listed := false
	r, err := new(Reader).read(context.Background(), dir, func() {
		listed = true
		for _, name := range []string{"candidates.csv", "notes.csv"} {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				t.Error(err)
			}
		}
	})
	if err != nil {
		t.Fatalf("read: %v, want no error", err)
	}
	if !listed {
		t.Errorf("the hook after listing never ran")
	}
	got := allFiles(r)
	want := map[string][]string{"Scope": {"scope.csv"}, "Hosts": {"subdomains.txt"}}
	for _, tab := range r.Tabs {
		if !slices.Equal(got[tab.Name], want[tab.Name]) {
			t.Errorf("%s: files = %q, want %q", tab.Name, got[tab.Name], want[tab.Name])
		}
	}
	if len(r.Tabs) != 7 {
		t.Errorf("tabs = %q, want the first seven and no Other", tabNames(r))
	}
}

package schema_test

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// Every file has a unique name, its tab, and a format its name agrees with; a CSV has columns and
// a TXT file none.
func TestFiles_AreWellFormed(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	n := 0
	for _, tab := range schema.Tabs() {
		if len(tab.Files) == 0 {
			t.Errorf("tab %q has no files", tab.Name)
		}
		for _, f := range tab.Files {
			n++
			if seen[f.Name] {
				t.Errorf("%s is described twice", f.Name)
			}
			seen[f.Name] = true
			if f.Tab != tab.Name {
				t.Errorf("%s has tab %q, want %q", f.Name, f.Tab, tab.Name)
			}
			if got, ok := schema.Lookup(f.Name); !ok || got.Tab != tab.Name {
				t.Errorf("Lookup(%s) = %+v, %v", f.Name, got, ok)
			}
			switch {
			case f.Format == schema.CSV && (len(f.Columns) == 0 || f.Name[len(f.Name)-4:] != ".csv"):
				t.Errorf("CSV %s has %d columns", f.Name, len(f.Columns))
			case f.Format == schema.TXT && (len(f.Columns) != 0 || f.Name[len(f.Name)-4:] != ".txt"):
				t.Errorf("TXT %s has %d columns", f.Name, len(f.Columns))
			}
		}
	}
	if len(schema.Files()) != n {
		t.Errorf("Files() has %d files, the tabs %d", len(schema.Files()), n)
	}
}

// Every column a file names (its grouping column, the URL that stands in for it, and the column
// that types another) is one of its columns, and no file declares a run column of its own.
func TestFiles_NameTheirOwnColumns(t *testing.T) {
	t.Parallel()
	for _, f := range schema.Files() {
		names := f.Names()
		for _, want := range []string{f.GroupBy, f.GroupFromURL} {
			if want != "" && !slices.Contains(names, want) {
				t.Errorf("%s names column %q, which it lacks", f.Name, want)
			}
		}
		for _, c := range f.Columns {
			if schema.IsRunColumn(c.Name) {
				t.Errorf("%s declares run column %q", f.Name, c.Name)
			}
			if c.Type == schema.ByColumn && !slices.Contains(names, c.By) {
				t.Errorf("%s %s is typed by %q, which it lacks", f.Name, c.Name, c.By)
			}
		}
		if f.GroupFromURL != "" && schema.ColumnOf(f.Name, f.GroupFromURL).Type != schema.URL {
			t.Errorf("%s takes its group from %q, which is not a URL", f.Name, f.GroupFromURL)
		}
	}
}

// Every risk file is one, is in the Findings tab and is grouped by severity.
func TestFiles_RiskFilesAreFindingsGroupedBySeverity(t *testing.T) {
	t.Parallel()
	risks := 0
	for _, f := range schema.Files() {
		if !schema.IsRiskFile(f.Name) {
			continue
		}
		risks++
		if f.Tab != schema.TabFindings || f.GroupBy != "severity" || schema.ColumnOf(f.Name, "severity").Type != schema.Severity {
			t.Errorf("%s: tab %q, grouped by %q", f.Name, f.Tab, f.GroupBy)
		}
	}
	if risks == 0 {
		t.Error("the schema has no risk files")
	}
	if got := schema.RiskFile("ports"); got != "risk-ports.csv" || !schema.IsRiskFile(got) {
		t.Errorf("RiskFile(ports) = %q", got)
	}
}

// A column is typed as its file declares; a column the schema does not declare, in a file it
// knows or not, is typed by its name, with no list.
func TestColumnOf_DeclaredElseByName(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		file, column string
		want         schema.Column
	}{
		{"scope.csv", "value", schema.Column{Name: "value", Type: schema.ByColumn, By: "type"}},
		{"excluded.csv", "value", schema.Column{Name: "value", Type: schema.ByContent}},
		{"notes.csv", "value", schema.Column{Name: "value"}},
		{"risk-abusive-network.csv", "asns_updated", schema.Column{Name: "asns_updated", Type: schema.Date}},
		{"notes.csv", "asns_updated", schema.Column{Name: "asns_updated"}},
		{"ips.csv", "hostnames", schema.Column{Name: "hostnames", Type: schema.Host, Sep: ";"}},
		{"notes.csv", "hostnames", schema.Column{Name: "hostnames", Type: schema.Host}},
		{"urls.csv", "found_by", schema.Column{Name: "found_by", Sep: ","}},
		{"ips.csv", "current", schema.Column{Name: "current", Type: schema.YesNo}},
		{"ips.csv", "old_column", schema.Column{Name: "old_column"}},
		{"notes.csv", "confidence", schema.Column{Name: "confidence", Type: schema.Confidence}},
	} {
		if got := schema.ColumnOf(c.file, c.column); got != c.want {
			t.Errorf("ColumnOf(%s, %s) = %+v, want %+v", c.file, c.column, got, c.want)
		}
	}
}

// Join joins a list column with its separator and refuses a column that is not a list.
func TestJoin_UsesTheColumnsSeparator(t *testing.T) {
	t.Parallel()
	if got := schema.MustLookup("urls.csv").Join("found_by", []string{"crawl", "wayback"}); got != "crawl,wayback" {
		t.Errorf("urls.csv found_by = %q", got)
	}
	if got := schema.MustLookup("ips.csv").Join("hostnames", []string{"a", "b"}); got != "a;b" {
		t.Errorf("ips.csv hostnames = %q", got)
	}
	for _, column := range []string{"owner", "missing"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Join(ips.csv, %s) did not panic", column)
				}
			}()
			schema.MustLookup("ips.csv").Join(column, []string{"a"})
		}()
	}
}

// A value that starts like a formula is quoted, and unquoting gives it back; any other value is
// left alone both ways.
func TestFormulaQuote_RoundTrips(t *testing.T) {
	t.Parallel()
	for in, quoted := range map[string]string{
		"=cmd()": "'=cmd()", "+1": "'+1", "-1": "'-1", "@x": "'@x",
		"": "", "a=b": "a=b", "'": "'", "'x": "'x",
	} {
		if got := schema.QuoteFormula(in); got != quoted {
			t.Errorf("QuoteFormula(%q) = %q, want %q", in, got, quoted)
		}
		if got := schema.UnquoteFormula(quoted); got != in {
			t.Errorf("UnquoteFormula(%q) = %q, want %q", quoted, got, in)
		}
	}
}

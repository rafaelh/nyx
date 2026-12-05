package results

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// listColumns are the columns nyx writes as joined lists, and those nyx view combines into
// lists (schema File.Combine), by file, and the separator of each.
var listColumns = []struct {
	sep, file string
	columns   []string
}{
	{";", "ips.csv", []string{"hostnames", "provider", "service", "srv_ports", "internetdb_tags", "internetdb_cpes", "internetdb_vulns"}},
	{";", "provider-hosts.csv", []string{"provider", "service"}},
	{";", "resolutions.csv", []string{"source"}},
	{";", "open-ports.csv", []string{"hostnames", "source", "technologies"}},
	{";", "web-services.csv", []string{"technologies", "tls_sans", "insecure_cookies", "version_disclosure", "analytics_ids", "pixel_ids", "favicon_hash", "copyright"}},
	{";", "email-posture.csv", []string{"mx", "dkim_selectors", "mx_self_hosted"}},
	{";", "candidates.csv", []string{"sources"}},
	{";", "code-mentions.csv", []string{"hostnames"}},
	{";", "storage-unattributed.csv", []string{"first_keys", "generated_from"}},
	{";", "risk-storage.csv", []string{"first_keys", "referenced_by"}},
	{";", "risk-ports.csv", []string{"hostnames"}},
	{";", "risk-eol-software.csv", []string{"hostnames"}},
	{";", "risk-abusive-network.csv", []string{"hostnames", "drop_networks", "drop_asn", "networks", "asn"}},
	{";", "risk-origin-exposure.csv", []string{"found_by"}},
	{";", "risk-takeover.csv", []string{"type"}},
	{";", "risk-certificates.csv", []string{"type"}},
	{";", "urls.csv", []string{"technologies"}},
	{";", "technologies.csv", []string{"categories", "found_by"}},
	{",", "urls.csv", []string{"found_by"}},
	{",", "unfetched-urls.csv", []string{"found_by"}},
	{", ", "technologies.csv", []string{"port", "url"}},
}

// wholeColumns are free text that may hold a separator but is shown whole.
var wholeColumns = []struct{ file, column string }{
	{"risk-takeover.csv", "detail"},
	{"email-posture.csv", "spf"},
	{"email-posture.csv", "dmarc"},
	{"web-services.csv", "title"},
	{"open-ports.csv", "banner"},
	{"resolutions.csv", "value"},
}

func TestListSeparator_ListColumnsHaveTheirSeparator(t *testing.T) {
	t.Parallel()
	for _, l := range listColumns {
		for _, c := range l.columns {
			if got := ListSeparator(l.file, c); got != l.sep {
				t.Errorf("ListSeparator(%q, %q) = %q, want %q", l.file, c, got, l.sep)
			}
		}
	}
}

func TestListSeparator_FreeTextIsShownWhole(t *testing.T) {
	t.Parallel()
	for _, w := range wholeColumns {
		if got := ListSeparator(w.file, w.column); got != "" {
			t.Errorf("ListSeparator(%q, %q) = %q, want none", w.file, w.column, got)
		}
	}
}

// The list columns are file-qualified: a column that is a list in one file is not in another,
// and nothing in an Other-tab file is split.
func TestListSeparator_IsQualifiedByFile(t *testing.T) {
	t.Parallel()
	cases := []struct{ file, column string }{
		{"risk-email.csv", "type"},
		{"risk-web-posture.csv", "type"},
		{"candidates.csv", "type"},
		{"resolutions.csv", "type"},
		{"risk-origin-exposure.csv", "confirmed_by"},
		{"third-parties.csv", "provider"},
		{"ips.csv", "owner"},
		{"ips.csv", "current"},
		{"notes.csv", "hostnames"},
		{"notes.csv", "found_by"},
		{"extra.txt", "hostnames"},
		{"urls.csv", "url"},
	}
	for _, c := range cases {
		if got := ListSeparator(c.file, c.column); got != "" {
			t.Errorf("ListSeparator(%q, %q) = %q, want none", c.file, c.column, got)
		}
	}
	// The Other tab splits nothing, whatever its files' columns are called.
	for _, l := range listColumns {
		for _, c := range l.columns {
			if got := ListSeparator("other-"+l.file, c); got != "" {
				t.Errorf("ListSeparator(%q, %q) = %q, want none for an Other-tab file", "other-"+l.file, c, got)
			}
		}
	}
}

// Every file and column the list and free-text tables name is one nyx recon writes.
func TestListSeparator_TablesMatchTheOutputFiles(t *testing.T) {
	t.Parallel()
	columns := map[string][]string{}
	for _, f := range schema.Files() {
		columns[f.Name] = slices.Concat(f.Names(), schema.RunColumns)
	}
	check := func(file, column string) {
		cols, ok := columns[file]
		switch {
		case !ok:
			t.Errorf("%s is not a file schema.Files() writes", file)
		case !slices.Contains(cols, column):
			t.Errorf("%s has no column %q; its columns are %q", file, column, cols)
		}
	}
	for _, l := range listColumns {
		for _, c := range l.columns {
			check(l.file, c)
		}
	}
	for _, w := range wholeColumns {
		check(w.file, w.column)
	}

	// Every other column nyx recon writes is shown whole.
	want := map[[2]string]string{}
	for _, l := range listColumns {
		for _, c := range l.columns {
			want[[2]string{l.file, c}] = l.sep
		}
	}
	for file, cols := range columns {
		for _, c := range cols {
			if got, w := ListSeparator(file, c), want[[2]string{file, c}]; got != w {
				t.Errorf("ListSeparator(%q, %q) = %q, want %q", file, c, got, w)
			}
		}
	}
}

// groupColumns are the files nyx view groups and the column of each; every risk-*.csv is grouped
// by severity besides.
var groupColumns = map[string]string{
	"storage-unattributed.csv": "severity",
	"resolutions.csv":          "name",
	"open-ports.csv":           "ip",
	"urls.csv":                 "host",
	"unfetched-urls.csv":       "host",
	"web-services.csv":         "host",
	"third-parties.csv":        "root",
	"code-mentions.csv":        "repository",
	"scope.csv":                "type",
	"changes.csv":              "change",
	"technologies.csv":         "technology",
}

// The grouped files and their columns are ones nyx recon writes, every risk file it writes is
// grouped by severity, and no other file it writes is grouped.
func TestGroupRows_TableMatchesTheOutputFiles(t *testing.T) {
	t.Parallel()
	columns := map[string][]string{}
	for _, f := range schema.Files() {
		if f.Format == schema.CSV {
			columns[f.Name] = slices.Concat(f.Names(), schema.RunColumns)
		}
	}
	for file, column := range groupColumns {
		cols, ok := columns[file]
		switch {
		case !ok:
			t.Errorf("%s is not a CSV file schema.Files() writes", file)
		case !slices.Contains(cols, column):
			t.Errorf("%s has no column %q; its columns are %q", file, column, cols)
		}
	}

	risks := 0
	for file, cols := range columns {
		want := groupColumns[file]
		if strings.HasPrefix(file, "risk-") {
			risks++
			want = "severity"
			if !slices.Contains(cols, want) {
				t.Errorf("%s has no column %q; its columns are %q", file, want, cols)
			}
		}
		checkGroupedBy(t, file, cols, want)
	}
	if risks == 0 {
		t.Errorf("schema.Files() writes no risk-*.csv, want some to check")
	}
}

// checkGroupedBy checks that groupRows groups two rows of file, with header cols and different
// in every cell, by the column want, or leaves them ungrouped when want is empty.
func checkGroupedBy(t *testing.T, file string, cols []string, want string) {
	t.Helper()
	sec := Section{File: file, Format: CSV}
	for _, c := range cols {
		sec.Header = append(sec.Header, cell(c))
	}
	for r := range 2 {
		var row []Cell
		for _, c := range cols {
			v := fmt.Sprintf("%s-%d", c, r)
			if c == "current" {
				v = "true"
			}
			row = append(row, cell(v))
		}
		sec.Rows = append(sec.Rows, row)
	}
	got := groupRows(sec)
	by := ""
	if got.GroupBy >= 0 && got.GroupBy < len(got.Header) {
		by = got.Header[got.GroupBy].Text
	}
	switch {
	case want == "" && got.Grouped:
		t.Errorf("%s is grouped by column %d %q, want it ungrouped", file, got.GroupBy, by)
	case want == "" && (len(got.Groups) != 1 || got.Groups[0].Kind != GroupWhole || !slices.Equal(got.Groups[0].Rows, []int{0, 1})):
		t.Errorf("%s: %d groups, want one GroupWhole holding rows [0 1]", file, len(got.Groups))
	case want != "" && !got.Grouped:
		t.Errorf("%s is ungrouped, want it grouped by %q", file, want)
	case want != "" && by != want:
		t.Errorf("%s is grouped by column %d %q, want %q", file, got.GroupBy, by, want)
	}
}

// Severities rank high, medium, low in any case, then anything else.
func TestSeverityRank_HighMediumLowThenAnythingElse(t *testing.T) {
	t.Parallel()
	order := []string{"high", "medium", "low"}
	for i := 1; i < len(order); i++ {
		if a, b := severityRank(order[i-1]), severityRank(order[i]); a >= b {
			t.Errorf("severityRank(%q) = %d, severityRank(%q) = %d, want the first lower", order[i-1], a, order[i], b)
		}
	}
	for _, level := range order {
		for _, v := range []string{strings.ToUpper(level), strings.ToUpper(level[:1]) + level[1:]} {
			if a, b := severityRank(v), severityRank(level); a != b {
				t.Errorf("severityRank(%q) = %d, want %q's %d", v, a, level, b)
			}
		}
	}
	low := severityRank("low")
	for _, other := range []string{"", "other", "critical", "info"} {
		if r := severityRank(other); r <= low {
			t.Errorf("severityRank(%q) = %d, want more than low's %d", other, r, low)
		}
	}
}

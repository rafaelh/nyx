package results

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/layout"
)

// defaultHeader is the header nyx recon writes for file: its columns, then the three it adds.
func defaultHeader(t *testing.T, file string) []string {
	t.Helper()
	for _, f := range schema.Files() {
		if f.Name == file {
			return slices.Concat(f.Names(), schema.RunColumns)
		}
	}
	t.Fatalf("%s is not a file schema.Files() writes", file)
	return nil
}

// fields is one row's values by column name; a column it does not name is empty.
type fields map[string]string

// csvSection parses a CSV of header and rows into the section of file, as Read does before it
// groups, failing the test on a problem.
func csvSection(t *testing.T, file string, header []string, rows ...fields) Section {
	t.Helper()
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(header); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		rec := make([]string, len(header))
		for i, c := range header {
			rec[i] = r[c]
		}
		if err := w.Write(rec); err != nil {
			t.Fatal(err)
		}
	}
	w.Flush()
	s := Section{File: file, Format: CSV}
	parseCSV(&s, buf.Bytes())
	if s.Problem != "" {
		t.Fatalf("%s: %s", file, s.Problem)
	}
	return s
}

// gotGroup is a group as the tests compare it: its kind, its value (for a GroupValue group
// only) and its rows.
type gotGroup struct {
	kind  GroupKind
	value string
	rows  []int
}

func (g gotGroup) String() string {
	name := map[GroupKind]string{GroupWhole: "whole", GroupValue: "value", GroupNone: "(none)", GroupOld: "(no longer current)"}[g.kind]
	if name == "" {
		name = fmt.Sprintf("kind %d", g.kind)
	}
	if g.kind == GroupValue {
		return fmt.Sprintf("%s %q %v", name, g.value, g.rows)
	}
	return fmt.Sprintf("%s %v", name, g.rows)
}

func valueGroup(value string, rows ...int) gotGroup {
	return gotGroup{kind: GroupValue, value: value, rows: rows}
}

func noneGroup(rows ...int) gotGroup { return gotGroup{kind: GroupNone, rows: rows} }

func oldGroup(rows ...int) gotGroup { return gotGroup{kind: GroupOld, rows: rows} }

func wholeGroup(rows ...int) gotGroup { return gotGroup{kind: GroupWhole, rows: rows} }

// groupsOf is sec's groups as the tests compare them. It fails the test when a GroupValue
// group's value has the wrong width.
func groupsOf(t *testing.T, sec Section) []gotGroup {
	t.Helper()
	out := make([]gotGroup, 0, len(sec.Groups))
	for _, g := range sec.Groups {
		gg := gotGroup{kind: g.Kind, rows: g.Rows}
		if g.Kind == GroupValue {
			gg.value = g.Value.Text
			if w := layout.Measure(g.Value.Text); g.Value.Width != w {
				t.Errorf("%s: group %q has width %d, want %d", sec.File, g.Value.Text, g.Value.Width, w)
			}
		}
		out = append(out, gg)
	}
	return out
}

func equalGroups(a, b []gotGroup) bool {
	return slices.EqualFunc(a, b, func(x, y gotGroup) bool {
		return x.kind == y.kind && x.value == y.value && slices.Equal(x.rows, y.rows)
	})
}

// checkGrouped checks that sec is grouped by column, into want.
func checkGrouped(t *testing.T, sec Section, column string, want ...gotGroup) {
	t.Helper()
	if !sec.Grouped {
		t.Errorf("%s: Grouped = false, want true (by %q)", sec.File, column)
	} else if sec.GroupBy < 0 || sec.GroupBy >= len(sec.Header) || sec.Header[sec.GroupBy].Text != column {
		t.Errorf("%s: GroupBy = %d in header %q, want the index of %q", sec.File, sec.GroupBy, texts(sec.Header), column)
	}
	if got := groupsOf(t, sec); !equalGroups(got, want) {
		t.Errorf("%s: groups = %v, want %v", sec.File, got, want)
	}
}

// checkWhole checks that sec is ungrouped: one GroupWhole group holding every row.
func checkWhole(t *testing.T, sec Section) {
	t.Helper()
	if sec.Grouped {
		t.Errorf("%s: Grouped = true (GroupBy %d), want false", sec.File, sec.GroupBy)
	}
	all := make([]int, len(sec.Rows))
	for i := range all {
		all[i] = i
	}
	if got, want := groupsOf(t, sec), []gotGroup{wholeGroup(all...)}; !equalGroups(got, want) {
		t.Errorf("%s: groups = %v, want %v", sec.File, got, want)
	}
}

// riskNewHeader is the header of a risk file nyx recon does not write today.
var riskNewHeader = []string{"type", "target", "severity", "detail", "current", "first_seen", "last_seen"}

// Each grouped file is grouped by its column, and by no other: every other cell differs by row.
func TestGroupRows_GroupsEachFileByItsColumn(t *testing.T) {
	t.Parallel()
	cases := []struct {
		file   string
		header []string // nil for the header nyx recon writes
		column string
		values [3]string // the column's value in rows 0, 1 and 2
		want   []gotGroup
	}{
		{"risk-ports.csv", nil, "severity", [3]string{"low", "high", "low"}, []gotGroup{valueGroup("high", 1), valueGroup("low", 0, 2)}},
		{"risk-new.csv", riskNewHeader, "severity", [3]string{"medium", "high", "medium"}, []gotGroup{valueGroup("high", 1), valueGroup("medium", 0, 2)}},
		{"storage-unattributed.csv", nil, "severity", [3]string{"low", "medium", "low"}, []gotGroup{valueGroup("medium", 1), valueGroup("low", 0, 2)}},
		{"resolutions.csv", nil, "name", [3]string{"www.example.com", "mail.example.com", "www.example.com"}, []gotGroup{valueGroup("www.example.com", 0, 2), valueGroup("mail.example.com", 1)}},
		{"open-ports.csv", nil, "ip", [3]string{"192.0.2.1", "192.0.2.2", "192.0.2.1"}, []gotGroup{valueGroup("192.0.2.1", 0, 2), valueGroup("192.0.2.2", 1)}},
		{"urls.csv", nil, "host", [3]string{"www.example.com", "api.example.com", "www.example.com"}, []gotGroup{valueGroup("www.example.com", 0, 2), valueGroup("api.example.com", 1)}},
		{"web-services.csv", nil, "host", [3]string{"www.example.com", "api.example.com", "www.example.com"}, []gotGroup{valueGroup("www.example.com", 0, 2), valueGroup("api.example.com", 1)}},
		{"third-parties.csv", nil, "root", [3]string{"example.com", "example.org", "example.com"}, []gotGroup{valueGroup("example.com", 0, 2), valueGroup("example.org", 1)}},
		{"code-mentions.csv", nil, "repository", [3]string{"acme/app", "acme/infra", "acme/app"}, []gotGroup{valueGroup("acme/app", 0, 2), valueGroup("acme/infra", 1)}},
		{"scope.csv", nil, "type", [3]string{"root", "cidr", "root"}, []gotGroup{valueGroup("root", 0, 2), valueGroup("cidr", 1)}},
		{"changes.csv", nil, "change", [3]string{"new", "returned", "new"}, []gotGroup{valueGroup("new", 0, 2), valueGroup("returned", 1)}},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			t.Parallel()
			header := c.header
			if header == nil {
				header = defaultHeader(t, c.file)
			}
			rows := make([]fields, 3)
			for i := range rows {
				rows[i] = fields{}
				for _, col := range header {
					rows[i][col] = fmt.Sprintf("%s-%d", col, i) // differs in every row
				}
				rows[i][c.column] = c.values[i]
				rows[i]["current"] = "true"
				if _, ok := rows[i]["url"]; ok {
					rows[i]["url"] = "https://" + c.values[i] + "/" + fmt.Sprint(i)
				}
			}
			checkGrouped(t, groupRows(csvSection(t, c.file, header, rows...)), c.column, c.want...)
		})
	}
}

// ips.csv and a file in the Other tab are not grouped, even by a column that groups another file.
func TestGroupRows_OtherFilesAreOneWholeGroup(t *testing.T) {
	t.Parallel()
	ips := csvSection(t, "ips.csv", defaultHeader(t, "ips.csv"),
		fields{"ip": "192.0.2.1", "current": "true"},
		fields{"ip": "192.0.2.2", "current": "true"},
		fields{"ip": "192.0.2.1", "current": "false"},
	)
	checkWhole(t, groupRows(ips))

	notes := csvSection(t, "notes.csv", []string{"severity", "host", "detail", "current"},
		fields{"severity": "low", "host": "a.example.com", "current": "true"},
		fields{"severity": "high", "host": "b.example.com", "current": "true"},
		fields{"severity": "", "host": "", "current": "false"},
		fields{"severity": "low", "host": "a.example.com", "current": "true"},
	)
	checkWhole(t, groupRows(notes))
}

// An old urls.csv or web-services.csv row whose host is empty joins the group of the host of its
// URL, a hostname or an address (IPv4 or IPv6).
func TestGroupRows_AnOldRowJoinsTheGroupOfItsURLsHost(t *testing.T) {
	t.Parallel()
	for _, file := range []string{"urls.csv", "web-services.csv"} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()
			sec := csvSection(t, file, defaultHeader(t, file),
				fields{"url": "https://www.example.com/", "host": "www.example.com", "current": "true"},
				fields{"url": "https://api.example.com/", "host": "api.example.com", "current": "true"},
				fields{"url": "https://www.example.com/old", "host": "", "current": "false"},
				fields{"url": "https://192.0.2.1/", "host": "192.0.2.1", "current": "true"},
				fields{"url": "https://192.0.2.1:8443/old", "host": "", "current": "false"},
				// An IPv6 address is not a hostname, but is an address.
				fields{"url": "https://[2001:db8::1]/", "host": "2001:db8::1", "current": "true"},
				fields{"url": "https://[2001:db8::1]:8443/old", "host": "", "current": "false"},
			)
			checkGrouped(t, groupRows(sec), "host",
				valueGroup("www.example.com", 0, 2),
				valueGroup("api.example.com", 1),
				valueGroup("192.0.2.1", 3, 4),
				valueGroup("2001:db8::1", 5, 6),
			)
		})
	}
}

// A host taken from a URL that is not a clean hostname or address counts as empty: it never
// joins the group of a host it looks like, and goes under (none) when current and under
// (no longer current) when not.
func TestGroupRows_ARecoveredHostThatIsNotCleanCountsAsEmpty(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		host string // a real row's host, which the recovered one must not join
		url  string // the URL of the rows whose host is empty
		raw  bool   // the URL is put in the cell as it is, unsanitised
	}{
		// url.Parse decodes the escape to U+202E, a bidi override that sanitising would drop,
		// leaving evil.example.
		{"bidi override", "evil.example", "https://%E2%80%AEevil.example/", false},
		// The host is unchanged by sanitising, but has an underscore, so it is not a hostname.
		{"not a hostname", "under_score.example", "https://under_score.example/", false},
		// An IPv6 zone keeps a raw bidi override, and is still an address. Read never gives an
		// unsanitised cell, but the host must still be one sanitising leaves unchanged.
		{"unsanitised address", "fe80::1%x", "https://[fe80::1%25\u202ex]/", true},
	}
	for _, file := range []string{"urls.csv", "web-services.csv"} {
		for _, c := range cases {
			t.Run(file+"/"+c.name, func(t *testing.T) {
				t.Parallel()
				header := defaultHeader(t, file)
				sec := csvSection(t, file, header,
					fields{"url": "https://www.example.org/", "host": c.host, "current": "true"},
					fields{"url": c.url + "old", "host": "", "current": "false"},
					fields{"url": "https://www.example.com/", "host": "www.example.com", "current": "true"},
					fields{"url": c.url + "now", "host": "", "current": "true"},
				)
				if c.raw {
					u := slices.Index(header, "url")
					sec.Rows[1][u], sec.Rows[3][u] = cell(c.url+"old"), cell(c.url+"now")
				}
				checkGrouped(t, groupRows(sec), "host",
					valueGroup(c.host, 0),
					valueGroup("www.example.com", 2),
					noneGroup(3),
					oldGroup(1),
				)
			})
		}
	}
}

// An old code-mentions.csv row has lost its repository and keeps only a URL, which is not used.
func TestGroupRows_AnOldCodeMentionIsNotRegrouped(t *testing.T) {
	t.Parallel()
	sec := csvSection(t, "code-mentions.csv", defaultHeader(t, "code-mentions.csv"),
		fields{"repository": "acme/app", "path": "a.go", "url": "https://github.com/acme/app/blob/main/a.go", "root": "example.com", "current": "true"},
		fields{"repository": "", "path": "", "url": "https://github.com/acme/app/blob/main/b.go", "root": "", "current": "false"},
	)
	checkGrouped(t, groupRows(sec), "repository", valueGroup("acme/app", 0), oldGroup(1))
}

// A changes.csv row with an empty change is in (none) even when not current: its current says
// whether a change still holds, so its rows are never old.
func TestGroupRows_AChangeWithNoValueIsNeverOld(t *testing.T) {
	t.Parallel()
	sec := csvSection(t, "changes.csv", defaultHeader(t, "changes.csv"),
		fields{"change": "gone", "kind": "hostname", "key": "a.example.com", "current": "false"},
		fields{"change": "", "kind": "hostname", "key": "b.example.com", "current": "false"},
	)
	checkGrouped(t, groupRows(sec), "change", valueGroup("gone", 0), noneGroup(1))
}

// Severity groups are high, medium, low, then any other value, whatever order the file has.
func TestGroupRows_SeverityGroupsAreHighMediumLowThenOther(t *testing.T) {
	t.Parallel()
	for _, file := range []string{"risk-ports.csv", "storage-unattributed.csv"} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()
			var rows []fields
			for _, sev := range []string{"low", "other", "high", "medium", "low", "high"} {
				rows = append(rows, fields{"severity": sev, "current": "true"})
			}
			checkGrouped(t, groupRows(csvSection(t, file, defaultHeader(t, file), rows...)), "severity",
				valueGroup("high", 2, 5),
				valueGroup("medium", 3),
				valueGroup("low", 0, 4),
				valueGroup("other", 1),
			)
		})
	}
}

// Several severities other than high, medium and low follow low in the order they first appear.
func TestGroupRows_OtherSeveritiesAreInFirstAppearanceOrder(t *testing.T) {
	t.Parallel()
	var rows []fields
	for _, sev := range []string{"info", "low", "critical", "info", "high"} {
		rows = append(rows, fields{"severity": sev, "current": "true"})
	}
	checkGrouped(t, groupRows(csvSection(t, "risk-ports.csv", defaultHeader(t, "risk-ports.csv"), rows...)), "severity",
		valueGroup("high", 4),
		valueGroup("low", 1),
		valueGroup("info", 0, 3),
		valueGroup("critical", 2),
	)
}

// Groups of a column other than severity are in the order their values first appear.
func TestGroupRows_OtherGroupsAreInFirstAppearanceOrder(t *testing.T) {
	t.Parallel()
	var rows []fields
	for _, ip := range []string{"192.0.2.9", "192.0.2.1", "192.0.2.9", "192.0.2.5", "192.0.2.1"} {
		rows = append(rows, fields{"ip": ip, "port": "443", "current": "true"})
	}
	sec := csvSection(t, "open-ports.csv", defaultHeader(t, "open-ports.csv"), rows...)
	checkGrouped(t, groupRows(sec), "ip",
		valueGroup("192.0.2.9", 0, 2),
		valueGroup("192.0.2.1", 1, 4),
		valueGroup("192.0.2.5", 3),
	)
}

// Rows with an empty value come after every valued group: the current ones under (none), then
// the old ones under (no longer current), last. An old row with a value stays in its group.
func TestGroupRows_EmptyValuesComeLastNoneBeforeOld(t *testing.T) {
	t.Parallel()
	t.Run("severity", func(t *testing.T) {
		t.Parallel()
		sec := csvSection(t, "risk-ports.csv", defaultHeader(t, "risk-ports.csv"),
			fields{"severity": "", "current": "true"},
			fields{"severity": "high", "current": "true"},
			fields{"severity": "", "current": "false"},
			fields{"severity": "low", "current": "false"},
			fields{"severity": "", "current": "true"},
			fields{"severity": "medium", "current": "true"},
			fields{"severity": "", "current": "false"},
		)
		checkGrouped(t, groupRows(sec), "severity",
			valueGroup("high", 1),
			valueGroup("medium", 5),
			valueGroup("low", 3),
			noneGroup(0, 4),
			oldGroup(2, 6),
		)
	})
	t.Run("other column", func(t *testing.T) {
		t.Parallel()
		sec := csvSection(t, "open-ports.csv", defaultHeader(t, "open-ports.csv"),
			fields{"ip": "", "current": "false"},
			fields{"ip": "", "current": "true"},
			fields{"ip": "192.0.2.1", "current": "true"},
			fields{"ip": "192.0.2.2", "current": "false"},
		)
		checkGrouped(t, groupRows(sec), "ip",
			valueGroup("192.0.2.1", 2),
			valueGroup("192.0.2.2", 3),
			noneGroup(1),
			oldGroup(0),
		)
	})
}

// Grouping reorders nothing: Section.Rows keeps the file's order, and every row is in exactly
// one group, whose rows are in file order.
func TestGroupRows_KeepsTheRowsInFileOrder(t *testing.T) {
	t.Parallel()
	var rows []fields
	for i, sev := range []string{"low", "", "high", "low", "medium", "", "high", "other"} {
		current := "true"
		if i%3 == 1 {
			current = "false"
		}
		rows = append(rows, fields{"severity": sev, "ip": fmt.Sprintf("192.0.2.%d", i), "current": current})
	}
	sec := csvSection(t, "risk-ports.csv", defaultHeader(t, "risk-ports.csv"), rows...)
	before := rowTexts(sec.Rows)
	got := groupRows(sec)
	if after := rowTexts(got.Rows); !slices.EqualFunc(after, before, slices.Equal[[]string]) {
		t.Errorf("Rows after groupRows = %q, want the file's order %q", after, before)
	}
	if again := rowTexts(sec.Rows); !slices.EqualFunc(again, before, slices.Equal[[]string]) {
		t.Errorf("the section given to groupRows was changed: rows %q, want %q", again, before)
	}
	if len(got.Groups) == 0 {
		t.Fatalf("no groups, want some")
	}
	seen := map[int]int{}
	for _, g := range got.Groups {
		if !slices.IsSorted(g.Rows) {
			t.Errorf("group %v: rows not in file order", gotGroup{kind: g.Kind, value: g.Value.Text, rows: g.Rows})
		}
		for _, r := range g.Rows {
			seen[r]++
		}
	}
	for i := range sec.Rows {
		if seen[i] != 1 {
			t.Errorf("row %d is in %d groups, want 1", i, seen[i])
		}
	}
	if len(seen) != len(sec.Rows) {
		t.Errorf("groups hold rows %v, want only 0..%d", seen, len(sec.Rows)-1)
	}
}

// A file whose header lacks its grouping column is ungrouped.
func TestGroupRows_AHeaderWithoutItsColumnIsUngrouped(t *testing.T) {
	t.Parallel()
	res := csvSection(t, "resolutions.csv", []string{"type", "value", "source", "current", "first_seen", "last_seen"},
		fields{"type": "A", "value": "192.0.2.1", "current": "true"},
		fields{"type": "A", "value": "192.0.2.2", "current": "true"},
		fields{"type": "AAAA", "value": "2001:db8::1", "current": "false"},
	)
	checkWhole(t, groupRows(res))

	// Without host, a urls.csv is not grouped by the host of its URLs either.
	urls := csvSection(t, "urls.csv", []string{"url", "status", "found_by", "current"},
		fields{"url": "https://www.example.com/", "status": "200", "current": "true"},
		fields{"url": "https://api.example.com/", "status": "200", "current": "true"},
		fields{"url": "https://www.example.com/old", "status": "", "current": "false"},
	)
	checkWhole(t, groupRows(urls))
}

// A TXT file is one whole group.
func TestGroupRows_ATXTFileIsOneWholeGroup(t *testing.T) {
	t.Parallel()
	checkWhole(t, groupRows(Section{File: "subdomains.txt", Format: TXT, Rows: [][]Cell{{cell("www.example.com")}, {cell("api.example.com")}}}))
}

// A file that could not be read or parsed and an empty CSV get no groups.
func TestGroupRows_ProblemAndEmptySectionsHaveNoGroups(t *testing.T) {
	t.Parallel()
	cases := []Section{
		{File: "risk-ports.csv", Format: CSV, Problem: "cannot parse: record on line 2: wrong number of fields"},
		{File: "resolutions.csv", Format: CSV, Problem: "cannot read: permission denied"},
		{File: "resolutions.csv", Format: CSV}, // a 0-byte file: no header
	}
	for _, sec := range cases {
		got := groupRows(sec)
		if got.Grouped || got.Groups != nil {
			t.Errorf("%s (format %d, problem %q): Grouped %v, groups %v, want none",
				sec.File, sec.Format, sec.Problem, got.Grouped, groupsOf(t, got))
		}
	}
}

// Read groups the sections it reads.
func TestRead_GroupsTheSections(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	header := strings.Join(defaultHeader(t, "risk-ports.csv"), ",")
	cols := defaultHeader(t, "risk-ports.csv")
	row := func(sev, current string) string {
		cells := make([]string, len(cols))
		for i, c := range cols {
			switch c {
			case "severity":
				cells[i] = sev
			case "current":
				cells[i] = current
			}
		}
		return strings.Join(cells, ",")
	}
	write(t, dir, "risk-ports.csv", csvFile(header, row("low", "true"), row("high", "true"), row("", "false"), row("high", "true")))
	write(t, dir, "ips.csv", csvFile("ip,asn,current", "192.0.2.1,64500,true", "192.0.2.2,64501,true"))
	write(t, dir, "subdomains.txt", "www.example.com\n")
	r := mustRead(t, dir)

	checkGrouped(t, section(t, r, "risk-ports.csv"), "severity", valueGroup("high", 1, 3), valueGroup("low", 0), oldGroup(2))
	checkWhole(t, section(t, r, "ips.csv"))
	checkWhole(t, section(t, r, "subdomains.txt"))
}

// A Code column keeps its line breaks, each line cleaned, and loses the quote nyx put before a
// formula; another column is one line.
func TestParseCSV_CodeKeepsLines(t *testing.T) {
	t.Parallel()
	s := csvSection(t, "code-mentions.csv", []string{"repository", "snippet"},
		fields{"repository": "a\nb", "snippet": "'=x\r\n  y\x1b[31m\n\tz"})
	if got := s.Rows[0]; got[0].Text != "a b" || got[1].Text != "=x\n  y\n z" {
		t.Errorf("repository %q snippet %q", got[0].Text, got[1].Text)
	}
}

package results

import (
	"slices"
	"strings"
	"testing"
)

// techRow is a technologies.csv row of a technology on host and port.
func techRow(tech, version, host, port, url, foundBy, cur, first, last string) fields {
	return fields{
		"technology": tech, "version": version, "categories": "Web servers;Reverse proxies", "host": host, "port": port,
		"url": url, "found_by": foundBy, "current": cur, "first_seen": first, "last_seen": last,
	}
}

// nyx view draws technologies.csv with the host and port before the version, and shows the rows
// that differ only by port, URL and found_by as one: its ports in order, its URLs in their order,
// each found_by once, the earliest first_seen and the latest last_seen. A row with another
// version, or one no longer current, stays apart, and a row combined with none is unchanged.
func TestPrepare_TechnologiesCombineTheirPortsAndLeadWithTheHost(t *testing.T) {
	t.Parallel()
	sec := Prepare(csvSection(t, TechnologiesFile, defaultHeader(t, TechnologiesFile),
		techRow("Nginx", "", "a.example.com", "443", "https://a.example.com", "crawl;httpprobe", "true", "2026-10-02", "2026-10-30"),
		techRow("Nginx", "", "a.example.com", "80", "http://a.example.com", "httpprobe", "true", "2026-10-01", "2026-10-29"),
		techRow("Nginx", "1.25.3", "a.example.com", "8443", "https://a.example.com:8443", "httpprobe", "true", "2026-10-01", "2026-10-30"),
		techRow("Nginx", "", "a.example.com", "8080", "", "shodan", "false", "2026-09-01", "2026-09-30"),
		techRow("Nginx", "", "b.example.com", "443", "https://b.example.com", "crawl", "true", "2026-10-01", "2026-10-30"),
	))

	wantHeader := []string{"technology", "host", "port", "version", "categories", "cpe", "url", "found_by", "current", "first_seen", "last_seen"}
	if got := texts(sec.Header); !slices.Equal(got, wantHeader) {
		t.Errorf("header = %q, want %q", got, wantHeader)
	}
	want := [][]string{
		{"Nginx", "a.example.com", "80, 443", "", "Web servers;Reverse proxies", "", "http://a.example.com, https://a.example.com", "httpprobe;crawl", "true", "2026-10-01", "2026-10-30"},
		{"Nginx", "a.example.com", "8443", "1.25.3", "Web servers;Reverse proxies", "", "https://a.example.com:8443", "httpprobe", "true", "2026-10-01", "2026-10-30"},
		{"Nginx", "a.example.com", "8080", "", "Web servers;Reverse proxies", "", "", "shodan", "false", "2026-09-01", "2026-09-30"},
		{"Nginx", "b.example.com", "443", "", "Web servers;Reverse proxies", "", "https://b.example.com", "crawl", "true", "2026-10-01", "2026-10-30"},
	}
	if got := rowTexts(sec.Rows); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("rows =\n%q\nwant\n%q", got, want)
	}
	if got := sec.Rows[0][2].Width; got != len("80, 443") {
		t.Errorf("the combined port's width is %d, want %d", got, len("80, 443"))
	}
	if !strings.Contains(sec.Haystack[0], "80, 443") {
		t.Errorf("the filter does not match the combined row's ports: %q", sec.Haystack[0])
	}
}

// A combined port column still sorts as numbers, by each row's first (lowest) port.
func TestArrange_CombinedPortsSortAsNumbers(t *testing.T) {
	t.Parallel()
	sec := Prepare(csvSection(t, TechnologiesFile, defaultHeader(t, TechnologiesFile),
		techRow("Nginx", "", "a.example.com", "8080", "http://a.example.com:8080", "httpprobe", "true", "2026-10-01", "2026-10-30"),
		techRow("Nginx", "", "b.example.com", "443", "https://b.example.com", "httpprobe", "true", "2026-10-01", "2026-10-30"),
		techRow("Nginx", "", "b.example.com", "80", "http://b.example.com", "httpprobe", "true", "2026-10-01", "2026-10-30"),
		techRow("Nginx", "", "c.example.com", "443", "https://c.example.com", "httpprobe", "true", "2026-10-01", "2026-10-30"),
	))
	port := ColumnIndex(sec.Header, "port")
	if got := kindOf(t, sec, port); got != SortNumber {
		t.Fatalf("KindOf(port) = %v, want SortNumber", got)
	}
	a := arrange(t, sec, "", false, port, false)
	if got, want := shownValues(sec, a, port), []string{"80, 443", "443", "8080"}; !slices.Equal(got, want) {
		t.Errorf("ports ascending = %q, want %q", got, want)
	}
}

// A row shorter than the header keeps each of its cells under its own heading when the columns
// are reordered, with an empty cell where it has none.
func TestReorder_AShortRowKeepsItsCellsUnderTheirHeadings(t *testing.T) {
	t.Parallel()
	sec := reorder(Section{File: TechnologiesFile, Format: CSV,
		Header: Cells([]string{"technology", "version", "host", "port"}),
		Rows:   [][]Cell{Cells([]string{"Nginx", "1.2"})},
	})
	if got, want := texts(sec.Header), []string{"technology", "host", "port", "version"}; !slices.Equal(got, want) {
		t.Fatalf("header = %q, want %q", got, want)
	}
	if got, want := rowTexts(sec.Rows), [][]string{{"Nginx", "", "", "1.2"}}; !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("rows = %q, want %q", got, want)
	}
}

// A file nyx view neither reorders nor combines keeps its columns and rows.
func TestPrepare_OtherFilesKeepTheirColumnsAndRows(t *testing.T) {
	t.Parallel()
	header := defaultHeader(t, "open-ports.csv")
	sec := Prepare(csvSection(t, "open-ports.csv", header,
		fields{"ip": "192.0.2.7", "port": "80", "current": "true"},
		fields{"ip": "192.0.2.7", "port": "443", "current": "true"},
	))
	if got := texts(sec.Header); !slices.Equal(got, header) {
		t.Errorf("header = %q, want %q", got, header)
	}
	if len(sec.Rows) != 2 {
		t.Errorf("%d rows, want 2", len(sec.Rows))
	}
}

// Each technology's group notes its categories, each once, in order; the section notes the
// categories column.
func TestPrepare_TechnologyGroupsNoteTheirCategories(t *testing.T) {
	t.Parallel()
	sec := Prepare(csvSection(t, TechnologiesFile, defaultHeader(t, TechnologiesFile),
		fields{"technology": "Nginx", "categories": "Web servers;Reverse proxies", "host": "a.example.com", "port": "443", "current": "true"},
		fields{"technology": "Nginx", "categories": "Web servers;Caching", "host": "b.example.com", "port": "443", "current": "true"},
		fields{"technology": "HSTS", "host": "a.example.com", "port": "443", "current": "true"},
	))
	if !sec.Noted || sec.Header[sec.NoteBy].Text != "categories" {
		t.Fatalf("Noted, NoteBy = %v, %d, want the categories column", sec.Noted, sec.NoteBy)
	}
	var got []string
	for _, g := range sec.Groups {
		got = append(got, g.Value.Text+": "+g.Note)
	}
	if want := []string{"Nginx: Web servers, Reverse proxies, Caching", "HSTS: "}; !slices.Equal(got, want) {
		t.Errorf("groups = %q, want %q", got, want)
	}
	if !HeadingShows(sec, sec.Rows[0], sec.NoteBy) || !HeadingShows(sec, sec.Rows[0], sec.GroupBy) {
		t.Error("the heading does not show a row's technology and categories")
	}
	if HeadingShows(sec, sec.Rows[0], ColumnIndex(sec.Header, "host")) {
		t.Error("the heading shows a row's host")
	}
}

// A technology seen on several ports, which nyx view shows as one row, is about a row of another
// file on any of them.
func TestTechnologies_CombinedPortsEachMatch(t *testing.T) {
	t.Parallel()
	techs := Prepare(csvSection(t, TechnologiesFile, defaultHeader(t, TechnologiesFile),
		fields{"technology": "Nginx", "host": "192.0.2.7", "port": "443", "current": "true"},
		fields{"technology": "Nginx", "host": "192.0.2.7", "port": "80", "current": "true"},
	))
	ports := Prepare(csvSection(t, "open-ports.csv", defaultHeader(t, "open-ports.csv"),
		fields{"ip": "192.0.2.7", "port": "80", "current": "true"},
		fields{"ip": "192.0.2.7", "port": "443", "current": "true"},
		fields{"ip": "192.0.2.7", "port": "22", "current": "true"},
	))
	ts := TechnologiesOf([]Tab{{Name: "Web", Sections: []Section{techs}}, {Name: "Services", Sections: []Section{ports}}})
	for i, want := range []string{"Nginx ", "Nginx ", ""} {
		if got := techNames(ts.About(ports, ports.Rows[i])); got != want {
			t.Errorf("port %s: About = %q, want %q", ports.Rows[i][1].Text, got, want)
		}
	}
}

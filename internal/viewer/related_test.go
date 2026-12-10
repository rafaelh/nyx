package viewer

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// relatedResults are an open port with a high finding and two technologies on it. version is
// Apache's, and banner is the finding's, so that a reread can change both.
func relatedResults(version, banner string) results.Results {
	return build(tabs{
		"Services": {
			results.NewCSV("open-ports.csv", dated("ip", "port", "banner", "hostnames"),
				current("192.0.2.20", "8080", "", "b.example.com")),
		},
		"Web": {
			results.NewCSV("technologies.csv", dated("technology", "version", "categories", "cpe", "host", "port", "url", "found_by"),
				current("Apache HTTP Server", version, "Web servers", "", "192.0.2.20", "8080", "", "shodan"),
				current("Nginx", "1.25.3", "Web servers;Reverse proxies", "", "192.0.2.20", "8080", "", "shodan")),
		},
		"Findings": {
			results.NewCSV("risk-ports.csv", dated("severity", "ip", "port", "banner", "hostnames", "confirmed"),
				current("high", "192.0.2.20", "8080", banner, "b.example.com", "yes")),
		},
	})
}

// A row's detail shows the parts of other files' records about it in order, findings and then
// technologies, each label once and each item wrapped under it at a narrow width. A selection on
// an item holds while the window is resized and the files are read again, and the items show
// what was read.
func TestRelated_FindingsThenTechnologiesWrapAndRefresh(t *testing.T) {
	t.Parallel()
	const d = palette.TrueColor
	src := &rrSource{res: relatedResults("2.4.41", "Apache/2.4.41 (Ubuntu) with a banner long enough to wrap")}
	h := open(t, results.Results{}, atSize(80, 30), atDepth(d), reading(src.read))

	i := openDetail(t, h, "Services", "8080", 10)
	got := detail(h, i, 10)
	want := []string{
		"findings: • high ports",
		"            ip: 192.0.2.20, port: 8080, banner: Apache/2.4.41 (Ubuntu)",
		"            with a banner long enough to wrap, hostnames:",
		"            b.example.com, confirmed: yes",
		"technologies: Apache HTTP Server 2.4.41 (Web servers)",
		"              Nginx 1.25.3 (Web servers, Reverse proxies)",
	}
	for k := range got {
		got[k] = strings.TrimRight(got[k], " ")
	}
	if !slices.Equal(got, want) {
		t.Fatalf("the detail is\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	checkCell(t, d, h.rawBody()[h.find("findings: • high")], "high ports", "severity-high", "the finding")

	// Select the second technology, which stays selected when the window grows and when the files
	// are read again.
	for range 10 {
		if _, l := h.selected(); strings.Contains(l, "Nginx 1.25.3") {
			break
		}
		h.press("down")
	}
	rrSelected(t, h, "Nginx 1.25.3 (Web servers, Reverse proxies)")
	h.resize(120, 30)
	rrSelected(t, h, "Nginx 1.25.3 (Web servers, Reverse proxies)")

	// A reread keeps the detail open, showing what was read, and its line selected.
	src.set(relatedResults("2.4.62", "Apache/2.4.62 (Ubuntu)"), nil)
	rrReread(h)
	rrSelected(t, h, "Nginx 1.25.3 (Web servers, Reverse proxies)")
	i = h.find("▾ 8080")
	text := strings.Join(detail(h, i, 10), "\n")
	f, tc := strings.Index(text, "findings: • high"), strings.Index(text, "technologies: Apache HTTP Server 2.4.62")
	if f < 0 || tc < f {
		t.Fatalf("the reread detail does not show the finding, then the technologies:\n%s", text)
	}
	screentest.MustHave(t, text, "Apache/2.4.62 (Ubuntu)", "Nginx 1.25.3")
	screentest.MustNotHave(t, text, "2.4.41", "long enough to wrap")
	checkCell(t, d, h.rawBody()[h.find("findings: • high")], "high ports", "severity-high", "the refreshed finding")
}

// A finding with no detail text still shows the note on it, boxed under its heading line.
func TestItemLines_ShowsTheNoteOfAnItemWithNoDetail(t *testing.T) {
	t.Parallel()
	it := detailItem{
		runs: []codeRun{{text: "high open port"}}, note: "Checked with the owner.",
		noteOn: notes.Value{Kind: notes.Finding, Text: "ports 192.0.2.1:22"},
	}
	lines := itemLines(it, 0, 0, 0, 60)
	var text []string
	for _, l := range lines {
		text = append(text, l.text)
	}
	got := strings.Join(text, "\n")
	if len(lines) != 4 || lines[0].text != "high open port" ||
		!strings.HasPrefix(lines[1].text, "╭─ finding ports 192.0.2.1:22 ") || !strings.Contains(got, "│ Checked with the owner. ") {
		t.Fatalf("the item's lines are\n%s\nwant its heading, then its note in a box", got)
	}
}

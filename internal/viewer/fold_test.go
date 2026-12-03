package viewer

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

func TestFold_EnterFoldsAndUnfoldsAHeading(t *testing.T) {
	t.Parallel()
	cands := csvFile("candidates.csv", dated("type", "value", "sources", "evidence_count", "confidence"), current("hostname", "c.example.net", "crt", "1", "low"))
	for _, d := range []palette.Depth{palette.None, palette.Color16} {
		h := open(t, build(tabs{"Scope": {scopeRows(3), cands}}), atDepth(d))
		body := strings.Join(h.body(), "\n")
		mustHave(t, body, "▾ scope.csv  3 rows", "▾ candidates.csv  1 row", hostN(1), hostN(3), "c.example.net")
		mustNotHave(t, body, "▸")
		h.press("enter")
		body = strings.Join(h.body(), "\n")
		if _, l := h.selected(); !strings.Contains(l, "▸ scope.csv  3 rows") {
			t.Errorf("depth %d: the folded heading is %q, want ▸ scope.csv  3 rows selected", d, l)
		}
		mustNotHave(t, body, hostN(1), hostN(2), hostN(3), "▾ scope.csv")
		mustHave(t, body, "▾ candidates.csv", "c.example.net")
		h.press("enter")
		body = strings.Join(h.body(), "\n")
		mustHave(t, body, "▾ scope.csv  3 rows", hostN(1), hostN(3))
		mustNotHave(t, body, "▸")
	}
}

var detailName = regexp.MustCompile(`^(\w+): +(.*?) *$`)

// detail is the lines of the detail beneath body line row, from column 6 on.
func detail(h *vt, row int) []string {
	var out []string
	for _, l := range h.body()[row+1:] {
		lead := strings.TrimLeft(strings.TrimPrefix(l, ">"), " ")
		if lead == "" || layout.Measure(l)-layout.Measure(lead) < 6 {
			break
		}
		out = append(out, from(l, 6))
	}
	return out
}

// openDetail selects the row holding first in tab and opens its detail.
func openDetail(t *testing.T, h *vt, tab, first string) int {
	t.Helper()
	h.toTab(tab)
	for range 40 {
		if _, l := h.selected(); strings.Contains(l, first) {
			h.press("enter")
			i, _ := h.selected()
			return i
		}
		h.press("down")
	}
	t.Fatalf("no row holds %s:\n%s", first, strings.Join(h.body(), "\n"))
	return -1
}

var webColumns = []string{"url", "host", "port", "scheme", "status", "title", "server", "technologies", "redirect",
	"final_url", "tls_subject", "tls_sans", "tls_issuer", "tls_expiry", "tls_version", "tls_cipher", "tls_trust",
	"hsts", "insecure_cookies", "directory_listing", "version_disclosure", "analytics_ids", "pixel_ids", "favicon_hash", "copyright"}

// webRow is a web-services.csv row with the given cells set and every other one empty.
func webRow(set map[string]string) results.Section {
	cols := dated(webColumns...)
	row := make([]string, len(cols))
	for i, c := range cols {
		row[i] = set[c]
	}
	return csvFile("web-services.csv", cols, row)
}

func fullWebRow() map[string]string {
	return map[string]string{
		"url": "https://www.example.com/", "host": "www.example.com", "port": "443", "scheme": "https", "status": "200",
		"title": "Welcome", "server": "nginx", "technologies": "Nginx", "final_url": "https://www.example.com/home",
		"tls_subject": "CN=www.example.com", "tls_sans": "www.example.com", "tls_issuer": "R3", "tls_expiry": "2027-01-01",
		"tls_version": "TLS 1.3", "tls_cipher": "TLS_AES_128_GCM_SHA256", "tls_trust": "trusted", "hsts": "yes",
		"directory_listing": "no", "analytics_ids": "UA-1", "favicon_hash": "123", "current": "true",
		"first_seen": "2026-10-01", "last_seen": "2026-10-30",
		// redirect, insecure_cookies, version_disclosure, pixel_ids and copyright are empty
	}
}

// The detail lists every non-empty column, those hidden for width and the last three included,
// in file order at column 6, and leaves out the empty ones.
func TestDetail_ListsEveryNonEmptyColumn(t *testing.T) {
	t.Parallel()
	set := fullWebRow()
	h := open(t, build(tabs{"Web": {webRow(set)}}), atSize(80, 40))
	row := openDetail(t, h, "Web", "https://www.example.com/")
	if row < 0 {
		t.Fatal("no row selected")
	}
	var want []string
	for _, c := range dated(webColumns...) {
		if set[c] != "" {
			want = append(want, c+": "+set[c])
		}
	}
	var got []string
	for _, l := range detail(h, row) {
		m := detailName.FindStringSubmatch(l)
		if m == nil {
			t.Errorf("detail line %q is not name: value", l)
			continue
		}
		got = append(got, m[1]+": "+m[2])
	}
	if !slices.Equal(got, want) {
		t.Errorf("detail =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for i, l := range h.body()[row+1 : row+1+len(got)] {
		if name, _, _ := strings.Cut(got[i], ":"); colOf(l, name+":") != 6 {
			t.Errorf("detail line %q does not start at column 6", l)
		}
	}
}

// itemsAfter returns the detail line holding name and the lines after it up to the next name.
func itemsAfter(lines []string, name string) []string {
	for i, l := range lines {
		if !strings.HasPrefix(l, name+":") {
			continue
		}
		out := []string{l}
		for _, next := range lines[i+1:] {
			if detailName.MatchString(next) {
				break
			}
			out = append(out, next)
		}
		return out
	}
	return nil
}

// A column nyx writes as a joined list is one item per line, aligned under the first; free text
// with the same characters is shown whole.
func TestDetail_ListColumnsAreOneItemPerLine(t *testing.T) {
	t.Parallel()
	ips := csvFile("ips.csv", dated("ip", "asn", "owner", "provider", "service", "in_scope", "port_eligible", "hostnames"),
		current("192.0.2.5", "AS64500", "Example", "", "", "yes", "yes", "a.example.com;b.example.com;c.example.com"))
	urls := csvFile("urls.csv", dated("url", "host", "status", "found_by"), current("https://u.example.com/", "u.example.com", "200", "crawl,archive"))
	email := csvFile("email-posture.csv", dated("root", "mx", "spf", "spf_lookups", "dmarc"),
		current("example.com", "", "v=spf1 include:_spf.example.com ~all", "2", "v=DMARC1; p=reject; pct=100"))
	web := webRow(map[string]string{"url": "https://w.example.com/", "title": "Home, sweet home", "current": "true"})
	res := build(tabs{"Hosts": {ips}, "Web": {urls, web}, "Services": {email}})
	for _, c := range []struct {
		tab, first, name string
		items            []string
	}{
		{"Hosts", "192.0.2.5", "hostnames", []string{"a.example.com", "b.example.com", "c.example.com"}},
		{"Web", "https://u.example.com/", "found_by", []string{"crawl", "archive"}},
		{"Services", "example.com", "dmarc", []string{"v=DMARC1; p=reject; pct=100"}},
		{"Services", "example.com", "spf", []string{"v=spf1 include:_spf.example.com ~all"}},
		{"Web", "https://w.example.com/", "title", []string{"Home, sweet home"}},
	} {
		h := open(t, res, atSize(80, 40))
		row := openDetail(t, h, c.tab, c.first)
		lines := itemsAfter(detail(h, row), c.name)
		if len(lines) != len(c.items) {
			t.Errorf("%s: %d lines %q, want %d items %q", c.name, len(lines), lines, len(c.items), c.items)
			continue
		}
		col := colOf(lines[0], c.items[0])
		if col < len(c.name)+2 || strings.TrimRight(from(lines[0], col), " ") != c.items[0] {
			t.Errorf("%s: first line %q, want %s: %s", c.name, lines[0], c.name, c.items[0])
		}
		for i, l := range lines[1:] {
			if colOf(l, c.items[i+1]) != col || strings.TrimSpace(l) != c.items[i+1] {
				t.Errorf("%s: line %q, want %q aligned at column %d", c.name, l, c.items[i+1], col+6)
			}
		}
	}
}

func longTitle() string {
	var words []string
	for i := range 27 {
		words = append(words, fmt.Sprintf("lorem%02d", i))
	}
	return strings.Join(append(words, "omega"), " ")
}

// A long value is wrapped to the width with its lines hanging under the value's start.
func TestDetail_LongValuesWrap(t *testing.T) {
	t.Parallel()
	title := longTitle()
	h := open(t, build(tabs{"Web": {webRow(map[string]string{"url": "https://w.example.com/", "title": title, "current": "true"})}}), atSize(80, 40))
	row := openDetail(t, h, "Web", "https://w.example.com/")
	lines := itemsAfter(detail(h, row), "title")
	if len(lines) < 3 {
		t.Fatalf("a %d-cell title is drawn on %d lines at 80 columns: %q", len(title), len(lines), lines)
	}
	start := colOf(lines[0], "lorem00")
	var words []string
	for i, l := range lines {
		if w := layout.Measure(l) + 6; w > 80 {
			t.Errorf("wrapped line %q is %d cells", l, w)
		}
		if i > 0 && len(l)-len(strings.TrimLeft(l, " ")) != start {
			t.Errorf("wrapped line %q does not hang under column %d", l, start+6)
		}
		if i == 0 {
			l = from(l, start)
		}
		words = append(words, strings.Fields(l)...)
	}
	if strings.Join(words, " ") != title {
		t.Errorf("the wrapped title reads %q, want %q", strings.Join(words, " "), title)
	}
}

// The selection moves through a detail's lines like any others.
func TestDetail_TheSelectionMovesThroughTheDetail(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(3)}}), atSize(80, 30))
	h.press("down", "enter")
	if _, l := h.selected(); !strings.Contains(l, hostN(1)) {
		t.Errorf("after enter on a row the selection is %q, want the row", l)
	}
	for _, want := range []string{"type:", "value:", "source:", "current:", "first_seen:", "last_seen:", hostN(2)} {
		h.press("down")
		i, l := h.selected()
		if !strings.Contains(l, want) {
			t.Errorf("selected %q, want the line with %s", l, want)
		}
		if strings.HasSuffix(want, ":") && colOf(l, want) != 6 {
			t.Errorf("detail line %q (line %d) does not start at column 6", l, i)
		}
	}
}

// A detail longer than the body can be read to its end.
func TestDetail_ALongDetailScrollsToItsEnd(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Web": {webRow(fullWebRow())}}))
	openDetail(t, h, "Web", "https://www.example.com/")
	n := 0
	for _, v := range fullWebRow() {
		if v != "" {
			n++
		}
	}
	h.repeat("down", n)
	if _, l := h.selected(); colOf(l, "last_seen: ") != 6 || !strings.Contains(l, "2026-10-30") {
		t.Errorf("after %d downs the selection is %q, want the detail's last line", n, l)
	}
}

func TestDetail_EnterOnADetailLineFoldsItAndSelectsTheRow(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(3)}}), atSize(80, 30))
	h.press("down", "enter", "down", "down")
	if _, l := h.selected(); colOf(l, "value:") != 6 {
		t.Fatalf("selected %q, want the value detail line", l)
	}
	h.press("enter")
	body := strings.Join(h.body(), "\n")
	mustNotHave(t, body, "type:", "value:", "last_seen:")
	if _, l := h.selected(); !strings.Contains(l, hostN(1)) {
		t.Errorf("selected %q, want the row", l)
	}
	if _, l2 := h.footer(); strings.TrimSpace(l2) != "enter Details" {
		t.Errorf("footer line 2 = %q, want enter Details", l2)
	}
}

func TestDetail_EnterOnATXTLineDoesNothing(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Hosts": {txtFile("subdomains.txt", "a.example.com", "b.example.com")}}))
	h.toTab("Hosts")
	h.press("down")
	before := h.raw()
	if _, l := h.selected(); !strings.Contains(l, "a.example.com") {
		t.Fatalf("selected %q, want the first TXT line", l)
	}
	if quits(h.press("enter")) {
		t.Error("enter on a TXT line quit")
	}
	if h.raw() != before {
		t.Errorf("enter on a TXT line changed the frame:\n%s\nwas\n%s", h.raw(), before)
	}
}

// After a resize the selection on a wrapped detail line stays on that value's lines, clamped to
// the last when it now wraps to fewer.
func TestDetail_ResizeKeepsTheSelectionOnAWrappedLine(t *testing.T) {
	t.Parallel()
	title := longTitle()
	h := open(t, build(tabs{"Web": {webRow(map[string]string{"url": "https://w.example.com/", "title": title, "current": "true"})}}), atSize(80, 30))
	row := openDetail(t, h, "Web", "https://w.example.com/")
	lines := itemsAfter(detail(h, row), "title")
	if len(lines) < 4 {
		t.Fatalf("the title is drawn on %d lines at 80 columns, want 4: %q", len(lines), lines)
	}
	third := strings.TrimSpace(lines[2])
	for range 10 {
		if _, l := h.selected(); strings.Contains(l, third) {
			break
		}
		h.press("down")
	}
	if _, l := h.selected(); !strings.Contains(l, third) {
		t.Fatalf("cannot select the title's third line %q", third)
	}
	h.resize(200, 30)
	if _, l := h.selected(); !strings.Contains(l, "omega") {
		t.Errorf("after widening the selection is %q, want the title's last line", l)
	}
	h.resize(80, 30)
	if _, l := h.selected(); !strings.Contains(l, "lorem") && !strings.Contains(l, "omega") && !strings.Contains(l, "https://w.example.com/") {
		t.Errorf("after narrowing the selection is %q, want a line of the title or its row", l)
	}
}

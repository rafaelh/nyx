package viewer

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The columns each colour role is given by name, in every file.
var (
	severityCols = []string{"severity"}
	hostCols     = []string{"host", "hostname", "hostnames", "name", "target"}
	addressCols  = []string{"ip", "address", "registrant_netblock", "asn"}
	urlCols      = []string{"url", "final_url", "redirect"}
	statusCols   = []string{"status"}
	yesNoCols    = []string{"confirmed", "self_hosted", "hsts", "directory_listing", "public", "in_scope", "port_eligible", "resolves", "exists", "listable", "current"}
	dateCols     = []string{"first_seen", "last_seen", "tls_expiry", "end_date", "historical_first_seen", "historical_last_seen", "shodan_last_seen"}
	numberCols   = []string{"port", "evidence_count", "spf_lookups", "depth", "object_count", "size"}
)

// roleColumn is a column a colour rule names; file is "" when the rule holds in every file.
type roleColumn struct{ file, column string }

// The columns a colour rule names in one file.
var (
	abusiveDates = []string{"drop_networks_updated", "drop_asn_updated", "networks_updated", "asns_updated"}
	fileRoleCols = append([]roleColumn{
		{"candidates.csv", "confidence"},
		{"scope.csv", "value"}, {"candidates.csv", "value"}, {"resolutions.csv", "value"},
		{"changes.csv", "key"}, {"excluded.csv", "value"}, {"risk-email.csv", "root"},
		{"code-mentions.csv", "snippet"},
	}, func() []roleColumn {
		var out []roleColumn
		for _, c := range abusiveDates {
			out = append(out, roleColumn{"risk-abusive-network.csv", c})
		}
		return out
	}()...)
)

var hostnameRE = regexp.MustCompile(`(?i)^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// typeRole is the role a mixed column takes from its row's type or kind.
func typeRole(kind string) string {
	switch kind {
	case "hostname", "root":
		return "host"
	case "cidr", "netblock", "asn", "A", "AAAA":
		return "address"
	}
	return ""
}

// contentRole is the role of an excluded.csv value, from the value itself.
func contentRole(v string) string {
	if _, err := netip.ParseAddr(v); err == nil {
		return "address"
	}
	if _, err := netip.ParsePrefix(v); err == nil {
		return "address"
	}
	if regexp.MustCompile(`^AS\d+$`).MatchString(v) {
		return "address"
	}
	if strings.Contains(v, ".") && hostnameRE.MatchString(v) {
		return "host"
	}
	return ""
}

// mixedRole is the role of a column whose role follows its row; ok is false for any other.
func mixedRole(file, col string, row map[string]string) (string, bool) {
	switch {
	case col == "value" && (file == "scope.csv" || file == "candidates.csv" || file == "resolutions.csv"):
		return typeRole(row["type"]), true
	case file == "changes.csv" && col == "key":
		return typeRole(row["kind"]), true
	case file == "excluded.csv" && col == "value":
		return contentRole(row[col]), true
	case file == "risk-email.csv" && col == "root":
		return "host", true
	}
	return "", false
}

// valueRole is the role of a column whose role depends on its value; ok is false for any other.
func valueRole(file, col, v string) (string, bool) {
	switch {
	case col == "severity":
		if v == "high" || v == "medium" || v == "low" {
			return "severity-" + v, true
		}
		return "", true
	case file == "candidates.csv" && col == "confidence":
		if v == "high" || v == "medium" || v == "low" {
			return "confidence-" + v, true
		}
		return "", true
	case col == "status":
		if len(v) == 3 && strings.ContainsAny(v[:1], "2345") {
			return "status-" + v[:1] + "xx", true
		}
		return "", true
	case slices.Contains(yesNoCols, col):
		switch v {
		case "yes", "true":
			return "yes", true
		case "no", "false":
			return "no", true
		}
		return "", true
	}
	return "", false
}

// wantRole is the colour role of column col of file in row; "" is plain.
func wantRole(file, col string, row map[string]string) string {
	if r, ok := mixedRole(file, col, row); ok {
		return r
	}
	if r, ok := valueRole(file, col, row[col]); ok {
		return r
	}
	switch {
	case slices.Contains(hostCols, col):
		return "host"
	case slices.Contains(addressCols, col):
		return "address"
	case slices.Contains(urlCols, col):
		return "url"
	case slices.Contains(dateCols, col), file == "risk-abusive-network.csv" && slices.Contains(abusiveDates, col):
		return "date"
	case slices.Contains(numberCols, col):
		return "number"
	}
	return ""
}

// prefix is the escape sequence that starts text in role at depth d; "" when there is none.
func prefix(d palette.Depth, role string) string {
	switch role {
	case "heading", "header", "severity-high":
	default:
		return roleStart(d, palette.Viewer, role)
	}
	p, _, _ := strings.Cut(d.BoldText(palette.Viewer, role, "\x00"), "\x00")
	if p == "\x1b[1m" { // BoldText of an unknown role
		return ""
	}
	return p
}

// stylesAt gives, for each place text is drawn as a whole cell in raw, the escape sequence in
// force there: "" when it is drawn plain.
func stylesAt(raw, text string) []string {
	raw = joinSeps(raw)
	locs := fixture.SGR.FindAllStringIndex(raw, -1)
	var out []string
	for i := 0; ; {
		j := strings.Index(raw[i:], text)
		if j < 0 {
			return out
		}
		at, end := i+j, i+j+len(text)
		i = at + 1
		style, afterSGR := "", false
		for _, l := range locs {
			if l[1] > at {
				break
			}
			style, afterSGR = raw[l[0]:l[1]], l[1] == at
		}
		if style == "\x1b[0m" || style == "\x1b[m" {
			style = ""
		}
		before := at == 0 || raw[at-1] == ' ' || afterSGR
		after := end == len(raw) || raw[end] == ' ' || raw[end] == '\x1b'
		if before && after {
			out = append(out, style)
		}
	}
}

// joinSeps folds back into its value each run of separators drawn in the -sep tint of the
// value's role, at any depth, so that a value is one span again.
func joinSeps(raw string) string {
	// At 16 colours two roles can share a -sep code, so every run between two parts of a value
	// is folded before any run that ends one.
	for _, last := range []bool{false, true} {
		for _, d := range colourDepths {
			for role, seps := range separators {
				ss, after := roleStart(d, palette.Viewer, role+"-sep"), roleStart(d, palette.Viewer, role)
				if last {
					after = ""
				}
				re := regexp.MustCompile(regexp.QuoteMeta("\x1b[0m"+ss) + "([" + regexp.QuoteMeta(seps) + "]+)" + regexp.QuoteMeta("\x1b[0m"+after))
				raw = re.ReplaceAllString(raw, "${1}"+map[bool]string{true: "\x1b[0m"}[last])
			}
		}
	}
	return raw
}

// checkCell checks that text is drawn in role in raw, or plain when role is "".
func checkCell(t *testing.T, d palette.Depth, raw, text, role, what string) {
	t.Helper()
	styles := stylesAt(raw, text)
	if len(styles) == 0 {
		t.Errorf("%s: %q is not drawn in %q", what, text, raw)
		return
	}
	want := ""
	if role != "" {
		if want = prefix(d, role); want == "" {
			t.Errorf("%s: the palette has no %s role", what, role)
			return
		}
	}
	if !slices.Contains(styles, want) {
		t.Errorf("%s: %q is drawn with %q, want %q (%s)", what, text, styles, want, cmpRole(role))
	}
}

func cmpRole(role string) string {
	if role == "" {
		return "plain"
	}
	return role
}

// findRow finds file's section in the body and gives the body lines of its heading, of the
// group heading the row whose plain text holds first is under (-1 when there is none), and of
// that row; row is -1 when no row holds first. The header row, the line after the heading, and
// group headings are never taken for the row.
func findRow(h *vt, file, first string) (head, group, row int) {
	head, group = -1, -1
	for i, l := range h.body() {
		switch {
		case head < 0:
			if strings.Contains(l, " "+file+"  ") {
				head = i
			}
		case i == head+1:
		case groupMarked(l):
			group = i
		case len(stylesAt(l, first)) > 0:
			return head, group, i
		}
	}
	return head, -1, -1
}

// rowAt finds file's section in the body and returns the raw lines of its header row and of
// the row whose plain text holds first.
func rowAt(h *vt, file, first string) (header, row string, ok bool) {
	head, _, i := findRow(h, file, first)
	if i < 0 {
		return "", "", false
	}
	raw := h.rawBody()
	return raw[head+1], raw[i], true
}

// groupHeadingOf returns the plain and raw lines of the group heading that file's row holding
// first is under.
func groupHeadingOf(h *vt, file, first string) (plain, raw string, ok bool) {
	_, g, i := findRow(h, file, first)
	if i < 0 || g < 0 {
		return "", "", false
	}
	return h.body()[g], h.rawBody()[g], true
}

// groupCol is the column a file nyx recon writes is grouped by; "" when it is not grouped.
func groupCol(file string) string {
	if strings.HasPrefix(file, "risk-") && strings.HasSuffix(file, ".csv") || file == "storage-unattributed.csv" {
		return "severity"
	}
	return map[string]string{
		"resolutions.csv": "name", "open-ports.csv": "ip", "urls.csv": "host", "web-services.csv": "host",
		"third-parties.csv": "root", "code-mentions.csv": "repository", "scope.csv": "type", "changes.csv": "change",
		"technologies.csv": "technology", "unfetched-urls.csv": "host",
	}[file]
}

// checkGroupHeading checks that a group heading reads "▾ value  1 row" from column 4, with its
// marker and value one span in role, or plain when role is "".
func checkGroupHeading(t *testing.T, d palette.Depth, plain, raw, value, note, role, what string) {
	t.Helper()
	if note != "" {
		note += "  "
	}
	if got, want := strings.TrimRight(from(plain, 4), " "), "▾ "+value+"  "+note+"1 row"; got != want || colOf(plain, "▾") != 4 {
		t.Errorf("%s: the group heading is %q, want %q from column 4", what, plain, want)
	}
	want := roleStart(d, palette.Viewer, role)
	if role != "" && want == "" {
		t.Errorf("%s: the palette has no %s role", what, role)
		return
	}
	if styles := stylesAt(raw, "▾ "+value); !slices.Contains(styles, want) {
		t.Errorf("%s: the marker and value are drawn with %q in %q, want %q (%s, not bold)", what, styles, raw, want, cmpRole(role))
	}
}

// sampleRow is a row of file whose every column holds a value its role recognises, each one
// drawn once in the row.
func sampleRow(file string, cols []string, fi int) map[string]string {
	over := map[string]map[string]string{
		"scope.csv":      {"type": "hostname", "value": "scope-value.example.com"},
		"candidates.csv": {"type": "root", "value": "candidate-value.example.com", "confidence": "medium"},
		// A name of its own, so that no sample finding names it and tags its group heading.
		"resolutions.csv": {"type": "AAAA", "value": "2001:db8::53", "name": "resolved.example.com"},
		"changes.csv":     {"kind": "netblock", "key": "203.0.113.0/24"},
		"excluded.csv":    {"value": "AS64511"},
	}
	status := map[string]string{"web-services.csv": "301", "urls.csv": "200", "risk-sensitive-paths.csv": "404"}
	numbers := map[string]string{"port": "8443", "evidence_count": "7", "spf_lookups": "4", "depth": "2", "object_count": "12", "size": "1024"}
	address := map[string]string{"ip": "192.0.2.1", "address": "192.0.2.2", "registrant_netblock": "198.51.100.0/24", "asn": "AS64500"}
	yn := []string{"yes", "no", "true", "false"}
	row := map[string]string{"current": "true"}
	for i, col := range cols {
		dashed := strings.ReplaceAll(col, "_", "-")
		switch {
		case col == "current":
		case over[file][col] != "":
			row[col] = over[file][col]
		case col == "severity":
			row[col] = []string{"high", "medium", "low"}[fi%3]
		case col == "status":
			row[col] = cmp.Or(status[file], "503")
		case numbers[col] != "":
			row[col] = numbers[col]
		case address[col] != "":
			row[col] = address[col]
		case slices.Contains(yesNoCols, col):
			row[col] = yn[0]
			yn = yn[1:]
		case slices.Contains(hostCols, col):
			row[col] = dashed + ".example.com"
		case slices.Contains(urlCols, col):
			row[col] = "https://" + dashed + ".example.com/"
		case slices.Contains(dateCols, col), slices.Contains(abusiveDates, col):
			row[col] = fmt.Sprintf("2026-%02d-%02d", 1+i%12, 1+i)
		default:
			row[col] = "v-" + col
		}
	}
	return row
}

// fileTab is the tab each file nyx recon writes is shown in.
func fileTab(name string) string {
	switch name {
	case "scope.csv", "candidates.csv", "excluded.csv":
		return "Scope"
	case "subdomains.txt", "unresolved.txt", "wildcard-excluded.txt", "resolutions.csv", "ips.csv", "provider-hosts.csv":
		return "Hosts"
	case "web-services.csv", "urls.csv", "technologies.csv", "unfetched-urls.csv":
		return "Web"
	case "open-ports.csv", "email-posture.csv":
		return "Services"
	case "third-parties.csv", "code-mentions.csv":
		return "Third parties"
	case "changes.csv":
		return "Changes"
	}
	return "Findings"
}

type sample struct {
	file string
	cols []string
	row  map[string]string
}

// everyFile is a sample row of every file nyx recon writes, in its tab.
func everyFile() (results.Results, []sample) {
	ts := tabs{}
	var samples []sample
	for i, f := range schema.Files() {
		tab := fileTab(f.Name)
		if f.Format == schema.TXT {
			ts[tab] = append(ts[tab], results.NewTXT(f.Name, "txt-"+strings.TrimSuffix(f.Name, ".txt")+".example.com"))
			continue
		}
		cols := dated(f.Names()...)
		row := sampleRow(f.Name, cols, i)
		cells := make([]string, len(cols))
		for j, c := range cols {
			cells[j] = row[c]
		}
		ts[tab] = append(ts[tab], results.NewCSV(f.Name, cols, cells))
		samples = append(samples, sample{f.Name, cols, row})
	}
	return build(ts), samples
}

var colourDepths = []palette.Depth{palette.Color16, palette.Color256, palette.TrueColor}

// groupNote is what the sample row's group heading notes from its GroupNote column, or "".
func groupNote(s sample) string {
	f, _ := schema.Lookup(s.file)
	if f.GroupNote == "" {
		return ""
	}
	return strings.ReplaceAll(s.row[f.GroupNote], results.ListSeparator(s.file, f.GroupNote), ", ")
}

// firstDrawn is the first column of s drawn in its rows: neither current, the grouping or note
// column nor a detail-only one.
func firstDrawn(s sample) string {
	for _, col := range s.cols {
		if !undrawn(s.file, col) {
			return col
		}
	}
	return ""
}

// undrawn reports whether file's column col is left out of its table: current, the grouping
// column, the note column its group headings show, or a detail-only one, which a row's detail
// shows.
func undrawn(file, col string) bool {
	f, _ := schema.Lookup(file)
	return col == "current" || col == groupCol(file) || col == f.GroupNote || schema.ColumnOf(file, col).DetailOnly
}

// Every column of every file is drawn in its role, or plain, at each depth; headings and
// header rows are drawn in their own. A grouped file's grouping column is drawn in its group
// heading instead of its rows and header row.
func TestColour_EveryColumnOfEveryFileTakesItsRole(t *testing.T) {
	t.Parallel()
	for _, d := range colourDepths {
		t.Run(fmt.Sprint("depth ", int(d)), func(t *testing.T) {
			t.Parallel()
			res, samples := everyFile()
			h := open(t, res, atSize(600, 80), atDepth(d))
			for _, s := range samples {
				h.toTab(fileTab(s.file))
				h.press("Z") // unfold the files that start folded
				first, by := s.row[firstDrawn(s)], groupCol(s.file)
				header, row, ok := rowAt(h, s.file, first)
				if !ok {
					t.Errorf("%s: no sample row in\n%s", s.file, h.bodyText())
					continue
				}
				for _, col := range s.cols {
					if undrawn(s.file, col) {
						continue
					}
					checkCell(t, d, row, s.row[col], wantRole(s.file, col, s.row), s.file+" "+col)
				}
				checkHeadings(t, h, d, s, header)
				if by == "" {
					continue
				}
				plain, raw, ok := groupHeadingOf(h, s.file, first)
				if !ok {
					t.Errorf("%s: the sample row is under no group heading of %s", s.file, by)
					continue
				}
				checkGroupHeading(t, d, plain, raw, s.row[by], groupNote(s), wantRole(s.file, by, s.row), s.file+" "+by)
			}
		})
	}
}

// checkHeadings checks that the section's heading and every header name, but the grouping
// column's, are in their roles.
func checkHeadings(t *testing.T, h *vt, d palette.Depth, s sample, header string) {
	t.Helper()
	heading := prefix(d, "heading")
	head := prefix(d, "header")
	if heading == "" || head == "" {
		t.Errorf("the palette has no heading or header role")
		return
	}
	found := false
	for _, l := range h.rawBody() {
		if regexp.MustCompile(regexp.QuoteMeta(heading) + `[^\x1b]*` + regexp.QuoteMeta(s.file)).MatchString(l) {
			found = true
		}
	}
	if !found {
		t.Errorf("%s: the heading is not drawn in the heading role", s.file)
	}
	for _, col := range s.cols {
		if undrawn(s.file, col) {
			continue
		}
		if !regexp.MustCompile(regexp.QuoteMeta(head) + `[^\x1b]*\b` + regexp.QuoteMeta(col) + `\b`).MatchString(header) {
			t.Errorf("%s: header %s is not drawn in the header role in %q", s.file, col, header)
		}
	}
}

// Mixed columns take their role from the row's type or kind, and excluded.csv's value from
// what it holds.
func TestColour_MixedColumnsFollowTheirRow(t *testing.T) {
	t.Parallel()
	scope := results.NewCSV("scope.csv", dated("type", "value", "source"),
		current("hostname", "mx-host.example.com", "input"),
		current("root", "mx-root.example", "input"),
		current("cidr", "192.0.2.0/25", "input"),
		current("netblock", "198.51.100.0/25", "AS64501"),
		current("asn", "AS64502", "input"))
	excluded := results.NewCSV("excluded.csv", dated("value", "reason"),
		current("192.0.2.200", "r1"), current("198.51.100.128/25", "r2"), current("AS64999", "r3"),
		current("out.example.com", "r4"), current("not a host", "r5"), current("localhost", "r6"))
	resolutions := results.NewCSV("resolutions.csv", dated("name", "type", "value", "source", "self_hosted", "historical_first_seen", "historical_last_seen"),
		current("r.example.com", "A", "192.0.2.77", "dns", "", "", ""),
		current("r.example.com", "AAAA", "2001:db8::77", "dns", "", "", ""))
	changes := results.NewCSV("changes.csv", dated("change", "kind", "key", "scope", "severity"),
		current("new", "hostname", "chg-host.example.com", "in scope", ""),
		current("new", "netblock", "203.0.113.0/25", "in scope", ""))
	h := open(t, build(tabs{"Scope": {scope, excluded}, "Hosts": {resolutions}, "Changes": {changes}}), atSize(120, 40), atDepth(palette.TrueColor))
	for _, c := range []struct {
		tab, file, value, role string
	}{
		{"Scope", "scope.csv", "mx-host.example.com", "host"},
		{"Scope", "scope.csv", "mx-root.example", "host"},
		{"Scope", "scope.csv", "192.0.2.0/25", "address"},
		{"Scope", "scope.csv", "198.51.100.0/25", "address"},
		{"Scope", "scope.csv", "AS64502", "address"},
		{"Scope", "excluded.csv", "192.0.2.200", "address"},
		{"Scope", "excluded.csv", "198.51.100.128/25", "address"},
		{"Scope", "excluded.csv", "AS64999", "address"},
		{"Scope", "excluded.csv", "out.example.com", "host"},
		{"Scope", "excluded.csv", "not a host", ""},
		{"Scope", "excluded.csv", "localhost", ""},
		{"Hosts", "resolutions.csv", "192.0.2.77", "address"},
		{"Hosts", "resolutions.csv", "2001:db8::77", "address"},
		{"Changes", "changes.csv", "chg-host.example.com", "host"},
		{"Changes", "changes.csv", "203.0.113.0/25", "address"},
	} {
		h.toTab(c.tab)
		_, row, ok := rowAt(h, c.file, c.value)
		if !ok {
			t.Errorf("%s: no row holds %q", c.file, c.value)
			continue
		}
		checkCell(t, palette.TrueColor, row, c.value, c.role, c.file+" value")
	}
}

// HTTP status is coloured by its class. urls.csv is grouped by host, so each row is under its
// host's group heading, in host blue.
func TestColour_StatusByClass(t *testing.T) {
	t.Parallel()
	urls := results.NewCSV("urls.csv", dated("url", "host", "status", "found_by"),
		current("https://a.example.com/", "a.example.com", "200", "crawl"),
		current("https://b.example.com/", "b.example.com", "301", "crawl"),
		current("https://c.example.com/", "c.example.com", "404", "crawl"),
		current("https://d.example.com/", "d.example.com", "503", "crawl"))
	for _, d := range colourDepths {
		h := open(t, build(tabs{"Web": {urls}}), atDepth(d))
		h.toTab("Web")
		for _, c := range []struct{ host, status string }{{"a", "200"}, {"b", "301"}, {"c", "404"}, {"d", "503"}} {
			url := "https://" + c.host + ".example.com/"
			_, row, ok := rowAt(h, "urls.csv", url)
			if !ok {
				t.Errorf("no row for %s", c.host)
				continue
			}
			checkCell(t, d, row, c.status, "status-"+c.status[:1]+"xx", fmt.Sprint("depth ", int(d), " status"))
			plain, raw, ok := groupHeadingOf(h, "urls.csv", url)
			if !ok {
				t.Errorf("depth %d: the row for %s is under no group heading", d, c.host)
				continue
			}
			checkGroupHeading(t, d, plain, raw, c.host+".example.com", "", "host", fmt.Sprint("depth ", int(d), " host"))
		}
	}
}

// The separators within an address, a hostname, a URL, a date and a list of numbers are drawn
// in a lighter tint of the value's role, and the parts between them in the role.
func TestColour_SeparatorsTakeTheirRolesLighterTint(t *testing.T) {
	t.Parallel()
	ips := results.NewCSV("ips.csv", dated("ip", "hostnames", "registrant_netblock"),
		current("192.0.2.1", "www.example.com", "2001:db8::/32"))
	ports := results.NewCSV("open-ports.csv", dated("ip", "port"), current("192.0.2.9", "22;443"))
	urls := results.NewCSV("urls.csv", dated("url", "host"), current("https://a.io/x?y=1", "a.io"))
	d := palette.TrueColor
	h := open(t, build(tabs{"Hosts": {ips}, "Services": {ports}, "Web": {urls}}), atDepth(d))
	in := func(role, s string) string { return d.Text(palette.Viewer, role, s) }
	cases := []struct {
		tab, row string
		want     []string
	}{
		{"Hosts", "192.0.2.1", []string{
			in("address", "192") + in("address-sep", ".") + in("address", "0") + in("address-sep", ".") + in("address", "2") + in("address-sep", ".") + in("address", "1"),
			in("host", "www") + in("host-sep", ".") + in("host", "example") + in("host-sep", ".") + in("host", "com"),
			in("address", "2001") + in("address-sep", ":") + in("address", "db8") + in("address-sep", "::/") + in("address", "32"),
			in("date", "2026") + in("date-sep", "-"),
		}},
		{"Services", "22", []string{in("number", "22") + in("number-sep", ";") + in("number", "443")}},
		{"Web", "https://a.io/x?y=1", []string{
			in("url", "https") + in("url-sep", "://") + in("url", "a") + in("url-sep", ".") + in("url", "io") + in("url-sep", "/") + in("url", "x") + in("url-sep", "?") + in("url", "y") + in("url-sep", "=") + in("url", "1"),
		}},
	}
	for _, c := range cases {
		h.toTab(c.tab)
		i := h.find(c.row)
		if i < 0 {
			t.Fatalf("no line holds %s:\n%s", c.row, h.bodyText())
		}
		raw := h.rawBody()[i]
		for _, w := range c.want {
			if !strings.Contains(raw, w) {
				t.Errorf("%s: %q does not hold %q", c.tab, raw, w)
			}
		}
	}
}

// At 16 colours high, medium and low severity differ, high is bold, and the confidence levels
// use none of their colours. risk-email.csv is grouped by severity: each group heading is in its
// severity's colour and never bold, and a high finding is bold in the detail of a row it is about.
func TestColour_SeverityAndConfidenceAtSixteenColours(t *testing.T) {
	t.Parallel()
	email := results.NewCSV("risk-email.csv", dated("severity", "root", "type", "detail"),
		current("high", "example.com", "t1", "d1"), current("medium", "example.com", "t2", "d2"), current("low", "example.com", "t3", "d3"))
	cands := results.NewCSV("candidates.csv", candidateCols,
		current("hostname", "a.example.net", "crt", "3", "high"), current("hostname", "b.example.net", "crt", "2", "medium"), current("hostname", "c.example.net", "crt", "1", "low"))
	posture := results.NewCSV("email-posture.csv", dated("root", "mx", "spf"), current("example.com", "mx.example.com", "present"))
	h := open(t, build(tabs{"Scope": {cands}, "Services": {posture}, "Findings": {email}}), atSize(100, 30), atDepth(palette.Color16))
	for _, c := range []struct{ first, value, want string }{
		{"a.example.net", "high", "\x1b[92m"}, {"b.example.net", "medium", "\x1b[95m"}, {"c.example.net", "low", "\x1b[37m"},
	} {
		_, row, ok := rowAt(h, "candidates.csv", c.first)
		if !ok || !slices.Contains(stylesAt(row, c.value), c.want) {
			t.Errorf("confidence %s is drawn %q, want %q", c.value, stylesAt(row, c.value), c.want)
		}
	}
	h.toTab("Findings")
	for _, c := range []struct{ first, value, want string }{
		{"t1", "high", "\x1b[91m"}, {"t2", "medium", "\x1b[33m"}, {"t3", "low", "\x1b[36m"},
	} {
		plain, raw, ok := groupHeadingOf(h, "risk-email.csv", c.first)
		if !ok || !strings.HasPrefix(from(plain, 4), "▾ "+c.value+"  ") || !slices.Contains(stylesAt(raw, "▾ "+c.value), c.want) {
			t.Errorf("the severity %s group heading is %q, drawn %q, want ▾ %s at column 4 drawn %q", c.value, plain, stylesAt(raw, "▾ "+c.value), c.value, c.want)
		}
	}
	row := openDetail(t, h, "Services", "mx.example.com", 8)
	if body := h.rawBody(); row < 0 || row+1 >= len(body) || !slices.Contains(stylesAt(body[row+1], "high email t1"), "\x1b[1;91m") {
		t.Errorf("the high finding in the detail is not drawn %q: %q", "\x1b[1;91m", h.body()[row+1:])
	}
}

// A column the viewer does not know, or a value its role does not, is drawn plain.
func TestColour_UnknownColumnsAndValuesArePlain(t *testing.T) {
	t.Parallel()
	notes := results.NewCSV("notes.csv", []string{"mystery", "thing"}, []string{"m-1", "t-1"})
	scope := results.NewCSV("scope.csv", dated("type", "value", "source", "extra"), current("hostname", "a.example.com", "input", "e-1"))
	ips := results.NewCSV("ips.csv", dated("ip", "asn", "owner", "provider", "service", "in_scope", "port_eligible"),
		current("192.0.2.5", "AS64500", "o-1", "p-1", "s-1", "unknown", "yes"))
	h := open(t, build(tabs{"Scope": {scope}, "Hosts": {ips}, "Other": {notes}}), atSize(120, 30), atDepth(palette.TrueColor))
	_, row, ok := rowAt(h, "scope.csv", "a.example.com")
	if !ok {
		t.Fatalf("no scope row:\n%s", h.bodyText())
	}
	checkCell(t, palette.TrueColor, row, "e-1", "", "an unknown column")
	h.toTab("Hosts")
	_, row, _ = rowAt(h, "ips.csv", "192.0.2.5")
	checkCell(t, palette.TrueColor, row, "unknown", "", "in_scope unknown")
	checkCell(t, palette.TrueColor, row, "yes", "yes", "port_eligible yes")
	h.toTab("Other")
	_, row, _ = rowAt(h, "notes.csv", "m-1")
	checkCell(t, palette.TrueColor, row, "m-1", "", "an Other file's column")
	checkCell(t, palette.TrueColor, row, "t-1", "", "an Other file's column")
}

func gutterMark(l string) rune {
	r := []rune(l)
	if len(r) < 2 {
		return 0
	}
	return r[1]
}

// onlyStyle reports whether every escape sequence in raw, other than a reset, is want.
func onlyStyle(raw, want string) bool {
	n := 0
	for _, s := range fixture.SGR.FindAllString(raw, -1) {
		if s == "\x1b[0m" || s == "\x1b[m" {
			continue
		}
		if s != want {
			return false
		}
		n++
	}
	return n > 0
}

// A row whose current cell is false is drawn faint with a mark, except in changes.csv; a TXT
// line is never dimmed.
func TestColour_RowsNoLongerCurrentAreFaint(t *testing.T) {
	t.Parallel()
	scope := results.NewCSV("scope.csv", dated("type", "value", "source"),
		current("hostname", "now.example.com", "input"),
		notCurrent("hostname", "gone.example.com", "input"))
	changes := results.NewCSV("changes.csv", dated("change", "kind", "key", "scope", "severity"),
		notCurrent("gone", "hostname", "chg.example.com", "in scope", "high"))
	subs := results.NewTXT("subdomains.txt", "false", "txt.example.com")
	res := build(tabs{"Scope": {scope}, "Hosts": {subs}, "Changes": {changes}})
	for _, d := range colourDepths {
		h := open(t, res, atDepth(d))
		faint := prefix(d, "faint")
		if faint == "" {
			t.Fatal("the palette has no faint role")
		}
		line := func(sub string) (string, string) {
			i := h.find(sub)
			if i < 0 {
				t.Fatalf("depth %d: no line holds %s:\n%s", d, sub, h.bodyText())
			}
			return h.body()[i], h.rawBody()[i]
		}
		gone, goneRaw := line("gone.example.com")
		if gutterMark(gone) != '·' {
			t.Errorf("depth %d: the row no longer current has no · mark: %q", d, gone)
		}
		if !onlyStyle(goneRaw, faint) {
			t.Errorf("depth %d: the row no longer current is not all faint: %q", d, goneRaw)
		}
		now, nowRaw := line("now.example.com")
		if gutterMark(now) == '·' || strings.Contains(nowRaw, faint+"hostname") {
			t.Errorf("depth %d: the current row is dimmed: %q", d, nowRaw)
		}
		checkCell(t, d, nowRaw, "now.example.com", "host", "a current row")
		h.toTab("Hosts")
		for _, v := range []string{"false", "txt.example.com"} {
			l, raw := line(v)
			if gutterMark(l) == '·' || strings.Contains(raw, faint) {
				t.Errorf("depth %d: TXT line %q is dimmed: %q", d, v, raw)
			}
		}
		h.toTab("Changes")
		l, raw := line("chg.example.com")
		// Every row's fold marker is faint; the row after it is not.
		if _, cells, _ := strings.Cut(raw, "▸"); gutterMark(l) == '·' || strings.Contains(cells, faint) {
			t.Errorf("depth %d: a changes.csv row is dimmed: %q", d, raw)
		}
		checkCell(t, d, raw, "high", "severity-high", "a changes.csv row's severity")
	}
}

// Without colour no colour or style sequence is written, and markers carry the structure.
func TestColour_NoEscapeSequencesWithoutColour(t *testing.T) {
	t.Parallel()
	scope := results.NewCSV("scope.csv", dated("type", "value", "source"),
		current("hostname", "now.example.com", "input"),
		notCurrent("hostname", "gone.example.com", "input"))
	cands := results.NewCSV("candidates.csv", candidateCols,
		current("hostname", "c1.example.net", "crt", "1", "low"), current("hostname", "c2.example.net", "crt", "1", "low"))
	res := build(tabs{"Scope": {scope, cands}, "Findings": {results.NewCSV("risk-email.csv", dated("severity", "root", "type", "detail"), current("high", "example.com", "t", "d"))}})
	h := open(t, res, atDepth(palette.None))
	h.press("enter", "down", "down", "enter", "down", "?", "down", "esc", "right", "right", "end", "left", "home")
	h.resize(100, 20)
	h.press("tab", "tab", "tab", "tab", "tab", "down", "enter")
	c := choose(t, []string{"alpha", "bravo"}, map[string]results.Results{"alpha": res, "bravo": res})
	c.press("?", "esc", "down")
	c.run(c.press("enter"))
	c.press("down", "enter", "esc")
	all := strings.Join(append(h.frames, c.frames...), "\n")
	if loc := fixture.SGR.FindStringIndex(all); loc != nil {
		t.Errorf("a frame without colour holds %q", all[loc[0]:loc[1]])
	}
	screentest.MustHave(t, all, ">", "·", "∅", "▾", "▸")
}

// Every column a colour rule names is one nyx recon writes, and the schema types exactly those.
func TestColour_RoleColumnsAreColumnsNyxWrites(t *testing.T) {
	t.Parallel()
	files := map[string][]string{}
	inSome := map[string]bool{"current": true, "first_seen": true, "last_seen": true}
	for _, f := range schema.Files() {
		files[f.Name] = dated(f.Names()...)
		for _, c := range f.Names() {
			inSome[c] = true
		}
	}
	exists := func(rc roleColumn) bool {
		if rc.file == "" {
			return inSome[rc.column]
		}
		return slices.Contains(files[rc.file], rc.column)
	}
	var named []roleColumn
	for _, list := range [][]string{severityCols, hostCols, addressCols, urlCols, statusCols, yesNoCols, dateCols, numberCols} {
		for _, c := range list {
			named = append(named, roleColumn{"", c})
		}
	}
	named = append(named, fileRoleCols...)
	for _, rc := range named {
		if !exists(rc) {
			t.Errorf("the colour rules name %v, which nyx recon does not write", rc)
		}
	}
	// The schema colours exactly the columns named here, in every file nyx recon writes.
	for _, f := range schema.Files() {
		for _, c := range dated(f.Names()...) {
			isNamed := slices.ContainsFunc(named, func(rc roleColumn) bool {
				return rc.column == c && (rc.file == f.Name || rc.file == "")
			})
			if typed := schema.ColumnOf(f.Name, c).Type != schema.Text; typed != isNamed {
				t.Errorf("%s %s: the schema gives it a type: %v, the colour rules name it: %v", f.Name, c, typed, isNamed)
			}
		}
	}
}

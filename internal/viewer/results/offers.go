package results

import (
	"slices"
	"strings"
	"sync"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// RowOffers are the values a note can be written about that row of sec names: the value of each
// of its same-asset columns (schema.Joins), detail-only ones included, with each item of a list
// and of a combined cell offered separately and its variants as full URLs; the technologies of
// its technologies column and of its technologies part (ts.About); and, for a row of a findings
// file, its finding, identified by category and asset. Each value is offered once, compared by
// key, in the order it first appears. A row of changes.csv offers the values its key names, read
// as a row of the file its kind describes, and no technologies (changeOffers); a row of a file
// the schema doesn't know offers nothing.
func RowOffers(sec Section, row []Cell, ts Technologies) []notes.Value {
	if sec.Problem != "" {
		return nil
	}
	if sec.Format == CSV && sec.File == changesFile {
		return changeOffers(sec, row)
	}
	var set offerSet
	if sec.Format == TXT {
		set.add(lineValues(sec.File, CellAt(row, 0).Text)...)
		return set.out
	}
	if !offersFrom(sec.File) {
		return nil
	}
	for i := range sec.Header {
		for _, it := range columnItems(sec, row, i) {
			set.add(it.values...)
		}
	}
	if sec.File == TechnologiesFile {
		set.add(TechnologyOf(sec.Value(row, "technology"), sec.Value(row, "version")))
	}
	for _, tc := range ts.About(sec, row) {
		set.add(tc.Value())
	}
	set.add(findingOffer(sec, row)...)
	return set.out
}

// GroupOffers are the values the heading of group gi of sec offers: those its group value names
// as a value of the grouping column. The technologies file's heading offers its technology with
// no version. A group with no value, and one whose column names no value (a severity, a change,
// a type), offers nothing.
func GroupOffers(sec Section, gi int) []notes.Value {
	if sec.Problem != "" || !sec.Grouped || gi < 0 || gi >= len(sec.Groups) || !offersFrom(sec.File) {
		return nil
	}
	g := sec.Groups[gi]
	if g.Kind != GroupValue || g.Value.Text == "" || sec.GroupBy < 0 || sec.GroupBy >= len(sec.Header) {
		return nil
	}
	var set offerSet
	if sec.File == TechnologiesFile {
		set.add(TechnologyOf(g.Value.Text, ""))
	} else {
		set.add(cellValues(sec.File, sec.Header[sec.GroupBy].Text, g.Value.Text)...)
	}
	return set.out
}

// RowShows are the values whose notes row of sec shows: those it offers (RowOffers), the value
// each of them implies (notes.Value.Implied), and the value of each of listed, the findings its
// details list.
func RowShows(sec Section, row []Cell, ts Technologies, listed []Finding) []notes.Value {
	var set offerSet
	set.add(RowOffers(sec, row, ts)...)
	set.addImplied()
	set.addFindings(listed)
	return set.out
}

// WithFindings are vs and then the value of each of listed, each once by key, in that order.
func WithFindings(vs []notes.Value, listed []Finding) []notes.Value {
	var set offerSet
	set.add(vs...)
	set.addFindings(listed)
	return set.out
}

// GroupShows are the values whose notes the heading of group gi of sec shows: those it offers
// (GroupOffers) and the value each of them implies.
func GroupShows(sec Section, gi int) []notes.Value {
	var set offerSet
	set.add(GroupOffers(sec, gi)...)
	set.addImplied()
	return set.out
}

// LineOffers are the values line ri of the TXT section sec offers: its hostname, when the schema
// describes the file as holding names and the line is one. A TXT file the schema doesn't know
// offers nothing.
func LineOffers(sec Section, ri int) []notes.Value {
	if sec.Problem != "" || sec.Format != TXT || ri < 0 || ri >= len(sec.Rows) {
		return nil
	}
	var set offerSet
	set.add(lineValues(sec.File, CellAt(sec.Rows[ri], 0).Text)...)
	return set.out
}

// DetailOffers are the values a line of row's detail offers, where line is the text of one of
// the wrapped lines that show column col of sec: the values of the column's items whose text
// appears on the line, an item wrapped across several lines on each of them. A line that names
// no value offers the row's values (RowOffers).
func DetailOffers(sec Section, row []Cell, col int, line string, ts Technologies) []notes.Value {
	if vs := LineNames(sec, row, col, line); len(vs) > 0 {
		return vs
	}
	return RowOffers(sec, row, ts)
}

// LineNames are the values a line of row's detail names itself, where line is the text of one of
// the wrapped lines that show column col of sec (DetailOffers): none when it names no value.
func LineNames(sec Section, row []Cell, col int, line string) []notes.Value {
	if !namesByColumn(sec, col) {
		return nil
	}
	var set offerSet
	set.add(itemsOnLine(sec, row, col, line)...)
	return set.out
}

// CellOffers are the values column col of row of sec names, of those RowOffers offers: the
// values of its items, and in the technologies file the row's technology, which its version
// column names, or its technology column when it has no version. A column of a TXT file, of
// changes.csv or of a file the schema doesn't know names none.
func CellOffers(sec Section, row []Cell, col int) []notes.Value {
	if !namesByColumn(sec, col) {
		return nil
	}
	var set offerSet
	for _, it := range columnItems(sec, row, col) {
		set.add(it.values...)
	}
	if sec.File == TechnologiesFile {
		version := sec.Value(row, "version")
		if name := sec.Header[col].Text; name == "version" && version != "" || name == "technology" && version == "" {
			set.add(TechnologyOf(sec.Value(row, "technology"), version))
		}
	}
	return set.out
}

// namesByColumn reports whether column col of sec's rows can name values: it is a column of a CSV
// file with no problem that offersFrom accepts.
func namesByColumn(sec Section, col int) bool {
	return sec.Problem == "" && sec.Format == CSV && col >= 0 && col < len(sec.Header) && offersFrom(sec.File)
}

// Value is the technology a line of a row's technologies part offers: its name and version, or
// its name alone when it has no version.
func (tc Technology) Value() notes.Value {
	return TechnologyOf(tc.Name, tc.Version)
}

// offerSet collects values, each once by key, in the order they are added. A value with no key
// as a value of its kind is not collected.
type offerSet struct {
	out  []notes.Value
	keys []notes.Key
}

func (s *offerSet) add(vs ...notes.Value) {
	for _, v := range vs {
		k, ok := v.Key()
		if !ok || slices.Contains(s.keys, k) {
			continue
		}
		s.keys = append(s.keys, k)
		s.out = append(s.out, v)
	}
}

// addFindings adds the value of each of listed.
func (s *offerSet) addFindings(listed []Finding) {
	for _, f := range listed {
		s.add(f.Value)
	}
}

// addImplied adds the value each value collected so far implies. A listed finding is added after
// it, as a finding implies nothing.
func (s *offerSet) addImplied() {
	for _, v := range slices.Clone(s.out) {
		if im, ok := v.Implied(); ok {
			s.add(im)
		}
	}
}

// TechnologyOf is the technology called name, with version when it has one.
func TechnologyOf(name, version string) notes.Value {
	if name == "" {
		return notes.Value{}
	}
	if version != "" {
		name += ":" + version
	}
	return notes.Value{Kind: notes.Technology, Text: name}
}

// offersFrom reports whether the rows and groups of the CSV file called name can offer values:
// those of a file the schema knows, other than the changes file, whose group headings name none.
func offersFrom(name string) bool { return name != changesFile && known(name) }

// changesFile is the file of changes since the last run. Its group headings name no value, and
// its rows name the values of their key (changeOffers).
const changesFile = "changes.csv"

// technologyColumn is the name of the list column of technologies, as name:version items.
const technologyColumn = "technologies"

// lineValues is the hostname the line text of the TXT file called file offers: the line, when
// the schema describes the file as holding names and it is a hostname.
func lineValues(file, text string) []notes.Value {
	f, ok := schema.Lookup(file)
	if !ok || f.Format != schema.TXT {
		return nil
	}
	if h := dnsname.Normalise(text); dnsname.IsHostname(h) {
		return []notes.Value{{Kind: notes.Hostname, Text: h}}
	}
	return nil
}

// use is how a column of a file names values: the groups of schema.Joins it is a member of.
type use struct {
	hostOrAddress bool // a host or an address, told apart by content
	ipPort        bool // already ip:port
	url           bool // a URL
	// portOf is the columns whose value joins this one's as address:port.
	portOf []string
}

// uses are the columns of each file that name a value, by file and column, from schema.Joins.
// Only a file that offersFrom accepts is looked up.
var uses = sync.OnceValue(func() map[string]map[string]*use {
	out := map[string]map[string]*use{}
	for _, j := range schema.Joins() {
		for _, m := range j.Members {
			if len(m.Columns) == 0 {
				continue
			}
			if out[m.File] == nil {
				out[m.File] = map[string]*use{}
			}
			u := out[m.File][m.Columns[0]]
			if u == nil {
				u = &use{}
				out[m.File][m.Columns[0]] = u
			}
			switch {
			case len(m.Columns) > 1 && j.Key == "address:port":
				u.portOf = append(u.portOf, m.Columns[1])
			case len(m.Columns) > 1:
				// An origin cut from a URL's end: the whole URL is a member too.
			case j.Key == "hostname" || j.Key == "address":
				u.hostOrAddress = true
			case j.Key == "address:port":
				u.ipPort = true
			default:
				u.url = true
			}
		}
	}
	return out
})

// item is one item of a column's cell, as the detail shows it, and the values it offers.
type item struct {
	text   string
	values []notes.Value
}

// columnItems are the items of column i of row of sec, each with the values it offers, and the
// ip:port values of the column and a port column, which no item has, on the last. A column that
// names no value has no items.
func columnItems(sec Section, row []Cell, i int) []item {
	name := sec.Header[i].Text
	text := CellAt(row, i).Text
	if text == "" {
		return nil
	}
	sep := ListSeparator(sec.File, name)
	var out []item
	switch {
	case name == schema.VariantsColumn.Name && schema.ColumnOf(sec.File, name) == schema.VariantsColumn:
		base := sec.Value(row, variantsPage(sec.File))
		for _, it := range Items(text, schema.VariantsColumn.Sep) {
			switch {
			case strings.HasPrefix(it, "?") && base == "":
				out = append(out, item{it, nil}) // a query with no page to add it to names no URL
			case strings.HasPrefix(it, "?"):
				out = append(out, item{it, []notes.Value{{Kind: notes.URL, Text: base + it}}})
			default:
				out = append(out, item{it, []notes.Value{{Kind: notes.URL, Text: it}}})
			}
		}
	case name == technologyColumn && schema.ColumnOf(sec.File, name).Name == technologyColumn:
		for _, it := range Items(text, sep) {
			out = append(out, item{it, []notes.Value{{Kind: notes.Technology, Text: it}}})
		}
	default:
		u := uses()[sec.File][name]
		if u == nil {
			return nil
		}
		typ := ""
		if c := schema.ColumnOf(sec.File, name); c.Type == schema.ByColumn {
			typ = sec.Value(row, c.By)
		}
		for _, it := range Items(text, sep) {
			out = append(out, item{it, useValues(u, it, typ)})
		}
		for _, port := range u.portOf {
			p := sec.Value(row, port)
			if p == "" {
				continue
			}
			out = append(out, item{"", []notes.Value{{Kind: notes.IPPort, Text: joinHostPort(text, p)}}})
		}
	}
	return out
}

// variantsPage is the column of the file called name that holds the URL a variant is a variant of.
func variantsPage(name string) string {
	if f, ok := schema.Lookup(name); ok && f.Variants != "" {
		return f.Variants
	}
	for _, f := range schema.Files() {
		if f.PagesIn == name {
			return f.Variants
		}
	}
	return ""
}

// useValues is the value item names in a column used as u, whose row's type column says typ.
func useValues(u *use, item, typ string) []notes.Value {
	item = strings.TrimSpace(item)
	if u.ipPort {
		if v := (notes.Value{Kind: notes.IPPort, Text: item}); hasKey(v) {
			return []notes.Value{v}
		}
	}
	if u.hostOrAddress {
		if v, ok := notes.Classify(item, typ); ok {
			return []notes.Value{v}
		}
	}
	if u.url {
		return []notes.Value{{Kind: notes.URL, Text: item}}
	}
	return nil
}

// cellValues is the values text offers as a value of column of the file called file.
func cellValues(file, column, text string) []notes.Value {
	u := uses()[file][column]
	if u == nil {
		return nil
	}
	var out []notes.Value
	for _, it := range Items(text, ListSeparator(file, column)) {
		out = append(out, useValues(u, it, "")...)
	}
	return out
}

func hasKey(v notes.Value) bool {
	_, ok := v.Key()
	return ok
}

// itemsOnLine are the values of the items of column col of row whose text is on the wrapped line:
// an item the line holds whole, or else every item the line is a part of.
func itemsOnLine(sec Section, row []Cell, col int, line string) []notes.Value {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil
	}
	var whole, part []notes.Value
	held := false // the line holds an item whole, though it may offer nothing
	for _, it := range columnItems(sec, row, col) {
		switch {
		case it.text == "":
		case it.text == line:
			whole, held = append(whole, it.values...), true
		case strings.Contains(it.text, line):
			part = append(part, it.values...)
		}
	}
	if held {
		return whole
	}
	return part
}

// findingOffer is the finding row of the risk file sec is, identified by its category and asset,
// or nothing when sec is no risk file the schema knows or the row has no asset.
func findingOffer(sec Section, row []Cell) []notes.Value {
	var category, asset string
	value := func(name string) string { return sec.Value(row, name) }
	switch {
	case sec.File == "storage-unattributed.csv":
		if value("severity") == "" {
			return nil
		}
		category, asset = "storage", value("url")
	case schema.IsRiskFile(sec.File) && known(sec.File):
		category = categoryOf(sec.File)
		asset = findingAsset(category, value)
	default:
		return nil
	}
	if asset == "" {
		return nil
	}
	return []notes.Value{{Kind: notes.Finding, Text: category + " " + asset}}
}

// findingAsset is the asset of the finding of category in a row whose columns are value.
func findingAsset(category string, value func(string) string) string {
	switch category {
	case "takeover":
		return value("target")
	case "web-posture", "certificates":
		return origin(value("url"))
	case "sensitive-paths":
		return origin(schema.Key{Column: "url", Less: "path"}.Of(value))
	case "email", "dns":
		return value("root")
	case "ports":
		return schema.Key{Column: "ip", Port: "port"}.Of(value)
	case "eol-software":
		target := value("target")
		if hasKey(notes.Value{Kind: notes.IPPort, Text: target}) {
			return target
		}
		return origin(target)
	case "origin-exposure":
		if h, a := value("hostname"), value("address"); h != "" && a != "" {
			return h + " " + a
		}
	case "abusive-network":
		return value("ip")
	case "threatfox":
		return value("asset")
	case "exposure", "same-page":
		return value("hostname")
	case "wildcard":
		return value("zone")
	case "shared-certificate":
		return value("wildcard")
	case "storage", "code-secret":
		return value("url")
	}
	return ""
}

// origin is the scheme and authority of raw once normalised, or "" when it doesn't normalise.
func origin(raw string) string {
	o, _ := notes.Origin(raw)
	return o
}

// joinHostPort writes an address and port as host:port, with an IPv6 address in brackets. It does
// what net.JoinHostPort does, without importing net, which the passive boundary keeps out of here.
func joinHostPort(host, port string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}

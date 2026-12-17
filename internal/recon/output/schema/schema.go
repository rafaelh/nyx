// Package schema describes the files nyx recon writes: for each file its name, its format and
// the nyx view tab that shows it, its columns, what each column holds and the separator of a
// list column, and the column its rows are grouped by. The output package writes the files it
// describes and nyx view reads them by it, so the writer and the viewer cannot disagree.
//
// It also names the state database an engagement keeps (StatePath).
//
// It is a leaf: it imports nothing of nyx's, so the viewer can read it without the store.
package schema

import (
	"slices"
	"strings"
)

// Format is how a file is laid out.
type Format uint8

// The formats of an output file.
const (
	CSV Format = iota // a header, then one row per record, ending with the RunColumns
	TXT               // one current value per line, with no header
)

// Type is what a column holds.
type Type uint8

// The types of a column.
const (
	Text       Type = iota // anything else
	Host                   // a host name
	Address                // an address, a netblock or an AS number
	URL                    // a URL
	Date                   // a date or a time
	Number                 // a number
	Severity               // high, medium or low
	Confidence             // high, medium or low
	YesNo                  // yes or no, true or false
	Status                 // an HTTP status code
	ByColumn               // a host or an address, as the row's Column.By column says
	ByContent              // a host or an address, as the value itself shows
	Code                   // lines of source code, which nyx view highlights in a row's detail
)

// IsLevel reports whether a column of type t holds high, medium or low.
func (t Type) IsLevel() bool { return t == Severity || t == Confidence }

// Column is one column of a file.
type Column struct {
	Name string
	Type Type
	// By is the column that holds the row's type, for a ByColumn column, and the file path whose
	// name picks the language, for a Code column.
	By string
	// Match is the column whose value nyx view highlights where a Code column holds it.
	Match string
	// Sep is the separator nyx joins the column's list with, or "" when it is not a list and is
	// shown whole.
	Sep string
	// DetailOnly keeps the column out of nyx view's table: it is shown only in a row's detail.
	DetailOnly bool
	// Doc is a one-line description of what the column holds, which nyx help files shows.
	Doc string
}

// File is one output file.
type File struct {
	Name   string
	Format Format
	// Doc is a one-line description of what the file holds, which nyx help files shows.
	Doc string
	// Tab is the nyx view tab that shows the file.
	Tab string
	// Columns are a CSV's columns, before the RunColumns nyx ends every CSV with. A TXT file has
	// none.
	Columns []Column
	// GroupBy is the column nyx view groups the file's rows by, or "" when they are not grouped.
	// GroupFromURL, when set, names a URL column whose host stands in for an empty GroupBy value
	// (a row no longer current loses its host but keeps its URL).
	GroupBy, GroupFromURL string
	// Findings link the file's rows to the findings about them: nyx view ends a row's detail
	// with the current findings each link matches.
	Findings []Link
	// NeverOld marks a file whose current column says whether a row still holds rather than
	// whether it is a record no longer current, so no row of it is old.
	NeverOld bool
	// GroupTag names a true/false column that nyx view shows beside a group's heading, as the
	// column's name, when a row of the group has it true.
	GroupTag string
	// Folded marks a file nyx view shows folded until it is unfolded.
	Folded bool
	// NoTechnologies marks a file whose rows nyx view lists no technologies in the detail of:
	// the technologies file itself, and a file whose rows name hosts nyx has no response from.
	NoTechnologies bool
	// ViewOrder names the columns nyx view draws first, in order, when it differs from the
	// file's; the others follow in the file's order.
	ViewOrder []string
	// GroupNote names a column that nyx view shows once on a value group's heading, after the
	// value, and leaves out of the group's rows: one that describes the grouping value.
	GroupNote string
	// Combine names the columns in which nyx view lets rows that are otherwise alike differ. It
	// shows such rows as one that lists each of their values in these columns, in order of the
	// first, with the earliest first_seen and the latest last_seen.
	Combine []string
	// Variants names a URL column whose current values nyx view shows by page: a URL without its
	// query, on its host whatever the scheme. A URL that is not its page's own (it has a query or
	// another scheme) is a variant of the page, and nyx view lists it in VariantsColumn of the
	// page's row: the row in the file PagesIn names, of the same tab, whose URL is the page's own,
	// or else one row of this file for the page, which takes the earliest first_seen, the latest
	// last_seen and every value of a list column.
	Variants string
	PagesIn  string
}

// VariantsColumn is the column nyx view adds to a page's row to list its variants (File.Variants):
// each as its query ("?date=20080404") when it has the page row's scheme, and else in full.
var VariantsColumn = Column{Name: "variants", Type: URL, Sep: " ", DetailOnly: true}

// Link matches a file's rows to the findings of one category: a finding is about a row when the
// key Finding makes from the risk file's row equals the key Row makes from the file's, ignoring
// case.
type Link struct {
	Category     string
	Row, Finding Key
}

// Key is how a key is made from a row's columns: the value of Column, joined with Port's as
// address:port (an IPv6 address in brackets) when Port is set, or with Less's value cut from its
// end when Less is set. It is empty when Column's value is, or Port's when Port is set.
type Key struct {
	Column, Port, Less string
}

// Columns are the columns k reads.
func (k Key) Columns() []string {
	out := []string{k.Column}
	for _, c := range []string{k.Port, k.Less} {
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}

// Of is the key of a row whose column called name holds value(name).
func (k Key) Of(value func(name string) string) string {
	v := value(k.Column)
	if v == "" {
		return ""
	}
	switch {
	case k.Port != "":
		port := value(k.Port)
		if port == "" {
			return ""
		}
		if strings.Contains(v, ":") {
			v = "[" + v + "]"
		}
		v += ":" + port
	case k.Less != "":
		v = strings.TrimSuffix(v, value(k.Less))
	}
	return strings.ToLower(v)
}

// Join is a group of file columns whose values name the same asset once each is made into the
// group's key.
type Join struct {
	// Key is the asset key: hostname, address, address:port, origin or url.
	Key     string
	Members []JoinMember
}

// JoinMember is one file's columns in a Join, and how their values become the key.
type JoinMember struct {
	File string
	// Columns are the columns the key is made from, the one that names the asset first.
	Columns []string
	// How says in one line how a value becomes the key.
	How string
}

// Names are the file's column names, in order, without the RunColumns.
func (f File) Names() []string {
	names := make([]string, len(f.Columns))
	for i, c := range f.Columns {
		names[i] = c.Name
	}
	return names
}

// Column is the file's column called name, and whether it has one.
func (f File) Column(name string) (Column, bool) {
	i := slices.IndexFunc(f.Columns, func(c Column) bool { return c.Name == name })
	if i < 0 {
		return Column{}, false
	}
	return f.Columns[i], true
}

// Join joins values as the file's list column called column. It panics when the file declares
// no such list column: the writer would otherwise write a list the viewer does not split.
func (f File) Join(column string, values []string) string {
	c, ok := f.Column(column)
	if !ok || c.Sep == "" {
		panic("schema: " + f.Name + " has no list column " + column)
	}
	return strings.Join(values, c.Sep)
}

// RunColumns are the columns nyx ends every CSV with, which a later run changes.
var RunColumns = []string{"current", "first_seen", "last_seen"}

// IsRunColumn reports whether name is one of the RunColumns.
func IsRunColumn(name string) bool { return slices.Contains(RunColumns, name) }

// RiskPrefix and RiskSuffix make the name of a findings category's file.
const (
	RiskPrefix = "risk-"
	RiskSuffix = ".csv"
)

// RiskFile is the name of the file of the findings category called category.
func RiskFile(category string) string { return RiskPrefix + category + RiskSuffix }

// IsRiskFile reports whether name is a findings category's file, whether the schema knows it or
// not (an older run's, or a newer one's).
func IsRiskFile(name string) bool {
	return strings.HasPrefix(name, RiskPrefix) && strings.HasSuffix(name, RiskSuffix)
}

// Tab is one nyx view tab and the files it shows, in order.
type Tab struct {
	Name  string
	Files []File
}

// Tabs are the tabs and their files, in order. The caller may not change them.
func Tabs() []Tab { return tabs }

// Files are every file, in tab order. The caller may not change them.
func Files() []File { return files }

// Lookup is the file called name, and whether the schema knows it.
func Lookup(name string) (File, bool) {
	f, ok := byName[name]
	return f, ok
}

// MustLookup is the file called name. It panics when the schema does not know it.
func MustLookup(name string) File {
	f, ok := byName[name]
	if !ok {
		panic("schema: no file " + name)
	}
	return f
}

// ColumnOf is the column called column of the file called file: as the schema declares it when
// it knows both, and otherwise as TypeOfName types the name.
func ColumnOf(file, column string) Column {
	if f, ok := byName[file]; ok {
		if c, ok := f.Column(column); ok {
			return c
		}
		if column == VariantsColumn.Name && (f.Variants != "" || pagesFor[file]) {
			return VariantsColumn
		}
	}
	return Column{Name: column, Type: TypeOfName(column)}
}

// TypeOfName is the type a column called name has wherever the schema does not declare another:
// in every file it knows, unless the file says otherwise, and in every file and column it does
// not know.
func TypeOfName(name string) Type {
	return namedTypes[name]
}

// namedTypes are the types of the column names that are not Text.
var namedTypes = func() map[string]Type {
	m := map[string]Type{"severity": Severity, "confidence": Confidence, "status": Status}
	for t, names := range map[Type][]string{
		Host:    {"host", "hostname", "hostnames", "name", "target"},
		Address: {"ip", "address", "addresses", "registrant_netblock", "asn"},
		URL:     {"url", "final_url", "redirect"},
		YesNo:   {"confirmed", "self_hosted", "hsts", "directory_listing", "public", "in_scope", "port_eligible", "resolves", "exists", "listable", "current", "wildcard_match"},
		Date:    {"first_seen", "last_seen", "tls_expiry", "end_date", "historical_first_seen", "historical_last_seen", "shodan_last_seen"},
		Number:  {"port", "evidence_count", "spf_lookups", "depth", "object_count", "size"},
	} {
		for _, n := range names {
			m[n] = t
		}
	}
	return m
}()

// QuoteFormula puts a quote before a value that starts with =, +, - or @, so that a spreadsheet
// does not read it as a formula. It also quotes a value whose quotes come before one of these, so
// that UnquoteFormula gives back "'=x" rather than "=x".
func QuoteFormula(s string) string {
	if formulaLike(s) {
		return "'" + s
	}
	return s
}

// UnquoteFormula drops the quote QuoteFormula put before a value.
func UnquoteFormula(s string) string {
	if len(s) > 1 && s[0] == '\'' && formulaLike(s[1:]) {
		return s[1:]
	}
	return s
}

// formulaLike reports whether s, after any leading quotes, starts with =, +, - or @.
func formulaLike(s string) bool {
	t := strings.TrimLeft(s, "'")
	return t != "" && strings.IndexByte(formulaStarts, t[0]) >= 0
}

const formulaStarts = "=+-@"

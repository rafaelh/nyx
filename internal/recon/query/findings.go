package query

import (
	"cmp"
	"iter"
	"net/netip"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/level"
	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// StorageFile is the file that lists the guessed storage buckets no in-scope asset references.
const StorageFile = "storage-unattributed.csv"

// Finding is one current finding, resolved to the hostname, address, port and URL it concerns,
// where they are known.
type Finding struct {
	Severity string `json:"severity"`
	Category string `json:"category"`
	Type     string `json:"type"`
	// File is the output file the finding is a row of.
	File string `json:"file"`
	// Hostname is the first hostname the finding names, and Hostnames every one: a URL's host is a
	// hostname.
	Hostname  *string  `json:"hostname"`
	Hostnames []string `json:"hostnames"`
	Address   *string  `json:"address"`
	Port      *int     `json:"port"`
	URL       *string  `json:"url"`
	// Unconfirmed is true when only a third party reports it: its confirmed column is no.
	Unconfirmed bool   `json:"unconfirmed"`
	Detail      string `json:"detail"`
	// NoteValue is the value that names the finding for a note, in the form nyx recon notes
	// takes; nil when the finding has no asset that has a key.
	NoteValue *NoteValue `json:"note_value"`
	// Notes are the finding's own note: none, or one.
	Notes []Note `json:"notes"`
	// Acknowledged is the status its note gives the finding, from the note's first line:
	// accepted, in-progress or false-positive; nil when it has none.
	Acknowledged *string `json:"acknowledged"`
	// group tells the finding apart from others of its type when grouped (groupValue).
	group string
	// record is the key of the finding record the finding is; "" when no current record is.
	record string
}

// Record is the key of the stored finding record the finding is, or "" when no current record
// is: the record's evidence names what the finding was derived from.
func (f Finding) Record() string { return f.record }

// findingRow is a finding with the risk-file row it is, which says which assets the viewer shows
// it for.
type findingRow struct {
	Finding
	sec results.Section
	row []results.Cell
}

// FindingSeverities are the severities nyx writes, highest first. level.Rank puts any other
// value after them, and every list entry's counts hold each, even at zero.
var FindingSeverities = level.Levels

// resolve reads the finding that row of the risk file sec is, with the assets it names.
func resolve(sec results.Section, row []results.Cell, recorded map[string]recordedFinding) findingRow {
	vf := results.FindingOfRow(sec, row)
	category := vf.Category
	rec, ok := recorded[rowKey(sec.File, rowCells(sec, row))]
	typ := rec.typ
	if !ok {
		typ = findingType(category, sec, row)
	}
	f := Finding{
		Severity: vf.Severity, Category: category, Type: typ, File: sec.File,
		Hostnames: []string{}, Unconfirmed: sec.Value(row, "confirmed") == "no", Detail: vf.Detail,
		NoteValue: noteValueOf(vf.Value), Notes: []Note{}, group: groupValue(category, sec, row),
		record: rec.key,
	}
	ns := namedBy(sec, row)
	for _, n := range ns {
		switch n.Type {
		case TypeHostname:
			f.addHostname(n.Value)
		case TypeAddress:
			if f.Address == nil {
				f.Address = &n.Value
			}
		case TypeURL:
			if f.URL == nil {
				f.URL = &n.Value
			}
		}
	}
	for _, n := range ns {
		if n.Type != TypeURL {
			continue
		}
		switch h := hostOf(n); h.Type {
		case TypeHostname:
			f.addHostname(h.Value)
		case TypeAddress:
			if f.Address == nil {
				f.Address = &h.Value
			}
		}
	}
	if p, ok := portOf(sec, row); ok {
		f.Port = &p
	}
	if len(f.Hostnames) > 0 {
		f.Hostname = &f.Hostnames[0]
	}
	return findingRow{Finding: f, sec: sec, row: row}
}

// setNotes gives the finding its own notes, and the status the first of them gives it.
func (f *Finding) setNotes(ns []Note) {
	f.Notes = ns
	if len(ns) == 0 {
		return
	}
	if s, ok := notes.StatusOf(ns[0].Text); ok {
		status := string(s)
		f.Acknowledged = &status
	}
}

// addHostname names a hostname once.
func (f *Finding) addHostname(h string) {
	if !slices.Contains(f.Hostnames, h) {
		f.Hostnames = append(f.Hostnames, h)
	}
}

// rowKey is the key of a risk row in the types the stored finding records give: its file and the
// cells of its columns in the order of the file's schema.
func rowKey(file string, cells []string) string { return file + "\x00" + strings.Join(cells, "\x1f") }

// rowCells are the cells of row of sec in the order of its file's schema columns, which is the
// order the findings package lists them in.
func rowCells(sec results.Section, row []results.Cell) []string {
	f, ok := schema.Lookup(sec.File)
	if !ok {
		return nil
	}
	cells := make([]string, len(f.Columns))
	for i, c := range f.Columns {
		cells[i] = sec.Value(row, c.Name)
	}
	return cells
}

// recordedFinding is a current finding record's type and key.
type recordedFinding struct{ typ, key string }

// recordTypes are the types and keys of the current finding records, by the risk row each is
// listed in. A risk file does not always hold a type column, as ports does not, but the record
// does.
func (m *Model) recordTypes() map[string]recordedFinding {
	if m.types != nil {
		return m.types
	}
	m.types = map[string]recordedFinding{}
	listing := findings.Listing{Records: m.Snapshot.Records}
	for _, f := range findings.Files() {
		if !schema.IsRiskFile(f.Name) {
			continue
		}
		for _, r := range f.Rows(listing) {
			if !r.Record.Current {
				continue
			}
			cells := make([]string, len(r.Cells))
			for i, c := range r.Cells {
				cells[i] = sanitize.Text(c)
			}
			m.types[rowKey(f.Name, cells)] = recordedFinding{typ: findings.FromRecord(r.Record).Type, key: r.Record.Key}
		}
	}
	return m.types
}

// findingType is the type of a risk row when no finding record gives it: its type column; for a storage row, the state its
// columns show; and for a sensitive-path row, its path.
func findingType(category string, sec results.Section, row []results.Cell) string {
	if results.ColumnIndex(sec.Header, "type") >= 0 {
		return sec.Value(row, "type")
	}
	switch category {
	case findings.SensitivePaths:
		return sec.Value(row, "path")
	case findings.Storage:
		switch {
		case sec.Value(row, "listable") == "true":
			return "listable"
		case sec.Value(row, "public") == "yes":
			return "public"
		}
		return "exists"
	}
	return ""
}

// findingRows are the current rows of every risk file, resolved, in file and row order.
func (m *Model) findingRows() []findingRow {
	var out []findingRow
	types := m.recordTypes()
	for _, sec := range m.riskSections() {
		for _, row := range sec.Rows {
			if !results.IsOld(sec, row) {
				fr := resolve(sec, row, types)
				fr.setNotes(m.ownNotes(fr.NoteValue))
				out = append(out, fr)
			}
		}
	}
	return out
}

// storageFindings are the current stored finding records of the storage-unattributed category:
// guessed buckets that nothing in scope references, with the severity and detail derivation gave
// them.
func (m *Model) storageFindings() []Finding {
	out := []Finding{}
	for _, rec := range m.Snapshot.Records[kinds.Finding.Name()] {
		ff := findings.FromRecord(rec)
		if !rec.Current || ff.Category != findings.StorageUnattributed {
			continue
		}
		f := Finding{Severity: ff.Severity, Category: ff.Category, Type: ff.Type, File: StorageFile, Hostnames: []string{}, Detail: ff.Detail, Notes: []Note{},
			record: rec.Key}
		u := cmp.Or(rec.Str("url"), ff.Target)
		if u != "" {
			f.URL = &u
			// The record's URL cleaned as the rows the viewer reads are, so the value matches theirs.
			f.NoteValue = noteValueOf(notes.Value{Kind: notes.Finding, Text: "storage " + sanitize.Text(u)})
			f.setNotes(m.ownNotes(f.NoteValue))
			switch h := hostOf(named{TypeURL, u}); h.Type {
			case TypeHostname:
				f.addHostname(h.Value)
				f.Hostname = &f.Hostnames[0]
			case TypeAddress:
				f.Address = &h.Value
			}
		}
		out = append(out, f)
	}
	return out
}

// sortFindings orders findings by severity, then category, then the finding's first known name:
// its first hostname, else its address, else its URL, hostnames before addresses before URLs and
// each by value. Findings alike in these keep the order they were in.
func sortFindings(fs []Finding) {
	slices.SortStableFunc(fs, func(a, b Finding) int {
		if c := cmp.Compare(level.Rank(a.Severity), level.Rank(b.Severity)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Category, b.Category); c != 0 {
			return c
		}
		ra, va := firstName(a)
		rb, vb := firstName(b)
		if c := cmp.Compare(ra, rb); c != 0 {
			return c
		}
		if c := compareValues(ra, va, vb); c != 0 {
			return c
		}
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(deref(a.Address), deref(b.Address)),
			cmp.Compare(deref(a.Port), deref(b.Port)), cmp.Compare(deref(a.URL), deref(b.URL)))
	})
}

// The ranks of a finding's first known name.
const (
	byHostname = iota
	byAddress
	byURL
)

// firstName is a finding's first known name, and its rank: hostnames sort before addresses and
// addresses before URLs. A finding that names nothing sorts after those that do.
func firstName(f Finding) (rank int, value string) {
	switch {
	case f.Hostname != nil:
		return byHostname, *f.Hostname
	case f.Address != nil:
		return byAddress, *f.Address
	case f.URL != nil:
		return byURL, *f.URL
	}
	return byURL + 1, ""
}

// compareValues compares two names of one rank: addresses by number, the rest as text.
func compareValues(rank int, a, b string) int {
	if rank == byAddress {
		x, errX := netip.ParseAddr(a)
		y, errY := netip.ParseAddr(b)
		if errX == nil && errY == nil {
			return x.Compare(y)
		}
	}
	return cmp.Compare(a, b)
}

// deref is *p, or the zero value when p is nil.
func deref[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}

// findingsOf are the current findings the asset view shows for the asset, as rows: for a hostname
// or an address, the findings that name it, and for a URL, the findings about the rows that name
// it. Each risk row is tried alone against the findings index nyx view builds, so that exactly the
// findings the viewer matches are returned.
func (m *Model) findingsOf(it Item) []findingRow {
	rows := m.findingRows()
	var about []aboutRow
	if it.Type == TypeURL {
		about = m.rowsNaming(it)
	}
	var out []findingRow
	for _, fr := range rows {
		one := fr.sec
		one.Rows = [][]results.Cell{fr.row}
		index := results.FindingsOf([]results.Tab{{Sections: []results.Section{one}}})
		if matches(index, it, about) {
			out = append(out, fr)
		}
	}
	return out
}

// aboutRow is a row of an output file that names a URL.
type aboutRow struct {
	sec results.Section
	row []results.Cell
}

// rowsNaming are the current rows of the indexed files, other than risk files, that name the URL.
func (m *Model) rowsNaming(it Item) []aboutRow {
	var out []aboutRow
	for _, f := range m.files {
		if f.Format != output.CSV || schema.IsRiskFile(f.Name) || slices.Contains(notIndexed, f.Name) {
			continue
		}
		sec := m.section(f.Name)
		for _, row := range sec.Rows {
			if !results.IsOld(sec, row) && namesAsset(namedBy(sec, row), it) {
				out = append(out, aboutRow{sec, row})
			}
		}
	}
	return out
}

// matches reports whether the findings index of one risk row holds a finding for the asset.
func matches(index results.Findings, it Item, about []aboutRow) bool {
	switch it.Type {
	case TypeURL:
		return slices.ContainsFunc(about, func(a aboutRow) bool { return len(index.About(a.sec, a.row)) > 0 })
	case TypeAddress:
		return len(index.Of(it.Addr.String())) > 0
	}
	return len(index.Of(it.Host)) > 0
}

// FindingsOptions are the filters of a findings list.
type FindingsOptions struct {
	// MinSeverity keeps findings at or above this severity: high, medium or low. Empty keeps all.
	MinSeverity string
	// Asset keeps the findings the asset view shows for the hostname, address or URL.
	Asset *Item
	// Contactable keeps findings whose hostname, address or URL has a verdict that allows at
	// least one HTTP request or port check. A finding that names none is left out.
	Contactable bool
	// Categories keeps findings in any of these categories, and ExcludeCategories leaves out
	// those in any of them. Empty Categories keeps every category. Case is ignored.
	Categories, ExcludeCategories []string
	// Types keeps findings of any of these types, and ExcludeTypes leaves out those of any of
	// them. A finding whose type joins several with ";" matches each. Empty Types keeps every
	// type. Case is ignored.
	Types, ExcludeTypes []string
	// IncludeAcknowledged keeps the findings a note acknowledges, which are otherwise left out
	// and counted in FindingsList.AcknowledgedHidden.
	IncludeAcknowledged bool
}

// keeps reports whether a finding passes o's severity, category and type filters.
func (o FindingsOptions) keeps(f Finding) bool {
	if o.MinSeverity != "" && level.Rank(f.Severity) > level.Rank(o.MinSeverity) {
		return false
	}
	category := func(v string) bool { return strings.EqualFold(v, f.Category) }
	if len(o.Categories) > 0 && !slices.ContainsFunc(o.Categories, category) ||
		slices.ContainsFunc(o.ExcludeCategories, category) {
		return false
	}
	typ := func(v string) bool {
		for t := range strings.SplitSeq(f.Type, ";") {
			if strings.EqualFold(v, t) {
				return true
			}
		}
		return false
	}
	return (len(o.Types) == 0 || slices.ContainsFunc(o.Types, typ)) && !slices.ContainsFunc(o.ExcludeTypes, typ)
}

// FindingsList is the engagement's current findings, and the guessed storage buckets apart.
type FindingsList struct {
	Findings []Finding `json:"findings"`
	// StorageUnattributed are the current stored findings of guessed buckets no in-scope asset
	// references, which are not known to be the organisation's. The asset and contactable filters
	// leave them out.
	StorageUnattributed []Finding `json:"storage_unattributed"`
	// Assets labels every hostname, address and URL the findings name.
	Assets map[string]Label `json:"assets"`
	// AcknowledgedHidden counts the findings that passed the other filters but were left out
	// because a note acknowledges them; 0 when they are included.
	AcknowledgedHidden int `json:"acknowledged_hidden"`
}

// Total counts the findings of both groups.
func (l *FindingsList) Total() int { return len(l.Findings) + len(l.StorageUnattributed) }

// All yields the findings of both groups, the guessed storage buckets' after the rest.
func (l *FindingsList) All() iter.Seq[Finding] {
	return func(yield func(Finding) bool) {
		for _, group := range [][]Finding{l.Findings, l.StorageUnattributed} {
			for _, f := range group {
				if !yield(f) {
					return
				}
			}
		}
	}
}

// Findings lists the engagement's current findings, sorted by severity, then category, then
// asset, filtered by o.
func (m *Model) Findings(o FindingsOptions) *FindingsList {
	var rows []findingRow
	if o.Asset != nil {
		rows = m.findingsOf(*o.Asset)
	} else {
		rows = m.findingRows()
	}
	out := &FindingsList{Findings: []Finding{}, StorageUnattributed: []Finding{}}
	keep := func(to *[]Finding, f Finding) {
		if f.Acknowledged != nil && !o.IncludeAcknowledged {
			out.AcknowledgedHidden++
			return
		}
		*to = append(*to, f)
	}
	for _, fr := range rows {
		if o.keeps(fr.Finding) && (!o.Contactable || m.contactable(fr.Finding)) {
			keep(&out.Findings, fr.Finding)
		}
	}
	if o.Asset == nil && !o.Contactable {
		for _, f := range m.storageFindings() {
			if o.keeps(f) {
				keep(&out.StorageUnattributed, f)
			}
		}
	}
	sortFindings(out.Findings)
	sortFindings(out.StorageUnattributed)
	l := newLabeller(m)
	for f := range out.All() {
		l.addFinding(f)
	}
	out.Assets = l.labels
	return out
}

// contactable reports whether the verdict of any hostname, address or URL the finding names
// allows an HTTP request or a port check.
func (m *Model) contactable(f Finding) bool {
	names := slices.Clone(f.Hostnames)
	for _, v := range []*string{f.Address, f.URL} {
		if v != nil {
			names = append(names, *v)
		}
	}
	return slices.ContainsFunc(names, func(v string) bool {
		l, ok := m.labelOf(v)
		return ok && l.Verdict.AllowsContact()
	})
}

// ParseAsset parses what an --asset filter or the asset view names: a hostname, an address or a
// URL.
func ParseAsset(raw string) (Item, error) {
	it, err := ParseItem(raw)
	if err != nil {
		return it, err
	}
	switch it.Type {
	case TypeHostname, TypeAddress, TypeURL:
		return it, nil
	}
	return it, &notAssetError{raw: raw, typ: it.Type}
}

type notAssetError struct{ raw, typ string }

func (e *notAssetError) Error() string {
	what := "a " + e.typ
	if e.typ == TypeASN {
		what = "an AS number"
	}
	return e.raw + " is " + what + ", not a hostname, address or URL"
}

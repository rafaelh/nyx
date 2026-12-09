package results

import (
	"slices"
	"strings"
	"sync"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/level"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// Finding is a current row of a risk file, as nyx view shows it beside a host or an address the
// row names, or in the detail of a row it is about.
type Finding struct {
	Severity string // the row's severity: high, medium, low, or as written
	Category string // the file's category: "takeover"
	What     string // the file's category, then the row's type: "takeover dangling-alias"
	// Detail is the row's detail column; in a file without one, the row's other non-empty
	// columns as "name: value", joined with ", ".
	Detail string
	// Value is the finding as a note can be about it, by its category and asset, as the row offers
	// it (RowOffers); the zero Value when the row has no asset. An asset that isn't one of its
	// category's gives a Value with no key, which names no note.
	Value notes.Value
}

// Findings are the current findings, by the host or address they name and by the rows of other
// files they are about, each in the order they were read.
type Findings struct {
	hosts map[string][]Finding // by lower-cased host or address
	keys  map[linkKey][]Finding
}

// linkKey is a finding's key, as a link's Finding makes it from a risk file's row.
type linkKey struct {
	category string
	by       schema.Key
	value    string
}

// Of are the findings that name host, whatever its case.
func (f Findings) Of(host string) []Finding { return f.hosts[strings.ToLower(host)] }

// About are the findings about row of sec: those each of the links its file's schema declares
// matches, in the order of the links.
func (f Findings) About(sec Section, row []Cell) []Finding {
	file, ok := schema.Lookup(sec.File)
	if !ok || sec.Format != CSV {
		return nil
	}
	value := func(name string) string { return sec.Value(row, name) }
	var out []Finding
	for _, ln := range file.Findings {
		if k := ln.Row.Of(value); k != "" {
			out = append(out, f.keys[linkKey{ln.Category, ln.Finding, k}]...)
		}
	}
	return out
}

// Worst is the highest of fs's severities, or the first finding's when none is high, medium or
// low; "" when there are none.
func Worst(fs []Finding) string {
	if len(fs) == 0 {
		return ""
	}
	return slices.MinFunc(fs, func(a, b Finding) int {
		return level.Rank(a.Severity) - level.Rank(b.Severity)
	}).Severity
}

// BySeverity is a copy of fs, highest severity first: high, medium, low, then any other. Findings
// of the same severity keep their order.
func BySeverity(fs []Finding) []Finding {
	out := slices.Clone(fs)
	slices.SortStableFunc(out, func(a, b Finding) int {
		return level.Rank(a.Severity) - level.Rank(b.Severity)
	})
	return out
}

// FindingsOf are the current findings of the risk files in tabs. By host, they are those that
// name it: the values of a row's host and address columns (each item of a list) and the hosts of
// its URL columns, as the output schema types them. By row, they are those the links of the row's
// file match (About). A row no longer current names nothing and is about nothing.
func FindingsOf(tabs []Tab) Findings {
	out := Findings{hosts: map[string][]Finding{}, keys: map[linkKey][]Finding{}}
	keys := findingKeys()
	for _, t := range tabs {
		for _, sec := range t.Sections {
			if schema.IsRiskFile(sec.File) && sec.Problem == "" && sec.Format == CSV {
				out.add(sec, keys[categoryOf(sec.File)])
			}
		}
	}
	return out
}

// add adds the current findings of the risk file sec, by the hosts they name and by each of keys,
// the keys the links of its category make.
func (f Findings) add(sec Section, keys []schema.Key) {
	category := categoryOf(sec.File)
	for _, row := range sec.Rows {
		if IsOld(sec, row) {
			continue
		}
		fd := findingOf(sec, row)
		for _, h := range namedHosts(sec, row) {
			f.hosts[h] = append(f.hosts[h], fd)
		}
		value := func(name string) string { return sec.Value(row, name) }
		for _, by := range keys {
			if k := by.Of(value); k != "" {
				lk := linkKey{category, by, k}
				f.keys[lk] = append(f.keys[lk], fd)
			}
		}
	}
}

// findingKeys are, by category, the distinct keys the schema's links make of its findings. The
// schema is fixed, so they are worked out once; the caller may not change them.
var findingKeys = sync.OnceValue(func() map[string][]schema.Key {
	out := map[string][]schema.Key{}
	for _, f := range schema.Files() {
		for _, ln := range f.Findings {
			if !slices.Contains(out[ln.Category], ln.Finding) {
				out[ln.Category] = append(out[ln.Category], ln.Finding)
			}
		}
	}
	return out
})

// categoryOf is the category of the risk file called file.
func categoryOf(file string) string {
	return strings.TrimSuffix(strings.TrimPrefix(file, schema.RiskPrefix), schema.RiskSuffix)
}

// FindingOfRow is row of the risk file sec as a finding, as FindingsOf lists it. It reads the row
// whether or not it is current.
func FindingOfRow(sec Section, row []Cell) Finding { return findingOf(sec, row) }

// findingOf is row of the risk file sec as a finding.
func findingOf(sec Section, row []Cell) Finding {
	category := categoryOf(sec.File)
	f := Finding{
		Severity: sec.Value(row, "severity"), Category: category,
		What: strings.TrimSpace(category + " " + sec.Value(row, "type")), Detail: sec.Value(row, "detail"),
	}
	if v := findingOffer(sec, row); len(v) > 0 {
		f.Value = v[0]
	}
	if ColumnIndex(sec.Header, "detail") >= 0 {
		return f
	}
	var parts []string
	for i, h := range sec.Header {
		v := CellAt(row, i).Text
		if v == "" || h.Text == "severity" || h.Text == "type" || schema.IsRunColumn(h.Text) {
			continue
		}
		parts = append(parts, h.Text+": "+v)
	}
	f.Detail = strings.Join(parts, ", ")
	return f
}

// namedHosts are the distinct lower-cased hosts and addresses row of sec names: an MX record's
// value names its host, without the preference.
func namedHosts(sec Section, row []Cell) []string {
	var out []string
	add := func(h string) {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	for i, h := range sec.Header {
		v := CellAt(row, i).Text
		if v == "" || schema.IsRunColumn(h.Text) {
			continue
		}
		col := schema.ColumnOf(sec.File, h.Text)
		switch col.Type {
		case schema.URL:
			add(weburl.HostOfURL(v))
		case schema.Host, schema.Address, schema.ByColumn, schema.ByContent:
			if col.Type == schema.ByColumn && sec.Value(row, col.By) == "MX" {
				v, _ = dnsname.MX(v) // "preference host", or "" for a malformed or null record
			}
			for _, item := range Items(v, col.Sep) {
				add(item)
			}
		case schema.Text, schema.Date, schema.Number, schema.Severity, schema.Confidence, schema.YesNo, schema.Status, schema.Code:
		}
	}
	return out
}

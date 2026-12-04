package results

import (
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// Finding is a current row of a risk file, as the Hosts tab shows it beside a host or an address
// the row names.
type Finding struct {
	Severity string // the row's severity: high, medium, low, or as written
	What     string // the file's category, then the row's type: "takeover dangling-alias"
	// Detail is the row's detail column; in a file without one, the row's other non-empty
	// columns as "name: value", joined with ", ".
	Detail string
}

// Findings are the current findings by the lower-cased host or address they name, each host's
// in the order they were read.
type Findings map[string][]Finding

// Of are the findings that name host, whatever its case.
func (f Findings) Of(host string) []Finding { return f[strings.ToLower(host)] }

// Worst is the highest of fs's severities, or the first finding's when none is high, medium or
// low; "" when there are none.
func Worst(fs []Finding) string {
	if len(fs) == 0 {
		return ""
	}
	return slices.MinFunc(fs, func(a, b Finding) int {
		return severityRank(a.Severity) - severityRank(b.Severity)
	}).Severity
}

// FindingsOf are the current findings of the risk files in tabs, by each host and address they
// name: the values of a row's host and address columns (each item of a list) and the hosts of its
// URL columns, as the output schema types them. A row no longer current names nothing.
func FindingsOf(tabs []Tab) Findings {
	out := Findings{}
	for _, t := range tabs {
		for _, sec := range t.Sections {
			if !schema.IsRiskFile(sec.File) || sec.Problem != "" || sec.Format != CSV {
				continue
			}
			for _, row := range sec.Rows {
				if IsOld(sec, row) {
					continue
				}
				f := findingOf(sec, row)
				for _, h := range namedHosts(sec, row) {
					out[h] = append(out[h], f)
				}
			}
		}
	}
	return out
}

// findingOf is row of the risk file sec as a finding.
func findingOf(sec Section, row []Cell) Finding {
	at := func(name string) string { return CellAt(row, ColumnIndex(sec.Header, name)).Text }
	category := strings.TrimSuffix(strings.TrimPrefix(sec.File, schema.RiskPrefix), schema.RiskSuffix)
	f := Finding{Severity: at("severity"), What: strings.TrimSpace(category + " " + at("type")), Detail: at("detail")}
	if ColumnIndex(sec.Header, "detail") >= 0 {
		return f
	}
	var parts []string
	for i, h := range sec.Header {
		v := CellAt(row, i).Text
		if v == "" || h.Text == "severity" || h.Text == "type" || RunColumn(h.Text) {
			continue
		}
		parts = append(parts, h.Text+": "+v)
	}
	f.Detail = strings.Join(parts, ", ")
	return f
}

// namedHosts are the distinct lower-cased hosts and addresses row of sec names.
func namedHosts(sec Section, row []Cell) []string {
	var out []string
	add := func(h string) {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	for i, h := range sec.Header {
		v := CellAt(row, i).Text
		if v == "" || RunColumn(h.Text) {
			continue
		}
		col := schema.ColumnOf(sec.File, h.Text)
		switch col.Type {
		case schema.URL:
			add(weburl.HostOfURL(v))
		case schema.Host, schema.Address, schema.ByColumn, schema.ByContent:
			if col.Sep == "" {
				add(v)
				continue
			}
			for item := range strings.SplitSeq(v, col.Sep) {
				add(item)
			}
		case schema.Text, schema.Date, schema.Number, schema.Severity, schema.Confidence, schema.YesNo, schema.Status:
		}
	}
	return out
}

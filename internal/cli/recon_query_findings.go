package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/knowledge/level"
	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// findingsQuery is nyx recon findings: the engagement's current findings.
type findingsQuery struct {
	o     *queryOptions
	asset *query.Item
}

func (q *findingsQuery) parse(args []string, probs *clierr.Problems) {
	const hint = "nyx recon findings -e <engagement> --help"
	if len(args) > 0 {
		probs.Add("", "", fmt.Sprintf("findings takes no arguments, got %q", args[0]), hint)
	}
	q.asset = parseFindingFilters(q.o, hint, probs)
	switch f := strings.ToLower(q.o.format); {
	case f == formatRecord && q.o.json:
		probs.Add("format", q.o.format, "--format record writes Markdown, not JSON", "leave out --json, or --format")
	case f != formatText && f != formatRecord:
		probs.Add("format", q.o.format, fmt.Sprintf("unknown --format %q", q.o.format), "valid formats: "+formatText+", "+formatRecord)
	}
}

// The formats of nyx recon findings.
const (
	formatText   = "text"
	formatRecord = "record"
)

// parseFindingFilters checks the filters a command that selects findings was given, adding what
// is wrong to probs with hint, and returns the asset --asset names, nil when none.
func parseFindingFilters(o *queryOptions, hint string, probs *clierr.Problems) *query.Item {
	if s := o.minSeverity; s != "" && level.Rank(s) == level.Other {
		probs.Add("min-severity", s, "must be high, medium or low", hint)
	}
	categories := findings.Categories()
	known := func(c string) bool {
		return slices.ContainsFunc(categories, func(k string) bool { return strings.EqualFold(k, c) })
	}
	for _, flag := range []struct {
		name   string
		values []string
	}{{"category", o.categories}, {"exclude-category", o.excludeCategories}} {
		for _, c := range flag.values {
			if !known(c) {
				probs.Add(flag.name, c, fmt.Sprintf("unknown category %q for --%s", c, flag.name), "categories: "+strings.Join(categories, ", "))
			}
		}
	}
	// A type is not checked, as a sensitive path's type is its path, but a category given as one
	// is a likely mistake that would otherwise match nothing.
	for _, flag := range []struct {
		name, instead string
		values        []string
	}{{"type", "category", o.types}, {"exclude-type", "exclude-category", o.excludeTypes}} {
		for _, t := range flag.values {
			if known(t) && !knownType(t) {
				probs.Add(flag.name, t, fmt.Sprintf("%q is a category, not a type", t), "use --"+flag.instead+" "+t)
			}
		}
	}
	if o.asset == "" {
		return nil
	}
	it, err := query.ParseAsset(o.asset)
	if err != nil {
		probs.Add("asset", o.asset, err.Error(), hint)
		return nil
	}
	return &it
}

// findingsOptions are the query options the filters in o give, with the asset parsed.
func findingsOptions(o *queryOptions, asset *query.Item) query.FindingsOptions {
	return query.FindingsOptions{
		MinSeverity: strings.ToLower(o.minSeverity), Asset: asset, Contactable: o.contactable,
		Categories: o.categories, ExcludeCategories: o.excludeCategories,
		Types: o.types, ExcludeTypes: o.excludeTypes, IncludeAcknowledged: o.includeAcked,
	}
}

// knownType reports whether a type of the severity table is t.
func knownType(t string) bool {
	return slices.ContainsFunc(findingTypes(), func(k string) bool { return strings.EqualFold(k, t) })
}

// findingTypes are the types of the severity table, each once, without the placeholder that
// stands for a sensitive path.
func findingTypes() []string {
	var out []string
	for _, r := range findings.SeverityTable() {
		if r.Category != findings.SensitivePaths && !slices.Contains(out, r.Type) {
			out = append(out, r.Type)
		}
	}
	return out
}

func (*findingsQuery) readsNotes() {}

func (q *findingsQuery) answer(m *query.Model) queryAnswer {
	list := m.Findings(findingsOptions(q.o, q.asset))
	text := func(d *textDoc) { writeGroupedFindingsText(d, list) }
	if q.o.ungrouped {
		text = func(d *textDoc) { writeFindingsText(d, list) }
	}
	return queryAnswer{data: list, count: list.Total(), text: text}
}

// groupExamples is how many of a group's assets the grouped view names.
const groupExamples = 3

// writeGroupedFindingsText, the default text view, writes the findings one line per group, then
// the guessed storage buckets' groups apart. It leaves out the findings' notes and the assets'
// class and contact, which --ungrouped shows, as they would list every finding and asset again.
func writeGroupedFindingsText(d *textDoc, l *query.FindingsList) {
	if l.Total() == 0 {
		d.line("No findings.")
		d.blank()
		writeAcknowledgedHidden(d, l)
		return
	}
	for _, part := range []struct {
		heading string
		list    []query.Finding
	}{
		{"Findings", l.Findings},
		{"Guessed storage buckets that nothing in scope references: not known to be the organisation's", l.StorageUnattributed},
	} {
		if len(part.list) == 0 {
			continue
		}
		groups := query.GroupFindings(part.list)
		d.line("%s (%d in %d %s)", part.heading, len(part.list), len(groups), plural(len(groups), "group", "groups"))
		for _, g := range groups {
			d.line("  %s", findingGroupText(g))
		}
		d.blank()
	}
	writeAcknowledgedHidden(d, l)
}

// findingGroupText writes a group on one line: what it is, how many assets and findings it holds,
// how many of the findings have notes, and the first few assets.
func findingGroupText(g query.FindingGroup) string {
	line := strings.TrimSpace(fmt.Sprintf("%s %s %s", g.Severity, g.Category, g.Type))
	if g.Value != "" {
		line += " " + sanitize.Squash(g.Value)
	}
	count := fmt.Sprintf("%d %s", len(g.Assets), plural(len(g.Assets), "asset", "assets"))
	if g.Findings != len(g.Assets) {
		count += fmt.Sprintf(", %d %s", g.Findings, plural(g.Findings, "finding", "findings"))
	}
	if g.Noted > 0 {
		count += fmt.Sprintf(", %d noted", g.Noted)
	}
	if g.Acknowledged > 0 {
		count += fmt.Sprintf(", %d acknowledged", g.Acknowledged)
	}
	if g.Unconfirmed {
		count += "; unconfirmed: only a third party reports them"
	}
	line += " (" + count + ")"
	if len(g.Assets) == 0 {
		return line
	}
	shown := g.Assets[:min(len(g.Assets), groupExamples)]
	line += ": " + strings.Join(shown, ", ")
	if more := len(g.Assets) - len(shown); more > 0 {
		line += fmt.Sprintf(" and %d more", more)
	}
	return line
}

// writeAcknowledgedHidden says how many findings were left out because a note acknowledges them,
// and how to show them.
func writeAcknowledgedHidden(d *textDoc, l *query.FindingsList) {
	if n := l.AcknowledgedHidden; n > 0 {
		d.line("%s acknowledged by a note %s left out; --include-acknowledged lists %s.",
			fmt.Sprintf("%d %s", n, plural(n, "finding", "findings")), plural(n, "is", "are"), plural(n, "it", "them"))
		d.blank()
	}
}

// writeFindingsText writes the findings, then the guessed storage buckets apart, marked as not
// known to be the organisation's, then the class and contact of the assets they name.
func writeFindingsText(d *textDoc, l *query.FindingsList) {
	if l.Total() == 0 {
		d.line("No findings.")
		d.blank()
		writeAcknowledgedHidden(d, l)
		return
	}
	if len(l.Findings) > 0 {
		d.line("Findings (%d)", len(l.Findings))
		for _, f := range l.Findings {
			writeFindingText(d, f)
		}
		d.blank()
	}
	if len(l.StorageUnattributed) > 0 {
		d.line("Guessed storage buckets that nothing in scope references: not known to be the organisation's (%d)", len(l.StorageUnattributed))
		for _, f := range l.StorageUnattributed {
			writeFindingText(d, f)
		}
		d.blank()
	}
	writeAcknowledgedHidden(d, l)
	writeAssetsText(d, l.Assets, nil)
}

// writeFindingText writes a finding's line, then the value that names it for a note and the notes
// on it, indented under it.
func writeFindingText(d *textDoc, f query.Finding) {
	d.line("  %s", findingText(f))
	if f.NoteValue != nil {
		d.line("    note value: %s %s", f.NoteValue.Kind, sanitize.Squash(f.NoteValue.Value))
	}
	writeNotesText(d, "    ", f.Notes)
}

// findingText writes a finding on one line: what it is, what it concerns and its detail.
func findingText(f query.Finding) string {
	var on []string
	on = append(on, f.Hostnames...)
	if f.Address != nil {
		addr := *f.Address
		if f.Port != nil {
			addr += fmt.Sprintf(" port %d", *f.Port)
		}
		on = append(on, addr)
	}
	if f.URL != nil {
		on = append(on, *f.URL)
	}
	line := strings.TrimSpace(fmt.Sprintf("%s %s %s", f.Severity, f.Category, f.Type))
	if len(on) > 0 {
		line += " on " + strings.Join(on, ", ")
	}
	if f.Unconfirmed {
		line += " (unconfirmed: only a third party reports it)"
	}
	if f.Acknowledged != nil {
		line += " (acknowledged: " + *f.Acknowledged + ")"
	}
	if f.Detail != "" {
		line += ": " + sanitize.Squash(f.Detail)
	}
	return line + " [" + f.File + "]"
}

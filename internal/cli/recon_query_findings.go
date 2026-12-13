package cli

import (
	"fmt"
	"strings"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/knowledge/level"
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
	if s := q.o.minSeverity; s != "" && level.Rank(s) == level.Other {
		probs.Add("min-severity", s, "must be high, medium or low", hint)
	}
	if q.o.asset != "" {
		it, err := query.ParseAsset(q.o.asset)
		if err != nil {
			probs.Add("asset", q.o.asset, err.Error(), hint)
			return
		}
		q.asset = &it
	}
}

func (*findingsQuery) readsNotes() {}

func (q *findingsQuery) answer(m *query.Model) queryAnswer {
	list := m.Findings(query.FindingsOptions{MinSeverity: strings.ToLower(q.o.minSeverity), Asset: q.asset, Contactable: q.o.contactable})
	return queryAnswer{data: list, count: list.Total(), text: func(d *textDoc) { writeFindingsText(d, list) }}
}

// writeFindingsText writes the findings, then the guessed storage buckets apart, marked as not
// known to be the organisation's, then the class and contact of the assets they name.
func writeFindingsText(d *textDoc, l *query.FindingsList) {
	if l.Total() == 0 {
		d.line("No findings.")
		d.blank()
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
	if f.Detail != "" {
		line += ": " + sanitize.Squash(f.Detail)
	}
	return line + " [" + f.File + "]"
}

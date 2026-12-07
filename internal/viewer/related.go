package viewer

import (
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// relatedOf gives the records of another file that are about a CSV row or TXT line, as one part
// of its detail. The viewer asks each of a tab's in turn when it makes a row's detail, and shows
// their parts in that order after the row's own columns. A new kind of related record needs only
// its lookup, its relatedOf and its place in the list onRead makes.
type relatedOf func(detailRow) detailPart

// detailRow is the row a relatedOf is asked about: row of section sec, in its group.
type detailRow struct {
	sec        results.Section
	group, row int
}

// detailPart is what a relatedOf gives: items under one label. A part with no items is not
// shown. A part named like one of the row's columns stands in for it, which is then left out of
// the detail.
type detailPart struct {
	label string
	// bullet starts each item with a faint bullet, with its other lines hanging past it.
	bullet bool
	items  []detailItem
}

// detailItem is one related record: its heading, wrapped as one text with each run in its role,
// and optional paragraphs under it, unstyled, one to a line break.
type detailItem struct {
	runs   []codeRun
	detail string
	// offers are the values a note can be written about on the item's lines, when it names its own.
	offers []notes.Value
}

// findingIndex is the current findings, as a tab shows them. In the Hosts tab (hosts), those that
// name a host are shown beside a group heading or a TXT line that is that host, and in the detail
// of the group's rows; in any tab, a row's detail ends with the findings about it (ofRow).
type findingIndex struct {
	all   results.Findings
	hosts bool
}

// ofGroup are the findings that name the value of group gi of sec; none for a group with no
// value, or outside the Hosts tab.
func (f findingIndex) ofGroup(sec results.Section, gi int) []results.Finding {
	g := sec.Groups[gi]
	if !f.hosts || g.Kind != results.GroupValue {
		return nil
	}
	return f.all.Of(g.Value.Text)
}

// ofHost are the findings that name host, in the Hosts tab; none in any other.
func (f findingIndex) ofHost(host string) []results.Finding {
	if !f.hosts {
		return nil
	}
	return f.all.Of(host)
}

// ofRow are the findings the detail of row ri, in group gi of the CSV section sec, shows: those
// of its group (ofGroup), then those about the row (results.Findings.About) not among them, each
// only when it fits the row (results.Finding.Fits).
func (f findingIndex) ofRow(sec results.Section, gi, ri int) []results.Finding {
	row := sec.Rows[ri]
	var fs []results.Finding
	for _, fd := range slices.Concat(f.ofGroup(sec, gi), f.all.About(sec, row)) {
		if fd.Fits(sec, row) && !slices.Contains(fs, fd) {
			fs = append(fs, fd)
		}
	}
	return fs
}

// related is the findings part of a detail: for a TXT line, the findings that name its host
// (ofHost); for a CSV row, those ofRow gives.
func (f findingIndex) related(d detailRow) detailPart {
	if d.sec.Format == results.TXT {
		return findingPart(f.ofHost(d.sec.Rows[d.row][0].Text))
	}
	return findingPart(f.ofRow(d.sec, d.group, d.row))
}

// findingPart is fs, highest severity first, under "findings": each after a bullet, its severity
// and what it is in the severity's colour, with its detail under that.
func findingPart(fs []results.Finding) detailPart {
	p := detailPart{label: "findings", bullet: true}
	for _, f := range results.BySeverity(fs) {
		role := levelRole("severity-", f.Severity)
		head := strings.TrimSpace(f.Severity + " " + f.What)
		p.items = append(p.items, detailItem{
			runs:   []codeRun{{text: head, role: role}},
			detail: f.Detail,
		})
	}
	return p
}

// technologiesRelated is the technologies part of a detail: those seen on the hosts the row names
// (results.Technologies.About).
func technologiesRelated(ts results.Technologies) relatedOf {
	return func(d detailRow) detailPart {
		return technologyPart(ts.About(d.sec, d.sec.Rows[d.row]))
	}
}

// technologyPart is ts under "technologies", one "name version (categories)" an item.
func technologyPart(ts []results.Technology) detailPart {
	p := detailPart{label: technologiesName}
	for _, tc := range ts {
		it := detailItem{runs: technologyRuns(tc)}
		if v := tc.Value(); hasKey(v) {
			it.offers = []notes.Value{v} // a technology with no name offers the row's values
		}
		p.items = append(p.items, it)
	}
	return p
}

// hasKey reports whether v can be noted: whether it has a key as a value of its kind.
func hasKey(v notes.Value) bool {
	_, ok := v.Key()
	return ok
}

// relatedBullet marks the start of each item of a part that has bullets.
const relatedBullet = "• "

// partLines are the detail lines of parts, in order, each item a column numbered from col on, so
// that a selection on one is found again. They start at the column at, in a body width columns
// wide. A part's first line is named by its label, and the rest hang under it. An item's heading
// wraps with its runs kept, and its detail hangs under the heading, past any bullet, each of its
// paragraphs wrapped on its own.
func partLines(parts []detailPart, col, at, width int) []detailLine {
	var out []detailLine
	for _, p := range parts {
		prefix := layout.Measure(p.label) + 2
		bw := 0
		if p.bullet {
			bw = layout.Measure(relatedBullet)
		}
		avail := max(width-at-prefix-bw, 1)
		first := len(out)
		for _, it := range p.items {
			out = append(out, itemLines(it, col, prefix, bw, avail)...)
			col++
		}
		if len(out) > first {
			out[first].name = p.label
		}
	}
	return out
}

// itemLines are the lines of it, the column col, after prefix cells and a bullet bw cells wide
// (none when 0), in lines avail cells wide.
func itemLines(it detailItem, col, prefix, bw, avail int) []detailLine {
	var out []detailLine
	text, pos := runsText(it.runs), 0
	for _, line := range wrapValue(text, avail) {
		dl := detailLine{col: col, sub: len(out), indent: prefix, text: line, offers: it.offers}
		if i := strings.Index(text[pos:], line); i >= 0 {
			dl.runs = sliceRuns(it.runs, pos+i, pos+i+len(line))
			pos += i + len(line)
		}
		if bw > 0 {
			lead := screen.Pick(len(out) == 0, relatedBullet, pad(bw))
			dl.text = lead + line
			dl.runs = append([]codeRun{{text: lead, role: screen.RoleFaint}}, dl.runs...)
		}
		out = append(out, dl)
	}
	if it.detail == "" {
		return out
	}
	for para := range strings.SplitSeq(it.detail, "\n") {
		for _, line := range wrapValue(para, avail) {
			out = append(out, detailLine{col: col, sub: len(out), indent: prefix + bw, text: line, offers: it.offers})
		}
	}
	return out
}

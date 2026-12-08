package viewer

import (
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/sanitize"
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
	// notes are the notes the viewer shows, for the note a finding of the row lists.
	notes *noteIndex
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
// and optional paragraphs under it, one to a line break: unstyled, or highlighted as Markdown.
type detailItem struct {
	runs   []codeRun
	detail string
	// markdown is whether detail is a note's text, highlighted as Markdown.
	markdown bool
	// note is the text of the note on the item's value, shown under it after a note label and
	// highlighted as Markdown, or "".
	note string
	// offers are the values a note can be written about on the item's lines, when it names its own.
	offers []notes.Value
	// isNote is whether the item is itself a note, whose heading no mark follows.
	isNote bool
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

// listed are the findings the detail of row ri, in group gi of sec, lists: for a TXT line, the
// findings that name its host (ofHost); for a CSV row, those ofRow gives.
func (f findingIndex) listed(sec results.Section, gi, ri int) []results.Finding {
	if sec.Format == results.TXT {
		return f.ofHost(sec.Rows[ri][0].Text)
	}
	return f.ofRow(sec, gi, ri)
}

// related is the findings part of a detail: the findings it lists.
func (f findingIndex) related(d detailRow) detailPart {
	return findingPart(f.listed(d.sec, d.group, d.row), d.notes)
}

// findingPart is fs, highest severity first, under "findings": each after a bullet, its severity
// and what it is in the severity's colour, with its detail under that, and the note on it in idx
// under that. A note shows once, under the first of the findings of its category and asset. A
// finding with a value offers it.
func findingPart(fs []results.Finding, idx *noteIndex) detailPart {
	p := detailPart{label: "findings", bullet: true}
	var shown []notes.Key
	for _, f := range results.BySeverity(fs) {
		role := levelRole("severity-", f.Severity)
		head := strings.TrimSpace(f.Severity + " " + f.What)
		it := detailItem{runs: []codeRun{{text: head, role: role}}, detail: f.Detail}
		if k, ok := f.Value.Key(); ok {
			it.offers = []notes.Value{f.Value}
			if e, noted := idx.get(f.Value); noted && !slices.Contains(shown, k) {
				shown = append(shown, k)
				it.note = strings.TrimRight(sanitize.Lines(e.Text), "\n ")
			}
		}
		p.items = append(p.items, it)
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

// wrapWords breaks runs, which make up one line, where wrapValue breaks their text, into lines
// of at most w cells, each in the parts of runs it holds.
func wrapWords(runs []codeRun, w int) [][]codeRun {
	text, pos := runsText(runs), 0
	var out [][]codeRun
	for _, line := range wrapValue(text, w) {
		part := []codeRun{{text: line}}
		if i := strings.Index(text[pos:], line); i >= 0 {
			part = sliceRuns(runs, pos+i, pos+i+len(line))
			pos += i + len(line)
		}
		out = append(out, part)
	}
	return out
}

// itemLines are the lines of it, the column col, after prefix cells and a bullet bw cells wide
// (none when 0), in lines avail cells wide.
func itemLines(it detailItem, col, prefix, bw, avail int) []detailLine {
	var out []detailLine
	heading := wrapWords(it.runs, avail)
	for _, runs := range heading {
		line := runsText(runs)
		dl := detailLine{col: col, sub: len(out), indent: prefix, text: line, runs: runs, offers: it.offers}
		if bw > 0 {
			lead := screen.Pick(len(out) == 0, relatedBullet, pad(bw))
			dl.text = lead + line
			dl.runs = append([]codeRun{{text: lead, role: screen.RoleFaint}}, dl.runs...)
		}
		dl.ends = len(out) == len(heading)-1 && !it.isNote
		out = append(out, dl)
	}
	if it.detail != "" {
		var paras [][]codeRun
		if it.markdown {
			paras = markdown(it.detail)
		} else {
			for para := range strings.SplitSeq(it.detail, "\n") {
				paras = append(paras, []codeRun{{text: para}})
			}
		}
		for _, para := range paras {
			for _, runs := range wrapWords(para, avail) {
				out = append(out, detailLine{
					col: col, sub: len(out), indent: prefix + bw, text: runsText(runs), runs: runs, offers: it.offers,
				})
			}
		}
	}
	return append(out, noteLines(it, col, prefix+bw, avail, len(out))...)
}

// itemNoteLabel starts the first line of the note under an item; the lines after it hang under
// the note's text.
const itemNoteLabel = "note "

// noteLines are the lines of the note under it, the column col, after indent cells, in lines
// avail cells wide, numbered from sub on: its first line after a faint note label, the rest under
// the text. Each offers the item's values, so + on one is + on the item.
func noteLines(it detailItem, col, indent, avail, sub int) []detailLine {
	if it.note == "" {
		return nil
	}
	lead := layout.Measure(itemNoteLabel)
	var out []detailLine
	for _, para := range markdown(it.note) {
		for _, line := range wrapWords(para, max(avail-lead, 1)) {
			runs := append([]codeRun{{text: pad(lead)}}, line...)
			if len(out) == 0 {
				runs[0] = codeRun{text: itemNoteLabel, role: screen.RoleFaint}
			}
			out = append(out, detailLine{
				col: col, sub: sub + len(out), indent: indent, text: runsText(runs), runs: runs, offers: it.offers,
			})
		}
	}
	return out
}

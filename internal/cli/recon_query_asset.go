package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// assetQuery is nyx recon asset: what the engagement records about one hostname, address or URL.
type assetQuery struct{ item query.Item }

func (q *assetQuery) parse(args []string, probs *clierr.Problems) {
	const hint = "nyx recon asset -e <engagement> <hostname, address or URL>"
	if len(args) != 1 {
		probs.Add("item", strings.Join(args, " "), "give exactly one hostname, address or URL", hint)
		return
	}
	it, err := query.ParseAsset(args[0])
	if err != nil {
		probs.Add("item", args[0], err.Error(), hint)
		return
	}
	q.item = it
}

func (*assetQuery) readsNotes() {}

func (q *assetQuery) answer(m *query.Model) queryAnswer {
	view := m.Asset(q.item)
	return queryAnswer{data: view, count: view.Entries(), text: func(d *textDoc) { writeAssetText(d, view, q.item) }}
}

// assetSections are the asset view's kinds in the order the text shows them.
func assetSections(v *query.AssetView) []struct {
	title   string
	entries []query.AssetEntry
} {
	return []struct {
		title   string
		entries []query.AssetEntry
	}{
		{"Resolutions", v.Resolutions}, {"Open ports", v.OpenPorts}, {"Web services", v.WebServices},
		{"Technologies", v.Technologies}, {"Provider or vendor", v.Providers},
	}
}

// writeAssetText writes the item, its class and verdict, each kind of what is one link away with
// the file each entry is in, its findings, and the assets they name. it is the item as parsed.
func writeAssetText(d *textDoc, v *query.AssetView, it query.Item) {
	recorded := "recorded"
	if !v.Recorded {
		recorded = "not recorded"
	}
	d.line("%s (%s, %s)", v.Item, v.Type, recorded)
	if l, ok := v.Assets[v.Item]; ok {
		d.line("  class: %s, because %s", l.Class, l.Reason)
		writeHistoryText(d, "  ", l)
		writeVerdictText(d, "  ", l.Verdict)
	}
	if !v.Recorded {
		d.line("  Nothing is recorded about it, so the answer rests on the inputs alone.")
	}
	writeNotesText(d, "  ", v.Notes)
	d.blank()
	for _, s := range assetSections(v) {
		if len(s.entries) == 0 {
			continue
		}
		d.line("%s (%d)", s.title, len(s.entries))
		for _, e := range s.entries {
			d.line("  %s: %s", e.File, fieldsText(e.Row))
			writeNotesText(d, "    ", e.Notes)
			writeResponsesText(d, "    ", e.Responses)
		}
		d.blank()
	}
	if len(v.Findings) > 0 {
		d.line("Findings (%d)", len(v.Findings))
		for _, f := range v.Findings {
			writeFindingText(d, f)
		}
		d.blank()
	}
	// The item may also be named in canonical form, as a row or finding names it.
	writeAssetsText(d, v.Assets, func(name string) bool { return name == v.Item || sameAsset(name, it) })
}

// writeNotesText writes each note under the line above it, indented by indent: a line saying
// which value it is on and when it changed, then its text, indented a further two spaces.
func writeNotesText(d *textDoc, indent string, ns []query.Note) {
	for _, n := range ns {
		head := fmt.Sprintf("note on %s %s", n.Kind, sanitize.Squash(n.Value))
		if n.Changed != nil {
			head += " (changed " + *n.Changed + ")"
		}
		d.line("%s%s:", indent, head)
		writeNoteBody(d, indent+"  ", n.Text)
	}
}

// writeResponsesText writes the security headers kept from each response of a web service, under
// a line naming the response's URL and status, indented a further two spaces.
func writeResponsesText(d *textDoc, indent string, rs []kinds.ResponseHeaders) {
	for _, r := range rs {
		head := sanitize.Squash(r.URL)
		if r.Status != 0 {
			head += fmt.Sprintf(" (%d)", r.Status)
		}
		if len(r.Headers) == 0 {
			d.line("%sresponse %s: no security headers", indent, head)
			continue
		}
		d.line("%sresponse %s:", indent, head)
		for _, h := range r.Headers {
			d.line("%s  %s", indent, sanitize.Squash(h))
		}
	}
}

// writeNoteBody writes a note's text a line at a time, each indented by indent, and an empty line
// as a blank one. A note with no text, such as an entry of an unknown kind, writes nothing.
func writeNoteBody(d *textDoc, indent, text string) {
	if text == "" {
		return
	}
	for l := range strings.SplitSeq(text, "\n") {
		if l == "" {
			d.blank()
			continue
		}
		d.line("%s%s", indent, l)
	}
}

// sameAsset reports whether name, as a row or finding names it, is the asset it.
func sameAsset(name string, it query.Item) bool {
	n, err := query.ParseAsset(name)
	if err != nil || n.Type != it.Type {
		return false
	}
	switch it.Type {
	case query.TypeAddress:
		return n.Addr == it.Addr
	case query.TypeURL:
		return n.URL == it.URL
	}
	return n.Host == it.Host
}

// fieldsText writes a row's columns as name=value pairs.
func fieldsText(fs query.Fields) string {
	parts := make([]string, len(fs))
	for i, f := range fs {
		parts[i] = f.Name + "=" + sanitize.Squash(f.Value)
	}
	return strings.Join(parts, " ")
}

// writeHistoryText says an address is known only from DNS history, and never contacted when
// the engagement holds no record of contact with it.
func writeHistoryText(d *textDoc, indent string, l query.Label) {
	if l.DNSHistoryOnly == nil || !*l.DNSHistoryOnly {
		return
	}
	if l.NeverContacted != nil && *l.NeverContacted {
		d.line("%sknown only from DNS history, and never contacted: the engagement holds no port check, open port or HTTP response for it", indent)
		return
	}
	d.line("%sknown only from DNS history", indent)
}

// writeAssetsText writes the class and a one-line contact summary of each hostname, address and
// URL a view names, other than those skip reports, which the view has already described. A nil
// skip writes them all.
func writeAssetsText(d *textDoc, labels map[string]query.Label, skip func(string) bool) {
	var names []string
	for name := range labels {
		if skip == nil || !skip(name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return
	}
	slices.Sort(names)
	d.line("Assets named (class and contact, as nyx recon scope gives them)")
	for _, name := range names {
		l := labels[name]
		line := fmt.Sprintf("  %s (%s): %s; %s", name, l.Type, l.Class, verdictSummary(l.Verdict))
		if l.DNSHistoryOnly != nil && *l.DNSHistoryOnly {
			line += "; known only from DNS history"
			if l.NeverContacted != nil && *l.NeverContacted {
				line += ", never contacted"
			}
		}
		d.line("%s", line)
	}
	d.blank()
}

// verdictSummary sums up a contact verdict in one line.
func verdictSummary(v query.Verdict) string {
	http := "http refused"
	if v.HTTP.Allowed {
		http = "http allowed"
	}
	allowed := 0
	for _, p := range v.Ports {
		if p.Allowed {
			allowed++
		}
	}
	return fmt.Sprintf("%s, port checks allowed on %d of %d addresses", http, allowed, len(v.Ports))
}

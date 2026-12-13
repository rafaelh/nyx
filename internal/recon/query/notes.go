package query

import (
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// Note is one note as the query commands and nyx recon notes show it.
type Note struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	// Changed is when the note was last changed, as RFC 3339 in the zone it was written with; nil
	// when its entry has no changed: line.
	Changed *string `json:"changed"`
	// Text keeps its line breaks.
	Text string `json:"text"`
}

// NoteValue is a value a note can be about, in the form nyx recon notes takes it.
type NoteValue struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// NewNote is the note of entry e.
func NewNote(e notes.Entry) Note {
	return Note{Kind: e.Value.Kind.String(), Value: e.Value.Text, Changed: changedOf(e.Changed), Text: e.Text}
}

// changedOf is t as RFC 3339, keeping any fraction of a second a hand-edited changed: line gives,
// or nil when t is zero.
func changedOf(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.Format(time.RFC3339Nano)
	return &s
}

// UnknownKind is the kind a listed entry of a kind this nyx doesn't know is shown with.
const UnknownKind = "unknown"

// NewListedNote is the note of l, an entry as notes.File.Ordered lists it. An entry of unknown
// kind has the kind unknown, its heading as its value and no text.
func NewListedNote(l notes.Listed) Note {
	if l.Unknown {
		return Note{Kind: UnknownKind, Value: l.Heading, Changed: changedOf(l.Changed)}
	}
	return NewNote(notes.Entry{Value: l.Value, Changed: l.Changed, Text: l.Text})
}

// noteIndex holds the entries of a notes file by the key the viewer compares values by. An entry
// whose value has no key is not in it, and of two entries with one key the first is.
type noteIndex map[notes.Key]notes.Entry

// newNoteIndex indexes the entries of f.
func newNoteIndex(f notes.File) noteIndex {
	idx := noteIndex{}
	for _, e := range f.Entries {
		if k, ok := e.Value.Key(); ok {
			if _, dup := idx[k]; !dup {
				idx[k] = e
			}
		}
	}
	return idx
}

// notesOn are the notes on the values, each note once, in the order of the values. It is never
// nil. A value with no key, or with no note, has none.
func (m *Model) notesOn(values ...notes.Value) []Note {
	out := []Note{}
	var seen []notes.Key
	for _, v := range values {
		k, ok := v.Key()
		if !ok || slices.Contains(seen, k) {
			continue
		}
		seen = append(seen, k)
		if e, ok := m.notes[k]; ok {
			out = append(out, NewNote(e))
		}
	}
	return out
}

// noteValueOf is the value that names a finding for a note, in the form nyx recon notes add stores
// when v has one, or nil when it has none: v is not the value of a finding that has a key.
func noteValueOf(v notes.Value) *NoteValue {
	if v.Kind != notes.Finding {
		return nil
	}
	if _, ok := v.Key(); !ok {
		return nil
	}
	if usual, err := notes.NewValue(v.Kind, v.Text); err == nil {
		v = usual
	}
	return &NoteValue{Kind: v.Kind.String(), Value: v.Text}
}

// ownNotes are the notes on the finding's own note value.
func (m *Model) ownNotes(nv *NoteValue) []Note {
	if nv == nil {
		return []Note{}
	}
	return m.notesOn(notes.Value{Kind: notes.Finding, Text: nv.Value})
}

// itemValue is the value of the item a view is about: its hostname, address or URL.
func itemValue(it Item) (notes.Value, bool) {
	switch it.Type {
	case TypeHostname:
		return notes.Value{Kind: notes.Hostname, Text: it.Host}, true
	case TypeAddress:
		return notes.Value{Kind: notes.IP, Text: it.Addr.String()}, true
	case TypeURL:
		return notes.Value{Kind: notes.URL, Text: it.URL}, true
	}
	return notes.Value{}, false
}

// resolutionValues are the hostnames and addresses among others, the values a resolutions or ips
// row names other than the asset.
func resolutionValues(_ results.Section, _ []results.Cell, others []string) []notes.Value {
	return addressValues(others)
}

// addressValues are the hostnames and addresses among the values an entry names, as values.
func addressValues(names []string) []notes.Value {
	var out []notes.Value
	for _, n := range names {
		if v, ok := notes.Classify(n, ""); ok && (v.Kind == notes.Hostname || v.Kind == notes.IP) {
			out = append(out, v)
		}
	}
	return out
}

// portValue is the IP:port an open-ports row names.
func portValue(sec results.Section, row []results.Cell, _ []string) []notes.Value {
	a, err := netip.ParseAddr(sec.Value(row, "ip"))
	p, perr := strconv.ParseUint(sec.Value(row, "port"), 10, 16)
	if err != nil || perr != nil {
		return nil
	}
	return []notes.Value{{Kind: notes.IPPort, Text: netip.AddrPortFrom(a, uint16(p)).String()}}
}

// urlValue is the URL a web-services or urls row names.
func urlValue(sec results.Section, row []results.Cell, _ []string) []notes.Value {
	if u := sec.Value(row, "url"); u != "" {
		return []notes.Value{{Kind: notes.URL, Text: u}}
	}
	return nil
}

// technologyValue is the technology a technologies row names, by name and version, or by name
// alone when it has no version.
func technologyValue(sec results.Section, row []results.Cell, _ []string) []notes.Value {
	v := results.TechnologyOf(sec.Value(row, "technology"), sec.Value(row, "version"))
	if v.Text == "" {
		return nil
	}
	return []notes.Value{v}
}

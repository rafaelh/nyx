package query

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

func noteModel(entries ...notes.Entry) *Model {
	return &Model{notes: newNoteIndex(notes.File{Entries: entries})}
}

// The index finds a note by the key the viewer compares values by, ignores an entry whose value
// has no key, and keeps the first of two entries with one key.
func TestNoteIndex(t *testing.T) {
	t.Parallel()
	m := noteModel(
		notes.Entry{Value: notes.Value{Kind: notes.Hostname, Text: "WWW.A.com"}, Text: "first"},
		notes.Entry{Value: notes.Value{Kind: notes.Hostname, Text: "www.a.com"}, Text: "second"},
		notes.Entry{Value: notes.Value{Kind: notes.IP, Text: "not-an-ip"}, Text: "no key"},
	)
	if len(m.notes) != 1 {
		t.Fatalf("the index holds %d entries, want 1: %v", len(m.notes), m.notes)
	}
	got := m.notesOn(notes.Value{Kind: notes.Hostname, Text: "www.a.com."})
	if len(got) != 1 || got[0].Text != "first" {
		t.Errorf("notesOn = %v, want the first entry's note", got)
	}
	if got := m.notesOn(notes.Value{Kind: notes.IP, Text: "not-an-ip"}); got == nil || len(got) != 0 {
		t.Errorf("notesOn a value with no key = %#v, want an empty list that is not nil", got)
	}
}

// A note is given once however many of the values name it, in the order of the values, and the
// list is never nil.
func TestNotesOn_OnceAndInOrder(t *testing.T) {
	t.Parallel()
	m := noteModel(
		notes.Entry{Value: notes.Value{Kind: notes.IP, Text: "192.0.2.1"}, Text: "one"},
		notes.Entry{Value: notes.Value{Kind: notes.Hostname, Text: "a.com"}, Text: "two"},
		notes.Entry{Value: notes.Value{Kind: notes.URL, Text: "https://a.com"}, Changed: time.Date(2026, 12, 7, 10, 15, 0, 0, time.UTC), Text: "three"},
	)
	var texts []string
	for _, n := range m.notesOn(
		notes.Value{Kind: notes.Hostname, Text: "A.com"}, notes.Value{Kind: notes.IP, Text: "192.0.2.1"},
		notes.Value{Kind: notes.Hostname, Text: "a.com"}, notes.Value{Kind: notes.URL, Text: "https://a.com"}) {
		texts = append(texts, n.Text)
	}
	if want := []string{"two", "one", "three"}; !slices.Equal(texts, want) {
		t.Errorf("notesOn gave %v, want %v", texts, want)
	}
	if got := m.notesOn(); got == nil || len(got) != 0 {
		t.Errorf("notesOn nothing = %#v, want an empty list that is not nil", got)
	}
	n := m.notesOn(notes.Value{Kind: notes.URL, Text: "https://a.com"})[0]
	if n.Changed == nil || *n.Changed != "2026-12-07T10:15:00Z" {
		t.Errorf("the note's changed = %v, want 2026-12-07T10:15:00Z", n.Changed)
	}
}

// A finding's note value is null when it has no value, when the value is not a finding's, or
// when its asset has no key; otherwise it is the finding's value in the form notes add takes.
func TestNoteValueOf(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		v    notes.Value
		want *NoteValue
	}{
		{"no value", notes.Value{}, nil},
		{"a value that is not a finding's", notes.Value{Kind: notes.IP, Text: "192.0.2.1"}, nil},
		{"a finding with no asset", notes.Value{Kind: notes.Finding, Text: "ports"}, nil},
		{"a finding of an unknown category", notes.Value{Kind: notes.Finding, Text: "gadget a.com"}, nil},
		{"a finding whose asset is not of its category", notes.Value{Kind: notes.Finding, Text: "ports a.com"}, nil},
		{"a ports finding", notes.Value{Kind: notes.Finding, Text: "ports 192.0.2.1:23"}, &NoteValue{Kind: "finding", Value: "ports 192.0.2.1:23"}},
	} {
		got := noteValueOf(c.v)
		if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%s: noteValueOf = %v, want %v", c.name, got, c.want)
		}
	}
}

// A finding with no note value has no notes, even where a note exists on some other value.
func TestOwnNotes_NoValueNoNotes(t *testing.T) {
	t.Parallel()
	m := noteModel(notes.Entry{Value: notes.Value{Kind: notes.Finding, Text: "ports 192.0.2.1:23"}, Text: "x"})
	if got := m.ownNotes(nil); got == nil || len(got) != 0 {
		t.Errorf("ownNotes(nil) = %#v, want an empty list that is not nil", got)
	}
	got := m.ownNotes(&NoteValue{Kind: "finding", Value: "PORTS 192.0.2.1:23"})
	if len(got) != 1 || got[0].Text != "x" {
		t.Errorf("ownNotes = %v, want the note on the finding", got)
	}
}

// The asset's own value is its hostname, its address or its URL; a URL item's host is not its own
// value, and an item of another type has none.
func TestItemValue(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		raw  string
		want notes.Value
		ok   bool
	}{
		{"WWW.A.com", notes.Value{Kind: notes.Hostname, Text: "www.a.com"}, true},
		{"2001:DB8::1", notes.Value{Kind: notes.IP, Text: "2001:db8::1"}, true},
		{"https://www.a.com/x", notes.Value{Kind: notes.URL, Text: "https://www.a.com/x"}, true},
		{"198.51.100.0/24", notes.Value{}, false},
	} {
		it, err := ParseItem(c.raw)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := itemValue(it)
		if ok != c.ok || got != c.want {
			t.Errorf("itemValue(%q) = %v, %v; want %v, %v", c.raw, got, ok, c.want, c.ok)
		}
	}
}

// The values of an entry: only hostnames and addresses of those it names, an IP:port from an
// open port row (an IPv6 address bracketed), a URL, and a technology by name and version or by
// name alone.
func TestOwnValues(t *testing.T) {
	t.Parallel()
	got := addressValues([]string{"www.a.com", "192.0.2.1", "AS64500", "198.51.100.0/24", "https://a.com"})
	want := []notes.Value{{Kind: notes.Hostname, Text: "www.a.com"}, {Kind: notes.IP, Text: "192.0.2.1"}}
	if !slices.Equal(got, want) {
		t.Errorf("addressValues = %v, want %v", got, want)
	}

	row := func(file string, header []string, cells ...string) (results.Section, []results.Cell) {
		sec := results.NewCSV(file, header, cells)
		return sec, sec.Rows[0]
	}
	sec, r := row("open-ports.csv", []string{"ip", "port"}, "2001:db8::1", "443")
	if got := portValue(sec, r, nil); !slices.Equal(got, []notes.Value{{Kind: notes.IPPort, Text: "[2001:db8::1]:443"}}) {
		t.Errorf("portValue = %v, want the bracketed IPv6 address and port", got)
	}
	sec, r = row("open-ports.csv", []string{"ip", "port"}, "192.0.2.1", "")
	if got := portValue(sec, r, nil); got != nil {
		t.Errorf("portValue with no port = %v, want none", got)
	}
	sec, r = row("web-services.csv", []string{"url"}, "")
	if got := urlValue(sec, r, nil); got != nil {
		t.Errorf("urlValue with no url = %v, want none", got)
	}
	sec, r = row("technologies.csv", []string{"technology", "version"}, "Nginx", "")
	if got := technologyValue(sec, r, nil); !slices.Equal(got, []notes.Value{{Kind: notes.Technology, Text: "Nginx"}}) {
		t.Errorf("technologyValue without a version = %v", got)
	}
	sec, r = row("technologies.csv", []string{"technology", "version"}, "Nginx", "1.25.3")
	if got := technologyValue(sec, r, nil); !slices.Equal(got, []notes.Value{{Kind: notes.Technology, Text: "Nginx:1.25.3"}}) {
		t.Errorf("technologyValue with a version = %v", got)
	}
	sec, r = row("technologies.csv", []string{"technology", "version"}, "", "1.0")
	if got := technologyValue(sec, r, nil); got != nil {
		t.Errorf("technologyValue with no name = %v, want none", got)
	}
}

// A finding whose row names no asset that has a key has no note value, so it has no notes and
// the note value is null in JSON; one whose row names its asset has the value that names it.
func TestResolve_NoteValue(t *testing.T) {
	t.Parallel()
	header := []string{"severity", "ip", "port", "banner", "hostnames", "confirmed"}
	m := noteModel(notes.Entry{Value: notes.Value{Kind: notes.Finding, Text: "ports 192.0.2.1:23"}, Text: "x"})
	for _, c := range []struct {
		name string
		ip   string
		port string
		want *NoteValue
	}{
		{"no address", "", "", nil},
		{"no port", "192.0.2.1", "", nil},
		{"an address and port", "192.0.2.1", "23", &NoteValue{Kind: "finding", Value: "ports 192.0.2.1:23"}},
	} {
		sec := results.NewCSV("risk-ports.csv", header, []string{"medium", c.ip, c.port, "", "", "yes"})
		fr := resolve(sec, sec.Rows[0], nil)
		if (fr.NoteValue == nil) != (c.want == nil) || c.want != nil && *fr.NoteValue != *c.want {
			t.Errorf("%s: NoteValue = %v, want %v", c.name, fr.NoteValue, c.want)
		}
		if fr.Notes == nil {
			t.Errorf("%s: Notes is nil, want a list", c.name)
		}
		if got := m.ownNotes(fr.NoteValue); (len(got) == 1) != (c.want != nil) {
			t.Errorf("%s: %d notes, want one only with a note value", c.name, len(got))
		}
		b, err := json.Marshal(fr.Finding)
		if err != nil {
			t.Fatal(err)
		}
		if c.want == nil && !strings.Contains(string(b), `"note_value":null,"notes":[]`) {
			t.Errorf("%s: JSON = %s, want note_value null and an empty notes list", c.name, b)
		}
	}
}

// A finding's note value is in the form notes add stores: a takeover's asset in lower case.
func TestNoteValueOf_UsualForm(t *testing.T) {
	t.Parallel()
	got := noteValueOf(notes.Value{Kind: notes.Finding, Text: "takeover WWW.A.com"})
	if want := (NoteValue{Kind: "finding", Value: "takeover www.a.com"}); got == nil || *got != want {
		t.Errorf("noteValueOf = %v, want %v", got, want)
	}
}

package notes_test

import (
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// Ordered lists the notes and the entries of unknown kind as the Notes tab does: most recently
// changed first, those with no time last, and those changed at the same moment in the order they
// are listed, the notes then the entries of unknown kind. Each carries what the tab shows of it.
func TestOrdered(t *testing.T) {
	t.Parallel()
	aedt := time.FixedZone("", 11*3600)
	at := func(day, hour int, loc *time.Location) time.Time { return time.Date(2026, 12, day, hour, 0, 0, 0, loc) }
	f := notes.File{
		Entries: []notes.Entry{
			{Value: host("a.example.com"), Changed: at(1, 10, aedt), Text: "a"},
			{Value: host("b.example.com"), Text: "b"},
			{Value: host("c.example.com"), Changed: at(5, 9, aedt), Text: "c\n\nmore"},
			// The same moment as c, written in another zone.
			{Value: host("d.example.com"), Changed: at(4, 22, time.UTC), Text: "d"},
			{Value: ipValue("203.0.113.7"), Text: "e"},
		},
		Unknown: []notes.Unknown{
			{Heading: "finding quantum www.example.com"},
			{Heading: "widget thing-1", Changed: at(3, 0, aedt)},
			// The same moment as a.
			{Heading: "gadget g-2", Changed: at(1, 10, aedt)},
		},
	}
	want := []notes.Listed{
		{Value: host("c.example.com"), Changed: at(5, 9, aedt), Text: "c\n\nmore"},
		{Value: host("d.example.com"), Changed: at(4, 22, time.UTC), Text: "d"},
		{Unknown: true, Heading: "widget thing-1", Changed: at(3, 0, aedt)},
		{Value: host("a.example.com"), Changed: at(1, 10, aedt), Text: "a"},
		{Unknown: true, Heading: "gadget g-2", Changed: at(1, 10, aedt)},
		{Value: host("b.example.com"), Text: "b"},
		{Value: ipValue("203.0.113.7"), Text: "e"},
		{Unknown: true, Heading: "finding quantum www.example.com"},
	}
	got := f.Ordered()
	if len(got) != len(want) {
		t.Fatalf("Ordered gave %d entries, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.Unknown != w.Unknown || g.Value != w.Value || g.Heading != w.Heading || g.Text != w.Text || !g.Changed.Equal(w.Changed) {
			t.Errorf("Ordered entry %d = %+v, want %+v", i, g, w)
		}
	}
}

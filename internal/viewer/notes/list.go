package notes

import (
	"slices"
	"time"
)

// Listed is one entry of notes.md as the Notes tab lists it: a note, or an entry of a kind this
// nyx doesn't know.
type Listed struct {
	// Unknown is true for an entry of a kind this nyx doesn't know, or a finding of a category it
	// doesn't know.
	Unknown bool
	// Value is the note's value, and zero for an unknown entry.
	Value Value
	// Heading is an unknown entry's heading after "## ", and "" for a note.
	Heading string
	// Changed is when the entry was last changed, and zero when it has no time.
	Changed time.Time
	// Text is the note's text, and "" for an unknown entry.
	Text string
}

// Ordered is f's notes and unknown entries in the Notes tab's order: most recently changed
// first, those with no time last, and those changed at the same moment in the order they are
// listed, the notes then the unknown entries.
func (f File) Ordered() []Listed {
	out := make([]Listed, 0, len(f.Entries)+len(f.Unknown))
	for _, e := range f.Entries {
		out = append(out, Listed{Value: e.Value, Changed: e.Changed, Text: e.Text})
	}
	for _, u := range f.Unknown {
		out = append(out, Listed{Unknown: true, Heading: u.Heading, Changed: u.Changed})
	}
	slices.SortStableFunc(out, func(a, b Listed) int {
		if a.Changed.IsZero() != b.Changed.IsZero() {
			if a.Changed.IsZero() {
				return 1
			}
			return -1
		}
		return b.Changed.Compare(a.Changed)
	})
	return out
}

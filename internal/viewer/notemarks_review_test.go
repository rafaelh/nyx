package viewer

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// A save marks another tab to be laid out again without forgetting its width, so that a filter
// set after the save, which hides that tab's selection, still moves the selection to the
// nearest line shown, the one below on a tie, not to the file's heading.
func TestNoteMarks_AFilterAfterASaveKeepsAnotherTabsSelection(t *testing.T) {
	t.Parallel()
	const host = "zed.example.com"
	d := nbDiskOf()
	res := build(tabs{"Scope": {nrwKeep("zed-a.example.com", "zed-b.example.com", "drop.example.com", "zed-c.example.com", "zed-d.example.com")}, "Hosts": {results.NewTXT("subdomains.txt", host)}})
	h := open(t, res, atSize(120, 30), nbSaving(d))
	h.toTab("Scope")
	grpSelect(t, h, "drop.example.com")
	h.toTab("Hosts")
	nbSelect(t, h, host)
	nbStart(t, h, "hostname "+host)
	h.typeText("note")
	nbDrive(h, h.press("ctrl+s"))
	if got := d.last(t); got.Value != (notes.Value{Kind: notes.Hostname, Text: host}) {
		t.Fatalf("the save was of %+v", got.Value)
	}
	nrwFilter(h, "zed")
	h.toTab("Scope")
	if got, want := grpSel(h), "zed-c.example.com"; !strings.HasPrefix(got, want) {
		t.Errorf("after a save then a filter, Scope's selection is %q, want the nearest line shown, %q:\n%s", got, want, h.bodyText())
	}
}

// A technology with no name offers nothing of its own, so that its line offers the row's values
// as other detail lines do; one with a name offers itself.
func TestNoteMarks_ATechnologyWithNoNameOffersTheRows(t *testing.T) {
	t.Parallel()
	p := technologyPart([]results.Technology{
		{Version: "1.0", Categories: []string{"Web servers"}},
		{Name: "nginx", Version: "1.18.0"},
	})
	if len(p.items) != 2 {
		t.Fatalf("the part has %d items, want 2", len(p.items))
	}
	if p.items[0].offers != nil {
		t.Errorf("a technology with no name offers %+v, want nothing of its own", p.items[0].offers)
	}
	if got := p.items[1].offers; len(got) != 1 || got[0].Text == "" {
		t.Errorf("a technology with a name offers %+v, want itself", got)
	}
}

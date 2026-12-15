package viewer

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// ackPorts is risk-ports.csv with three current rows, and a note that acknowledges the finding of
// the second and one that only notes the third.
func ackPorts() results.Results {
	res := build(tabs{"Findings": {results.NewCSV("risk-ports.csv", dated("severity", "ip", "port", "detail"),
		current("high", "192.0.2.1", "22", "p1"),
		current("high", "192.0.2.2", "23", "p2"),
		current("low", "192.0.2.3", "80", "p3"))}})
	return nmNoted(res,
		nmNote(notes.Finding, "ports 192.0.2.2:23", "Status: In-Progress\n\nFirewall change under way"),
		nmNote(notes.Finding, "ports 192.0.2.3:80", "Just a note"))
}

// The viewer leaves out the rows whose finding a note acknowledges, counts them in the heading and
// the status line, and a shows them and hides them again.
func TestAcked_HiddenByDefaultAndAShowsThem(t *testing.T) {
	t.Parallel()
	h := open(t, ackPorts(), atSize(100, 30))
	h.toTab("Findings")
	fltShows(t, h, "at open", []string{"p1", "p3"}, []string{"p2"})
	if got := curHeading(h, "risk-ports.csv"); !strings.HasSuffix(got, "2 of 3 rows") {
		t.Errorf("heading = %q, want it to count 2 of 3 rows", got)
	}
	if got := h.notice(); !strings.Contains(got, "1 acknowledged finding hidden") {
		t.Errorf("status line = %q, want it to say one acknowledged finding is hidden", got)
	}
	if l0, _ := h.footer(); !strings.Contains(l0, "a Acknowledged") {
		t.Errorf("footer = %q, want it to offer a for the acknowledged findings", l0)
	}

	h.press("a")
	fltShows(t, h, "after a", []string{"p1", "p2", "p3"}, nil)
	if l0, _ := h.footer(); !strings.Contains(l0, "a Hide acknowledged") {
		t.Errorf("footer after a = %q, want it to offer a to hide them", l0)
	}
	if got := curHeading(h, "risk-ports.csv"); !strings.HasSuffix(got, "3 rows") || strings.Contains(got, " of ") {
		t.Errorf("heading after a = %q, want its plain count", got)
	}
	if got := h.notice(); strings.Contains(got, "acknowledged") {
		t.Errorf("status line after a = %q, want nothing said of acknowledged findings", got)
	}
	h.press("a")
	fltShows(t, h, "after a twice", []string{"p1", "p3"}, []string{"p2"})
}

// With no note that acknowledges a finding, the viewer shows every row and a offers nothing.
func TestAcked_NoAcknowledgementHidesNothing(t *testing.T) {
	t.Parallel()
	res := ackPorts()
	res.Notes.Entries = res.Notes.Entries[1:]
	h := open(t, res, atSize(100, 30))
	h.toTab("Findings")
	screentest.MustHave(t, h.bodyText(), "p1", "p2", "p3")
	if l0, l1 := h.footer(); strings.Contains(l0+l1, "cknowledged") {
		t.Errorf("footer = %q / %q, want no acknowledged hint", l0, l1)
	}
}

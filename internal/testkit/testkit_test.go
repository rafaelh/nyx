package testkit

import (
	"reflect"
	"strings"
	"testing"
)

func TestDisplayControlsMatchesWhatSanitizeStrips(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"\x07", "\x7f", "\u0085", "\u009b", "\u202e", "\u2066", "\u200e", "\u200f", "\u061c", "a\x9bb"} {
		if got := displayControls(s); len(got) != 1 {
			t.Errorf("displayControls(%q) = %q, want one problem", s, got)
		}
	}
	if got := displayControls("plain text\nwith a newline, \u00e9 and \ufffd"); got != nil {
		t.Errorf("displayControls on clean text = %q, want none", got)
	}
}

func TestObsBuildsAttributes(t *testing.T) {
	t.Parallel()
	o := Obs("finding", "k", "category", "exposed", "severity", "high")
	want := map[string]any{"category": "exposed", "severity": "high"}
	if o.Kind != "finding" || o.Key != "k" || !reflect.DeepEqual(o.Attrs, want) {
		t.Errorf("Obs = %+v, want kind finding, key k, attrs %v", o, want)
	}
}

func TestObsPanicsOnAValueWithoutAName(t *testing.T) {
	t.Parallel()
	defer func() {
		r, _ := recover().(string)
		if !strings.Contains(r, "name/value pairs") {
			t.Errorf("recover() = %q, want a panic about name/value pairs", r)
		}
	}()
	Obs("finding", "k", "category", "exposed", "severity") //nolint:staticcheck // the odd count is what this test checks
}

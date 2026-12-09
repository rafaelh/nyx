package level_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/level"
)

// Rank puts high, medium and low first in that order, in any case, then any other value.
func TestRank(t *testing.T) {
	t.Parallel()
	for v, want := range map[string]int{
		"high": 0, "High": 0, "MEDIUM": 1, "Low": 2,
		"": level.Other, "critical": level.Other, "info": level.Other, "very high": level.Other,
	} {
		if got := level.Rank(v); got != want {
			t.Errorf("Rank(%q) = %d, want %d", v, got, want)
		}
	}
}

// Of lower-cases a level and refuses anything else.
func TestOf(t *testing.T) {
	t.Parallel()
	for v, want := range map[string]string{"HIGH": "high", "Medium": "medium", "low": "low", "other": "", "": ""} {
		got, ok := level.Of(v)
		if got != want || ok != (want != "") {
			t.Errorf("Of(%q) = %q, %t, want %q, %t", v, got, ok, want, want != "")
		}
	}
}

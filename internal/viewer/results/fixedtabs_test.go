package results

import (
	"slices"
	"testing"
)

func TestFixedTabs_AreTheTabsThatAreAlwaysShown(t *testing.T) {
	t.Parallel()
	want := []string{"Scope", "Hosts", "Web", "Services", "Third parties", "Findings", "Changes"}
	if got := FixedTabs(); !slices.Equal(got, want) {
		t.Errorf("FixedTabs() = %q, want %q", got, want)
	}
	if got := TabNames(); !slices.Equal(got, append(want, "Other")) {
		t.Errorf("TabNames() = %q, want the fixed tabs and Other", got)
	}
}

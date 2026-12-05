package threatdatatest

import "testing"

func TestPageDate(t *testing.T) {
	t.Parallel()
	if got, want := pageDate("2026-11-03"), "November 3, 2026"; got != want {
		t.Fatalf("pageDate = %q, want %q", got, want)
	}
}

// A malformed fixture date fails loudly rather than becoming "January 1, 1".
func TestPageDatePanicsOnBadDate(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Fatal("pageDate accepted a date that is not YYYY-MM-DD")
		}
	}()
	pageDate("2026-11-3")
}

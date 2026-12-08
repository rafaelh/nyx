package results

import (
	"slices"
	"testing"
)

// A row passes the filter when its cells hold the query or the predicate holds for it, so a row
// passes on the predicate alone; current-only still hides a row no longer current, and with no
// predicate only the cells count.
func TestArrange_WithAPredicate(t *testing.T) {
	t.Parallel()
	sec := NewCSV("other.csv", []string{"host", "current"},
		[]string{"www.example.com", "true"},
		[]string{"api.example.com", "true"},
		[]string{"old.example.com", "false"},
		[]string{"mail.example.com", "true"},
	)
	noted := []int{1, 2} // the rows a note's text matches
	match := func(_, ri int) bool { return slices.Contains(noted, ri) }
	order := Order(sec, -1, false)

	a := Arrange(sec, order, "mail", false, match)
	checkArranged(t, "a query that one row holds and a predicate that holds for two others", a, []int{1, 2, 3})

	a = Arrange(sec, order, "zzz", false, match)
	checkArranged(t, "a query no row holds and a predicate", a, []int{1, 2})

	a = Arrange(sec, order, "zzz", true, match)
	checkArranged(t, "a predicate that holds for a row no longer current, with current-only", a, []int{1})

	a = Arrange(sec, order, "zzz", false, nil)
	checkArranged(t, "a query no row holds and no predicate", a, []int{})
}

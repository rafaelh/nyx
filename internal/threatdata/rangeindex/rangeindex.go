// Package rangeindex finds the address ranges that may contain an address without scanning
// them all. Spamhaus's DROP lists and ipapi.is's network list share it.
package rangeindex

import (
	"iter"
	"net/netip"
	"slices"
)

// Index orders ranges by first address and tracks, through each position, the greatest last
// address so far. A lookup binary-searches by first address and scans backwards until no
// earlier range can reach the address.
type Index struct {
	order  []int        // range positions, ordered by first address
	starts []netip.Addr // starts[k] is the first address of range order[k]
	maxEnd []netip.Addr // maxEnd[k] is the greatest last address of the ranges order[:k+1]
}

// New indexes n ranges. bounds gives the first and last address of the range at each position.
func New(n int, bounds func(i int) (start, end netip.Addr)) *Index {
	starts, ends := make([]netip.Addr, n), make([]netip.Addr, n)
	ix := &Index{order: make([]int, n), starts: make([]netip.Addr, n), maxEnd: make([]netip.Addr, n)}
	for i := range n {
		ix.order[i] = i
		starts[i], ends[i] = bounds(i)
	}
	slices.SortFunc(ix.order, func(x, y int) int { return starts[x].Compare(starts[y]) })
	for k, i := range ix.order {
		ix.starts[k] = starts[i]
		ix.maxEnd[k] = ends[i]
		if k > 0 && ix.maxEnd[k-1].Compare(ix.maxEnd[k]) > 0 {
			ix.maxEnd[k] = ix.maxEnd[k-1]
		}
	}
	return ix
}

// Len is the number of ranges indexed.
func (ix *Index) Len() int { return len(ix.order) }

// Candidates yields the position of every range that starts at or before a and might still
// reach it, in no particular order. It includes every range containing a but may include
// others, and compares addresses as netip.Addr.Compare does, so the caller checks containment
// and address family itself.
func (ix *Index) Candidates(a netip.Addr) iter.Seq[int] {
	return func(yield func(int) bool) {
		k, _ := slices.BinarySearchFunc(ix.starts, a, func(s, a netip.Addr) int {
			if s.Compare(a) <= 0 {
				return -1
			}
			return 1
		})
		for k--; k >= 0 && ix.maxEnd[k].Compare(a) >= 0; k-- {
			if !yield(ix.order[k]) {
				return
			}
		}
	}
}

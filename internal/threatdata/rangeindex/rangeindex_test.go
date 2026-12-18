package rangeindex_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/threatdata/rangeindex"
)

// Candidates includes every range containing the address, even one behind a later, shorter
// range, never a range starting after it, and stops scanning once no earlier range can reach it.
func TestCandidates(t *testing.T) {
	t.Parallel()
	type r struct{ start, end string }
	ranges := []r{
		{"10.0.0.0", "10.255.255.255"}, // 0: wide, reaches past 1 and 2
		{"10.1.0.0", "10.1.0.255"},     // 1
		{"10.2.0.0", "10.2.0.255"},     // 2
		{"192.0.2.0", "192.0.2.255"},   // 3: starts after the 10.x ranges
		{"2001:db8::", "2001:db8::ff"}, // 4: IPv6
		{"10.2.0.0", "10.2.0.0"},       // 5: same start as 2
	}
	bounds := func(i int) (netip.Addr, netip.Addr) {
		return netip.MustParseAddr(ranges[i].start), netip.MustParseAddr(ranges[i].end)
	}
	ix := rangeindex.New(len(ranges), bounds)
	if ix.Len() != len(ranges) {
		t.Fatalf("Len() = %d; want %d", ix.Len(), len(ranges))
	}
	for _, c := range []struct {
		addr       string
		containing []int
		scanned    int // candidates yielded, showing where the scan stopped
	}{
		{"9.255.255.255", nil, 0},
		{"10.2.0.1", []int{0, 2}, 4},
		{"10.2.0.0", []int{0, 2, 5}, 4},
		{"10.1.0.7", []int{0, 1}, 2},
		{"11.0.0.0", nil, 0},
		{"192.0.2.9", []int{3}, 1},
		{"2001:db8::1", []int{4}, 1},
	} {
		a := netip.MustParseAddr(c.addr)
		var got []int
		scanned := 0
		for i := range ix.Candidates(a) {
			scanned++
			start, end := bounds(i)
			if start.Compare(a) > 0 {
				t.Errorf("Candidates(%s) yielded %d, which starts after it", c.addr, i)
			}
			if a.Compare(end) <= 0 {
				got = append(got, i)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, c.containing) || scanned != c.scanned {
			t.Errorf("Candidates(%s) = %v containing of %d; want %v of %d", c.addr, got, scanned, c.containing, c.scanned)
		}
	}
}

// An empty index has no candidates, and a consumer that stops early stops the scan.
func TestCandidates_EmptyAndEarlyStop(t *testing.T) {
	t.Parallel()
	a := netip.MustParseAddr("10.0.0.1")
	for range rangeindex.New(0, nil).Candidates(a) {
		t.Fatal("an empty index yielded a candidate")
	}
	all := netip.MustParseAddr("0.0.0.0")
	last := netip.MustParseAddr("255.255.255.255")
	ix := rangeindex.New(3, func(int) (netip.Addr, netip.Addr) { return all, last })
	n := 0
	for range ix.Candidates(a) {
		n++
		break
	}
	if n != 1 {
		t.Errorf("yielded %d candidates before the break; want 1", n)
	}
}

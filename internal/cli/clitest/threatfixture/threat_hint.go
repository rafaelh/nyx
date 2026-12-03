package threatfixture

import (
	"slices"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/threatdata/spamhaus"
	tdt "github.com/rafaelh/nyx/internal/threatdata/threatdatatest"
)

// Staleness tests fix old built-ins against the harness clock and check both human hints and
// JSON notices after 30 days.

// Fixed old list dates let hints identify each source's oldest active data.
const (
	StaleIpapiNets = "2026-09-14"
	StaleIpapiASNs = "2026-09-10"
)

// StaleDrop is Spamhaus's three lists dated 2026-09-20, 2026-09-12 (23:30 UTC) and 2026-09-25.
func StaleDrop(tb testing.TB, nets []spamhaus.NetworkEntry, asns []spamhaus.ASNEntry) *spamhaus.Lists {
	tb.Helper()
	return tdt.DropListsOn(tb, time.Date(2026, 9, 20, 10, 0, 0, 0, time.UTC), time.Date(2026, 9, 12, 23, 30, 0, 0, time.UTC),
		time.Date(2026, 9, 25, 0, 0, 0, 0, time.UTC), nets, asns)
}

// The hints the old built-in copies give, and the warnings they are under --json.
const (
	StaleSpamhausHint = "hint: Spamhaus DROP data is from 2026-09-12; run nyx setup --update-threat-data"
	StaleIpapiHint    = "hint: ipapi.is abuse data is from 2026-09-10; run nyx setup --update-threat-data"
)

// WithStaleData gives the harness the old built-in copies.
func WithStaleData(h *clitest.Harness) {
	h.Abusive = tdt.AbSnapshotOn(StaleIpapiNets, StaleIpapiASNs, nil, nil)
	h.Drop = StaleDrop(h.T, nil, nil)
}

// SameSet reports whether got holds exactly the lines of want, in any order.
func SameSet(got, want []string) bool {
	got, want = slices.Clone(got), slices.Clone(want)
	slices.Sort(got)
	slices.Sort(want)
	return slices.Equal(got, want)
}

package run

import (
	"testing"

	"github.com/rafaelh/nyx/internal/recon/store"
)

// A current legacy mention is not shown while a record of the public kind, current or not, holds
// its URL, as the totals and code-mentions.csv leave it out, so a baseline row for it is gone.
func TestDiff_LegacyMentionYieldsToANonCurrentPublicRecord(t *testing.T) {
	t.Parallel()
	changes, shown := codeMentionChanges(t, map[string][]store.Record{
		"code_mention":        {cmCurrent("code_mention")},
		"public_code_mention": {cmNotCurrent("public_code_mention")},
	})
	if !changes["gone code mention "+cmKey] || len(changes) != 1 {
		t.Errorf("changes = %v, want only gone", changes)
	}
	for _, r := range shown {
		if r.Key == cmKey {
			t.Errorf("the next baseline holds %+v", r)
		}
	}
}

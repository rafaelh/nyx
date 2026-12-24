package risk

import (
	"context"
	"maps"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

type firebaseFake struct{ resp egress.ThirdPartyResponse }

func (f firebaseFake) Do(context.Context, egress.ThirdPartyRequest) (egress.ThirdPartyResponse, error) {
	return f.resp, nil
}

// The limit on databases is held across the passes of a run, not only within one listing.
func TestFirebaseBudget(t *testing.T) {
	t.Parallel()
	b, ok := run.Procedure(NewFirebase()).(run.Budgeted)
	if !ok || b.Budget(config.Settings{}) != 200 {
		t.Errorf("firebase is budgeted %v, want 200 databases a run", ok)
	}
}

// An empty database is one whose whole answer is null, white space aside. A client error is final
// only when its error text says the database is turned off.
func TestFirebaseAnswerEdges(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		status    int
		body      string
		truncated bool
		failed    bool
		readable  bool
		empty     bool
	}{
		"null with white space":       {status: 200, body: " null\n", readable: true, empty: true},
		"a cut answer is not empty":   {status: 200, body: "null", truncated: true, readable: true},
		"turned off, in upper case":   {status: 402, body: `{"error":"Database DISABLED"}`},
		"turned off, but not as JSON": {status: 400, body: "disabled", failed: true},
		"turned off, but not an error text": {status: 400, body: `{"error":"Invalid","note":"disabled"}`,
			failed: true},
		"a server error that says disabled": {status: 503, body: `{"error":"disabled"}`, failed: true},
		"a redirect":                        {status: 307, failed: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := firebaseFake{egress.ThirdPartyResponse{Status: tc.status, Body: []byte(tc.body), Truncated: tc.truncated}}
			obs, err := NewFirebase().Run(t.Context(), run.Job{Key: "a.firebaseio.com", Input: "a.firebaseio.com"},
				egress.Clients{ThirdParty: fake})
			if (err != nil) != tc.failed {
				t.Fatalf("error = %v, want failed %v", err, tc.failed)
			}
			if tc.failed {
				return
			}
			want := kinds.FirebaseDatabaseAttrs{Status: tc.status, Readable: tc.readable, Empty: tc.empty}
			got := kinds.FirebaseDatabase.Obs("a.firebaseio.com", want)
			if len(obs) != 1 || !maps.Equal(obs[0].Attrs, got.Attrs) {
				t.Errorf("observations = %v, want %s", obs, got.Attrs)
			}
		})
	}
}

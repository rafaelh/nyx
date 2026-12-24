package risk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/scope"
)

const (
	// maxFirebaseDatabases is the most databases one run asks about.
	maxFirebaseDatabases = 200
	// maxFirebaseBody is how much of a database's answer is read.
	maxFirebaseBody = 4 << 10
)

// Firebase asks each Firebase Realtime Database that a fetched page or script names whether
// anyone can read it. The request goes to Google, not the target, so it runs in passive runs for
// databases already known.
type Firebase struct{}

// NewFirebase returns the firebase procedure.
func NewFirebase() *Firebase { return &Firebase{} }

func (*Firebase) Name() string         { return "firebase" }
func (*Firebase) Contact() run.Contact { return run.ThirdParty }
func (*Firebase) Sources() []string {
	return []string{"*.firebaseio.com", "*.firebasedatabase.app"}
}

func (*Firebase) Describe() run.Description {
	return run.Description{Does: "Firebase Realtime Databases that pages and scripts name, asked anonymously whether anyone can read them"}
}
func (*Firebase) Configured(run.Env) (bool, string) { return true, "" }

// Budget is the limit on databases, which holds over the passes of a run: later pages can name
// more. The next run goes on with those left.
func (*Firebase) Budget(config.Settings) int { return maxFirebaseDatabases }

// Jobs is one job per database host, in name order. A database whose own host is in scope or
// excluded gets none, because the third-party client refuses it.
func (*Firebase) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return func(yield func(run.Job, error) bool) {
		named := map[string]bool{}
		for _, rec := range v.Records(kinds.FirebaseRef) {
			if v.Visibility().Shown(kinds.FirebaseRef, rec) {
				named[kinds.FirebaseRef.Attrs(rec).Database] = true
			}
		}
		var hosts []string
		for _, host := range slices.Sorted(maps.Keys(named)) {
			if c := v.Scope().ClassifyHost(host).Class; c == scope.InScope || c == scope.Excluded {
				v.Warn("firebase: %s was skipped: its host is in scope or excluded, so it is not contacted as a third-party service", host)
				continue
			}
			hosts = append(hosts, host)
		}
		if len(hosts) > maxFirebaseDatabases {
			v.Warn("firebase: more than %d databases are named: one run checks at most %d, and later runs the rest", maxFirebaseDatabases, maxFirebaseDatabases)
		}
		for _, host := range hosts {
			if !yield(run.Job{Key: host, Input: host}, nil) {
				return
			}
		}
	}
}

// Run asks one database for its top-level keys. Only what the answer says about access is kept,
// never the answer.
func (*Firebase) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	host := c.Input.(string)
	resp, err := e.ThirdParty.Do(ctx, egress.ThirdPartyRequest{
		Method: "GET", URL: "https://" + host + "/.json?shallow=true", MaxBody: maxFirebaseBody,
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.Key, err)
	}
	attrs := kinds.FirebaseDatabaseAttrs{Status: resp.Status}
	switch {
	case resp.Status == 200:
		attrs.Readable = true
		attrs.Empty = !resp.Truncated && string(bytes.TrimSpace(resp.Body)) == "null"
	case resp.Status == 401 || resp.Status == 403 || resp.Status == 404 || resp.Status == 423:
	case resp.Status >= 400 && resp.Status < 500 && firebaseDisabled(resp.Body):
	default:
		return nil, fmt.Errorf("%s: HTTP %d", c.Key, resp.Status)
	}
	return []run.Observation{kinds.FirebaseDatabase.Obs(host, attrs)}, nil
}

// firebaseDisabled reports whether an error answer says the database is disabled or deactivated.
func firebaseDisabled(body []byte) bool {
	var answer struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return false
	}
	text := strings.ToLower(answer.Error)
	return strings.Contains(text, "disabled") || strings.Contains(text, "deactivated")
}

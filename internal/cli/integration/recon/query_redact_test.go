package recon_test

import (
	"context"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// The API key the redaction tests configure after the run that recorded it.
const listQSecret = "tok_Zq81xYw3"

// listQEscapedTitle is a page title with terminal escapes, and listQCleanTitle what is left of it
// once cleaned, as export cleans it.
const (
	listQEscapedTitle = "\x1b[31mred\x1b[0m title\x1b]0;owned\x07 \u202eevil\x00"
	listQCleanTitle   = "red title evil"
)

// newListQLeakyWorld records the engagement a.com with a run that had no key configured, so the
// store kept listQSecret: in a job key, in an organisation input, in a web service's URL (its record
// key) and title, in a finding on that URL, and in an exclusion's reason. Another web service has a
// title with terminal escapes. Then the key is configured.
func newListQLeakyWorld(t *testing.T) *clitest.Harness {
	t.Helper()
	leakyURL := "https://www.a.com/?k=" + listQSecret
	leaky := &testkit.Procedure{ProcedureName: "leaky", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return []run.Job{{Key: "page?k=" + listQSecret}} },
		RunFn: func(context.Context, run.Job, egress.Clients) ([]run.Observation, error) {
			return []run.Observation{
				testkit.Obs("hostname", "www.a.com"),
				testkit.Obs("web_service", leakyURL, "url", leakyURL, "host", "www.a.com", "title", "key "+listQSecret),
				testkit.Obs("web_posture", leakyURL, "host", "www.a.com", "hsts", false),
				testkit.Obs("web_service", "https://www.a.com", "url", "https://www.a.com", "host", "www.a.com", "title", listQEscapedTitle),
				testkit.Obs("excluded", "192.0.2.9", "reason", "refused "+listQSecret),
			}, nil
		}}
	h := clitest.New(t, leaky)
	if code := h.Recon("a.com", "--org", "Acme "+listQSecret, "-x", "192.0.2.0/24"); code != 0 {
		t.Fatalf("run exit %d: %s", code, h.Stderr.String())
	}
	db := h.OpenDB("a.com")
	for what, q := range map[string]string{
		"a job key":              "SELECT key FROM jobs WHERE procedure='leaky'",
		"an input":               "SELECT value FROM inputs",
		"a stored attribute":     "SELECT attrs FROM observations",
		"a record key":           "SELECT key FROM records",
		"a finding on the URL":   "SELECT key FROM records WHERE kind='finding' AND current=1",
		"an exclusion's reasons": "SELECT attrs FROM observations WHERE kind='excluded'",
	} {
		if !strings.Contains(strings.Join(clitest.QueryStrings(t, db, q), "\n"), listQSecret) {
			t.Fatalf("precondition: the key is not in %s", what)
		}
	}
	for _, f := range []string{"web-services.csv", "risk-web-posture.csv"} {
		if !strings.Contains(h.ReadOut("a.com", f), listQSecret) {
			t.Fatalf("precondition: %s does not hold the key", f)
		}
	}
	h.SetKey("shodan", listQSecret)
	return h
}

// A configured API key that the engagement recorded is masked in every query's text and JSON, and
// no query prints a terminal control character.
func TestQuery_RedactsKeys(t *testing.T) {
	t.Parallel()
	h := newListQLeakyWorld(t)
	for _, c := range []struct {
		args   []string
		masked bool // whether the answer necessarily shows a value that held the key
	}{
		{[]string{"list"}, true},                                                            // the organisation input
		{[]string{"asset", "-e", "a.com", "www.a.com"}, true},                               // the web service's URL and title
		{[]string{"findings", "-e", "a.com", "--ungrouped"}, true},                          // the finding on the URL
		{[]string{"findings", "-e", "a.com", "--min-severity", "low", "--ungrouped"}, true}, // the same finding
		{[]string{"findings", "-e", "a.com"}, false},                                        // groups name hosts, not URLs
		{[]string{"findings", "-e", "a.com", "--asset", "www.a.com"}, false},
		{[]string{"findings", "-e", "a.com", "--contactable"}, false},
		// No part of the scope check's answer is bound to show a value that held the key.
		{[]string{"scope", "-e", "a.com", "www.a.com", "192.0.2.9", "https://www.a.com"}, false},
	} {
		for _, jsonMode := range []bool{false, true} {
			what := strings.Join(c.args, " ")
			code := listQQuery(h, jsonMode, c.args[0], c.args[1:]...)
			if code != 0 {
				t.Errorf("%s json=%v: exit %d: %s", what, jsonMode, code, h.Stderr.String())
				continue
			}
			if jsonMode {
				listQEnvelopeOf(t, h.Stdout.String())
			} else {
				listQNonEmpty(t, what, h)
			}
			if strings.Contains(h.Stdout.String(), listQSecret) || strings.Contains(h.Stderr.String(), listQSecret) {
				t.Errorf("%s json=%v shows the key:\n%s%s", what, jsonMode, h.Stdout.String(), h.Stderr.String())
			}
			if c.masked && !strings.Contains(h.Stdout.String(), "****") {
				t.Errorf("%s json=%v: the key is not masked where it was recorded:\n%s", what, jsonMode, h.Stdout.String())
			}
			listQNoControls(t, what, h.Stdout.String())
		}
	}
}

// Terminal escapes in a recorded page title are cleaned, as export cleans them.
func TestQuery_CleansTargetText(t *testing.T) {
	t.Parallel()
	h := newListQLeakyWorld(t)
	for _, jsonMode := range []bool{false, true} {
		if code := listQQuery(h, jsonMode, "asset", "-e", "a.com", "www.a.com"); code != 0 {
			t.Fatalf("json=%v: exit %d: %s", jsonMode, code, h.Stderr.String())
		}
		listQContainsAll(t, "the asset view", h.Stdout.String(), listQCleanTitle)
		listQNoControls(t, "the asset view", h.Stdout.String())
	}
}

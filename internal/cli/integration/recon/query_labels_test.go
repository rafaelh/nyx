package recon_test

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// assetQScopeEntry is nyx recon scope's entry for one item. Its data is an array of entries.
func assetQScopeEntry(t *testing.T, h *clitest.Harness, item string) map[string]any {
	t.Helper()
	if code := assetQRun(h, "scope", "--json", "-e", assetQEng, item); code != 0 {
		t.Fatalf("nyx recon scope %s: exit %d: %s", item, code, h.Stderr.String())
	}
	var env struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(h.Stdout.Bytes(), &env); err != nil || len(env.Data) != 1 {
		t.Fatalf("nyx recon scope %s: %d entries, %v:\n%s", item, len(env.Data), err, h.Stdout.String())
	}
	return env.Data[0]
}

// Every label of the asset view and the findings list holds the class, reason, recorded flag and
// contact verdict that nyx recon scope's entry for the same item holds (the scope entries are an
// array, which assetQCheckSameAsScope's decoder does not read).
func TestQueryLabels_AreTheScopeEntries(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	var views []map[string]map[string]any
	for _, item := range []string{assetQWWW, assetQAddr, assetQHistory, assetQSite, assetQEng} {
		views = append(views, assetQLabels(t, assetQJSON(t, h, "asset", "-e", assetQEng, item).Data))
	}
	views = append(views, assetQLabels(t, assetQJSON(t, h, "findings", "-e", assetQEng).Data))
	checked := map[string]bool{}
	for _, labels := range views {
		for _, item := range slices.Sorted(maps.Keys(labels)) {
			label := labels[item]
			scope := assetQScopeEntry(t, h, item)
			for _, k := range []string{"type", "recorded", "class", "reason", "verdict"} {
				if !reflect.DeepEqual(label[k], scope[k]) {
					t.Errorf("%s: label %s = %v, nyx recon scope gives %v", item, k, label[k], scope[k])
				}
			}
			checked[item] = true
		}
	}
	for _, item := range []string{assetQWWW, assetQAddr, assetQHistory, assetQSite, assetQEng, assetQLogin, assetQBucket} {
		if !checked[item] {
			t.Errorf("no label was compared for %s", item)
		}
	}
}

// An asset view and a findings list refuse what is not an asset or a severity, with exit 2, and
// the asset view takes exactly one item.
func TestQueryLabels_RefusesBadArguments(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	for _, args := range [][]string{
		{"asset", "-e", assetQEng},
		{"asset", "-e", assetQEng, assetQWWW, assetQAddr},
		{"asset", "-e", assetQEng, "198.51.100.0/24"},
		{"asset", "-e", assetQEng, "AS64500"},
		{"findings", "-e", assetQEng, "--min-severity", "critical"},
		{"findings", "-e", assetQEng, "--asset", "198.51.100.0/24"},
		{"findings", "-e", assetQEng, assetQWWW},
		{"findings", "-e", assetQEng, "--group", "--json"},
	} {
		if code := assetQRun(h, args[0], args[1:]...); code != 2 {
			t.Errorf("nyx recon %v: exit %d, want 2", args, code)
		}
		if h.Stdout.Len() != 0 {
			t.Errorf("nyx recon %v wrote to stdout: %s", args, h.Stdout.String())
		}
	}
}

package recon_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// The JSON field names of nyx recon asset and nyx recon findings that these tests read and the
// spec does not name. They are kept here, in one place, so the implementation can be made to
// match them. The envelope ("data", "meta"), the meta keys and the verdict's keys ("dns", "http",
// "ports", "third_party") are the spec's own (D10, D12, D14).
const (
	// Both commands: data.assets maps every hostname, address and URL the result names to its
	// label, which carries the class and the contact verdict nyx recon scope gives it (B7).
	assetQFieldAssets  = "assets"
	assetQFieldType    = "type"    // of a label: "hostname", "address" or "url"
	assetQFieldClass   = "class"   // of a label: the class nyx recon scope gives
	assetQFieldVerdict = "verdict" // of a label: the contact verdict nyx recon scope gives
	// Of an address's label: known only from DNS history, and never contacted (B4, D2).
	assetQFieldHistoryOnly    = "dns_history_only"
	assetQFieldNeverContacted = "never_contacted"

	// nyx recon asset: whether the engagement holds any record of the item, and B4's six kinds,
	// each a list of entries that name the file they appear in.
	assetQFieldRecorded = "recorded"
	assetQFieldFile     = "file"
	assetQResolutions   = "resolutions"
	assetQOpenPorts     = "open_ports"
	assetQWebServices   = "web_services"
	assetQTechnologies  = "technologies"
	assetQProviders     = "providers"
	// The sixth kind is the findings, under assetQFieldFindings.

	// nyx recon findings: the findings, and the separate group of guessed storage buckets.
	assetQFieldFindings = "findings"
	assetQFieldStorage  = "storage_unattributed"

	// A finding, in either command and either group.
	assetQFieldSeverity    = "severity"
	assetQFieldCategory    = "category"
	assetQFieldFindingType = "type"
	assetQFieldDetail      = "detail"
	// A finding of nyx recon findings, resolved to what it concerns, and whether it is unconfirmed.
	assetQFieldHostname    = "hostname"
	assetQFieldAddress     = "address"
	assetQFieldPort        = "port"
	assetQFieldURL         = "url"
	assetQFieldUnconfirmed = "unconfirmed"
)

// assetQKinds are the asset view's six kinds (B4), each with the files D18 draws it from.
var assetQKinds = []struct {
	field string
	files []string
}{
	{assetQResolutions, []string{"resolutions.csv", "ips.csv"}},
	{assetQOpenPorts, []string{"open-ports.csv"}},
	{assetQWebServices, []string{"web-services.csv", "urls.csv"}},
	{assetQTechnologies, []string{"technologies.csv"}},
	{assetQProviders, []string{"ips.csv", "provider-hosts.csv"}},
	{assetQFieldFindings, nil}, // the risk files
}

// assetQMetaKeys are the keys every query's meta holds (D14).
var assetQMetaKeys = []string{"engagement", "run", "recorded_through", "settings", "count", "errors"}

// The engagement assetQWorld records, and the names in it.
const (
	assetQEng     = "a.com"
	assetQCIDR    = "198.51.100.0/24"
	assetQWWW     = "www.a.com"
	assetQApp     = "app.a.com"
	assetQAddr    = "198.51.100.5" // www and app resolve to it; RDP is open on it
	assetQAddr6   = "198.51.100.6" // RDP is open on it; no name resolves to it
	assetQAddr9   = "198.51.100.9" // RDP is open on it; a.a.com resolves to it
	assetQA       = "a.a.com"
	assetQAddr7   = "198.51.100.7"  // only Shodan reports Telnet open on it
	assetQHistory = "198.51.100.20" // known only from DNS history, with no port check
	assetQChecked = "198.51.100.21" // known only from DNS history, with a port check
	assetQPrivate = "10.0.0.5"      // a.com's only address: not public and outside the netblock
	assetQSite    = "https://www.a.com"
	assetQAppSite = "https://app.a.com"
	assetQLogin   = "https://www.a.com/login"
	assetQTech    = "AcmeWidget"
	// assetQCheckedPort is a port nyx checked and found closed on assetQAddr: a port_check
	// record, which no output file holds.
	assetQCheckedPort = "47123"
)

// assetQBucket is the URL of the guessed bucket that nothing in scope references.
var assetQBucket = cloudstorage.Ref{Provider: cloudstorage.S3, Name: "a-backup"}.URL("")

// assetQHistorical is a procedure that says its addresses come from DNS history.
type assetQHistorical struct{ *testkit.Procedure }

func (assetQHistorical) HistoricalAddresses() {}

// newAssetQWorld runs an engagement "a.com" with --cidr 198.51.100.0/24 whose records cover the
// asset view's six kinds, findings of three severities in three categories, an unconfirmed
// finding, findings whose only asset may not be contacted (a.com, whose only address is not
// public), a guessed bucket nothing references, and addresses known only from DNS history:
//
//   - www.a.com and app.a.com resolve to 198.51.100.5, inside an AWS EC2 range; RDP is open on
//     it (ports, medium) and 47123 was checked and found closed (a port_check record);
//   - RDP is open on 198.51.100.6 (ports, medium), which no name resolves to, and on
//     198.51.100.9 (ports, medium), which a.a.com resolves to; Shodan alone reports Telnet on
//     198.51.100.7 (ports, low, unconfirmed);
//   - https://www.a.com and https://app.a.com send no HSTS (web-posture, low); www's runs
//     AcmeWidget, and https://www.a.com/login answered;
//   - a.com's SPF ends in +all (email, high), it has no DMARC (email, medium) and no MX (email,
//     low), and it resolves only to 10.0.0.5;
//   - the S3 bucket a-backup exists and is listable, and nothing references it
//     (storage-unattributed, low);
//   - DNS history alone names 198.51.100.20 and 198.51.100.21 for www.a.com, and 47124 was
//     checked on 198.51.100.21.
func newAssetQWorld(t *testing.T) *clitest.Harness {
	t.Helper()
	no, yes := false, true
	seed := testkit.Finder("seed",
		testkit.Obs("hostname", assetQWWW), testkit.Obs("hostname", assetQApp),
		testkit.ResolutionObs(assetQWWW, "A", assetQAddr), testkit.ResolutionObs(assetQApp, "A", assetQAddr),
		testkit.ResolutionObs(assetQEng, "A", assetQPrivate),
		testkit.Obs("hostname", assetQA), testkit.ResolutionObs(assetQA, "A", assetQAddr9),
		kinds.IP.Obs(assetQAddr), kinds.IP.Obs(assetQAddr6), kinds.IP.Obs(assetQAddr9), kinds.IP.Obs(assetQPrivate),
		kinds.ProviderRange.Obs(kinds.ProviderRangeAttrs{Provider: "aws", Prefix: "198.51.100.0/28", Service: "EC2", Region: "us-east-1"}),
		kinds.OpenPort.Obs(kinds.OpenPortAttrs{IP: assetQAddr, Port: 3389}),
		kinds.OpenPort.Obs(kinds.OpenPortAttrs{IP: assetQAddr6, Port: 3389}),
		kinds.OpenPort.Obs(kinds.OpenPortAttrs{IP: assetQAddr9, Port: 3389}),
		kinds.ReportedPort.Obs(kinds.ReportedPortAttrs{IP: assetQAddr7, Port: 23, Banner: "telnetd"}),
		kinds.PortCheck.Obs(assetQAddr+":"+assetQCheckedPort, kinds.PortCheckAttrs{Result: kinds.PortClosed}),
		kinds.WebService.Obs(assetQSite, kinds.WebServiceAttrs{URL: assetQSite, Host: assetQWWW, Port: 443, Scheme: "https", Status: 200,
			Title: "Welcome", Technologies: assetQTech}),
		kinds.WebPosture.Obs(assetQSite, kinds.WebPostureAttrs{Host: assetQWWW, HSTS: &no}),
		kinds.WebService.Obs(assetQAppSite, kinds.WebServiceAttrs{URL: assetQAppSite, Host: assetQApp, Port: 443, Scheme: "https", Status: 200,
			Title: "App"}),
		kinds.WebPosture.Obs(assetQAppSite, kinds.WebPostureAttrs{Host: assetQApp, HSTS: &no}),
		kinds.URL.Obs(assetQLogin, kinds.URLAttrs{URL: assetQLogin, Host: assetQWWW, Status: 200, Title: "Sign in"}),
		kinds.EmailPosture.Obs(assetQEng, kinds.EmailPostureAttrs{SPFRecords: 1, SPF: "v=spf1 +all", SPFAll: "+all"}),
		kinds.Storage.Obs(cloudstorage.Key(cloudstorage.S3, "a-backup", ""),
			kinds.StorageAttrs{Provider: cloudstorage.S3, Name: "a-backup", Exists: &yes, Listable: &yes, ObjectCount: "2"}),
	)
	history := &testkit.Procedure{ProcedureName: "history", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return testkit.Keys("h", 1) },
		RunFn: func(context.Context, run.Job, egress.Clients) ([]run.Observation, error) {
			var out []run.Observation
			for _, a := range []string{assetQHistory, assetQChecked} {
				out = append(out, kinds.HistoricalAddress.Obs(
					kinds.HistoricalAddressAttrs{Host: assetQWWW, Addr: a, Type: "A", FirstSeen: "2024-01-01", LastSeen: "2024-06-01"}),
					kinds.IP.Obs(a))
			}
			return out, nil
		}}
	checker := testkit.Finder("checker", kinds.PortCheck.Obs(assetQChecked+":47124", kinds.PortCheckAttrs{Result: kinds.PortClosed}))
	h := clitest.New(t, seed, assetQHistorical{history}, checker)
	if code := h.Recon(assetQEng, "--cidr", assetQCIDR); code != 0 {
		t.Fatalf("run exit %d: %s", code, h.Stderr.String())
	}
	assetQPreconditions(t, h)
	return h
}

// assetQPreconditions checks that the run wrote what the tests rely on.
func assetQPreconditions(t *testing.T, h *clitest.Harness) {
	t.Helper()
	for _, c := range []struct{ file, holds string }{
		{"resolutions.csv", assetQAddr}, {"resolutions.csv", assetQHistory}, {"resolutions.csv", assetQChecked},
		{"ips.csv", assetQAddr}, {"ips.csv", "aws"}, {"ips.csv", assetQHistory},
		{"open-ports.csv", assetQAddr}, {"open-ports.csv", assetQWWW},
		{"web-services.csv", assetQSite}, {"urls.csv", assetQLogin}, {"technologies.csv", assetQTech},
		{"risk-ports.csv", assetQAddr}, {"risk-ports.csv", assetQAddr6}, {"risk-ports.csv", assetQAddr7},
		{"risk-ports.csv", assetQAddr9 + ",3389,," + assetQA},
		{"risk-web-posture.csv", assetQSite}, {"risk-web-posture.csv", assetQAppSite},
		{"risk-email.csv", "spf-all-plus"}, {"risk-email.csv", "dmarc-missing"}, {"risk-email.csv", "no-mx-spf"},
		{"storage-unattributed.csv", "a-backup"},
	} {
		if !strings.Contains(h.ReadOut(assetQEng, c.file), c.holds) {
			t.Fatalf("precondition: %s does not hold %q:\n%s", c.file, c.holds, h.ReadOut(assetQEng, c.file))
		}
	}
	for _, f := range clitest.FilesHolding(h.Engagement(assetQEng), assetQCheckedPort) {
		if rel, _ := filepath.Rel(h.Engagement(assetQEng), f); !strings.HasPrefix(rel, ".nyx") {
			t.Fatalf("precondition: the port_check record is in the output file %s", f)
		}
	}
}

// assetQRun runs nyx recon <command> on the world's output directory.
func assetQRun(h *clitest.Harness, command string, args ...string) int {
	h.T.Helper()
	return h.Run(append([]string{"recon", command, "--output-dir", h.OutputDir}, args...)...)
}

// assetQResult is one query's JSON envelope.
type assetQResult struct {
	Data map[string]any
	// Any is the data whatever its shape: nyx recon scope answers with an array.
	Any  any
	Meta map[string]any
}

// assetQJSON runs nyx recon <command> --json and checks B8 and D14: exit 0, nothing on stderr, and
// one line on stdout holding one envelope whose meta has every query key.
func assetQJSON(t *testing.T, h *clitest.Harness, command string, args ...string) assetQResult {
	t.Helper()
	code := assetQRun(h, command, append([]string{"--json"}, args...)...)
	if code != 0 {
		t.Fatalf("nyx recon %s %q: exit %d\nstderr %s", command, args, code, h.Stderr.String())
	}
	if h.Stderr.Len() != 0 {
		t.Errorf("nyx recon %s %q wrote to stderr: %s", command, args, h.Stderr.String())
	}
	out := h.Stdout.String()
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("nyx recon %s %q: stdout is not one line:\n%s", command, args, out)
	}
	if keys := clitest.KeysOf(t, json.RawMessage(out)); !slices.Equal(keys, []string{"data", "meta"}) {
		t.Fatalf("nyx recon %s %q: envelope keys = %v, want [data meta]", command, args, keys)
	}
	var env assetQResult
	dec := json.NewDecoder(bytes.NewReader([]byte(out)))
	dec.UseNumber()
	var raw struct {
		Data any            `json:"data"`
		Meta map[string]any `json:"meta"`
	}
	if err := dec.Decode(&raw); err != nil {
		t.Fatalf("nyx recon %s %q: stdout is not an envelope of data and meta: %v\n%s", command, args, err, out)
	}
	env.Any, env.Meta = raw.Data, raw.Meta
	env.Data, _ = raw.Data.(map[string]any)
	for _, k := range assetQMetaKeys {
		if _, ok := env.Meta[k]; !ok {
			t.Errorf("nyx recon %s %q: meta has no %q: %v", command, args, k, env.Meta)
		}
	}
	return env
}

// assetQText runs nyx recon <command> without --json and checks B8: exit 0, nothing on stderr,
// and the result on stdout.
func assetQText(t *testing.T, h *clitest.Harness, command string, args ...string) string {
	t.Helper()
	if code := assetQRun(h, command, args...); code != 0 {
		t.Fatalf("nyx recon %s %q: exit %d\nstderr %s", command, args, code, h.Stderr.String())
	}
	if h.Stderr.Len() != 0 {
		t.Errorf("nyx recon %s %q wrote to stderr: %s", command, args, h.Stderr.String())
	}
	if strings.TrimSpace(h.Stdout.String()) == "" {
		t.Fatalf("nyx recon %s %q printed nothing", command, args)
	}
	return h.Stdout.String()
}

// assetQCheckMetaRun checks that meta states when the data was recorded (B8, D12): the last
// run's start and end, as the harness clock gave them, its status, and recorded settings.
func assetQCheckMetaRun(t *testing.T, h *clitest.Harness, env assetQResult) {
	t.Helper()
	if env.Meta["engagement"] != assetQEng {
		t.Errorf("meta.engagement = %v, want %s", env.Meta["engagement"], assetQEng)
	}
	if env.Meta["settings"] != "recorded" {
		t.Errorf("meta.settings = %v, want recorded after a run", env.Meta["settings"])
	}
	r, _ := env.Meta["run"].(map[string]any)
	when := h.Now.UTC().Format("2006-01-02T15:04:05Z07:00")
	for _, k := range []string{"started", "ended"} {
		if r[k] != when {
			t.Errorf("meta.run.%s = %v, want %s", k, r[k], when)
		}
	}
	if s, _ := r["status"].(string); s == "" {
		t.Errorf("meta.run.status is empty: %v", env.Meta["run"])
	}
}

// assetQList is the list at data[field]: nil when it is absent.
func assetQList(t *testing.T, data map[string]any, field string) []map[string]any {
	t.Helper()
	v, ok := data[field]
	if !ok || v == nil {
		return nil
	}
	list, ok := v.([]any)
	if !ok {
		t.Fatalf("data.%s is not a list: %v", field, v)
	}
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			t.Fatalf("an entry of data.%s is not an object: %v", field, e)
		}
		out = append(out, m)
	}
	return out
}

// assetQLabels is data.assets: each named hostname, address or URL's label.
func assetQLabels(t *testing.T, data map[string]any) map[string]map[string]any {
	t.Helper()
	m, ok := data[assetQFieldAssets].(map[string]any)
	if !ok {
		t.Fatalf("data.%s is not an object: %v", assetQFieldAssets, data[assetQFieldAssets])
	}
	out := map[string]map[string]any{}
	for k, v := range m {
		l, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("data.%s[%q] is not an object: %v", assetQFieldAssets, k, v)
		}
		out[k] = l
	}
	return out
}

// assetQStr is a field's value as text: "" when it is absent or null.
func assetQStr(m map[string]any, field string) string {
	switch v := m[field].(type) {
	case nil:
		return ""
	case string:
		return v
	default:
		return fmt.Sprint(v)
	}
}

// assetQMentions reports whether the JSON of v holds s.
func assetQMentions(v any, s string) bool {
	b, _ := json.Marshal(v)
	return bytes.Contains(b, []byte(s))
}

// assetQCheckSameAsScope checks B7 for every label: its class and verdict are those nyx recon
// scope gives the same item. The scope check's own field names belong to its tests, so its answer
// is searched for an object holding each of the verdict's keys (D10) with the same value, whether
// under one key or at the item's top level, and for the class as a value.
func assetQCheckSameAsScope(t *testing.T, h *clitest.Harness, labels map[string]map[string]any) {
	t.Helper()
	for _, item := range slices.Sorted(maps.Keys(labels)) {
		label := labels[item]
		verdict, ok := label[assetQFieldVerdict].(map[string]any)
		if !ok || len(verdict) == 0 {
			t.Errorf("%s: label has no verdict: %v", item, label)
			continue
		}
		for _, k := range []string{"http", "ports"} {
			if _, ok := verdict[k]; !ok {
				t.Errorf("%s: verdict has no %q: %v", item, k, verdict)
			}
		}
		class := assetQStr(label, assetQFieldClass)
		if class == "" {
			t.Errorf("%s: label has no class: %v", item, label)
		}
		scope := assetQJSON(t, h, "scope", "-e", assetQEng, item)
		if !assetQHolds(scope.Any, func(o map[string]any) bool { return assetQHasAll(o, verdict) }) {
			t.Errorf("%s: nyx recon scope gives another verdict than %v:\n%s", item, verdict, h.Stdout.String())
		}
		if !assetQHolds(scope.Any, func(o map[string]any) bool { return assetQStr(o, assetQFieldClass) == class }) {
			t.Errorf("%s: nyx recon scope gives another class than %q:\n%s", item, class, h.Stdout.String())
		}
	}
}

// assetQHasAll reports whether o, or an object under one of o's keys, holds every key of want
// with an equal value.
func assetQHasAll(o, want map[string]any) bool {
	same := func(o map[string]any) bool {
		for k, v := range want {
			if got, ok := o[k]; !ok || !reflect.DeepEqual(got, v) {
				return false
			}
		}
		return true
	}
	if same(o) {
		return true
	}
	for _, v := range o {
		if m, ok := v.(map[string]any); ok && same(m) {
			return true
		}
	}
	return false
}

// assetQHolds reports whether any object in v, at any depth, satisfies match.
func assetQHolds(v any, match func(map[string]any) bool) bool {
	switch x := v.(type) {
	case map[string]any:
		if match(x) {
			return true
		}
		for _, e := range x {
			if assetQHolds(e, match) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if assetQHolds(e, match) {
				return true
			}
		}
	}
	return false
}

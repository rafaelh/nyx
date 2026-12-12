package recon_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// reconBrokerOutputProcs are the procedures of the output comparison: the real crtsh and a fake,
// each with its own source.
func reconBrokerOutputProcs(t *testing.T) []run.Procedure {
	t.Helper()
	var out []run.Procedure
	for _, p := range clitest.DefaultProcedureList() {
		if p.Name() == "crtsh" {
			out = append(out, p)
		}
	}
	if len(out) != 1 {
		t.Fatal("the default registry has no crtsh procedure")
	}
	return append(out, reconBrokerProc("alpha", reconBrokerAlphaHost, "", 3))
}

// reconBrokerOutcome is everything a run leaves for a user: its --json envelope, the files of the
// engagement, its export and the rows of its stored state, with the output directory replaced by
// a placeholder.
type reconBrokerOutcome struct {
	envelope, export string
	files            map[string]string
	rows             map[string][]string
}

// reconBrokerCapture runs a.com, exports it and reads what the run left.
func reconBrokerCapture(t *testing.T, h *clitest.Harness) reconBrokerOutcome {
	t.Helper()
	quoted, _ := json.Marshal(h.OutputDir)
	norm := strings.NewReplacer(h.OutputDir, "<OUTPUT-DIR>", strings.Trim(string(quoted), `"`), "<OUTPUT-DIR>").Replace
	if code := h.Recon(reconBrokerArgs("--passive", "--json")...); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	o := reconBrokerOutcome{envelope: norm(h.Stdout.String()), files: map[string]string{}, rows: map[string][]string{}}
	for name, body := range clitest.SnapshotDir(t, h.Engagement("a.com")) {
		if !strings.HasPrefix(name, ".nyx") {
			o.files[name] = norm(body)
		}
	}
	ex := clitest.Export(h, "-e", "a.com")
	if ex.Code != 0 {
		t.Fatalf("export: exit %d\n%s", ex.Code, ex.Stderr)
	}
	o.export = norm(ex.Stdout)
	db := h.OpenDB("a.com")
	for _, table := range clitest.QueryStrings(t, db, "SELECT name FROM sqlite_master WHERE type='table'") {
		if table == "attempts" {
			continue // the requests behind the evidence name the broker and the local socket by design
		}
		o.rows[table] = reconBrokerTableRows(t, db, table, norm)
	}
	return o
}

// reconBrokerTableRows are a table's rows, each formatted as its values in column order, sorted.
func reconBrokerTableRows(t *testing.T, db *sql.DB, table string, norm func(string) string) []string {
	t.Helper()
	rows, err := db.Query(`SELECT * FROM "` + table + `"`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		var cells []string
		for i, v := range vals {
			if table == "observations" && cols[i] == "attempt" {
				continue // which attempt row an observation points to follows the order jobs finish
			}
			if b, ok := v.([]byte); ok {
				v = string(b)
			}
			cells = append(cells, fmt.Sprint(v))
		}
		out = append(out, norm(strings.Join(cells, "|")))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

// reconBrokerSame reports each part of got that differs from want.
func reconBrokerSame(t *testing.T, got, want reconBrokerOutcome) {
	t.Helper()
	if got.envelope != want.envelope {
		t.Errorf("the --json envelope differs\n got: %s\nwant: %s", got.envelope, want.envelope)
	}
	if got.export != want.export {
		t.Errorf("the export differs\n got: %s\nwant: %s", got.export, want.export)
	}
	if g, w := slices.Sorted(maps.Keys(got.files)), slices.Sorted(maps.Keys(want.files)); !slices.Equal(g, w) {
		t.Errorf("the engagement's files are %q, want %q", g, w)
	}
	for name, body := range want.files {
		if g, ok := got.files[name]; ok && g != body {
			t.Errorf("%s differs\n got: %q\nwant: %q", name, g, body)
		}
	}
	if g, w := slices.Sorted(maps.Keys(got.rows)), slices.Sorted(maps.Keys(want.rows)); !slices.Equal(g, w) {
		t.Errorf("the stored tables are %q, want %q", g, w)
	}
	for table, rows := range want.rows {
		if g := got.rows[table]; !slices.Equal(g, rows) {
			t.Errorf("the stored %s rows differ\n got: %q\nwant: %q", table, g, rows)
		}
	}
}

// reconBrokerAbsent reports each part of o that names the broker.
func reconBrokerAbsent(t *testing.T, o reconBrokerOutcome, b *egresstest.Broker) {
	t.Helper()
	parts := map[string]string{"the --json envelope": o.envelope, "the export": o.export}
	maps.Copy(parts, o.files)
	for table, rows := range o.rows {
		parts["the stored "+table+" rows"] = strings.Join(rows, "\n")
	}
	for name, body := range parts {
		if strings.Contains(strings.ToLower(body), "localhost") || strings.Contains(body, ":"+b.Port) {
			t.Errorf("%s names the broker:\n%s", name, body)
		}
	}
}

// A run whose every source goes through a broker leaves the same results, evidence, export,
// --json result and stored rows as the same run with each source reached directly, and none of
// them names the broker.
func TestReconBroker_OutputIsTheSameAsADirectRun(t *testing.T) {
	t.Parallel()
	direct := clitest.New(t, reconBrokerOutputProcs(t)...)
	direct.Egress.SourceBaseURLs = map[string]string{
		"crt.sh":             newReconBrokerFake(t).URL,
		reconBrokerAlphaHost: newReconBrokerFake(t).URL,
	}
	want := reconBrokerCapture(t, direct)
	if len(want.rows["observations"]) == 0 {
		t.Fatalf("the direct run stored no observations, so there is nothing to compare:\n%s", direct.Stderr.String())
	}

	brokered := clitest.New(t, reconBrokerOutputProcs(t)...)
	crtCanary, alphaCanary := newReconBrokerFake(t), newReconBrokerFake(t)
	brokered.Egress.SourceBaseURLs = map[string]string{"crt.sh": crtCanary.URL, reconBrokerAlphaHost: alphaCanary.URL}
	ca := egresstest.NewCA(t)
	crt := egresstest.NewBroker(t, egresstest.BrokerOptions{CA: ca, Handler: reconBrokerAnswer})
	alpha := egresstest.NewBroker(t, egresstest.BrokerOptions{CA: ca, Handler: reconBrokerAnswer})
	reconBrokerMap(brokered, crt.CAFile, "crt.sh", crt.BaseURL("localhost"), reconBrokerAlphaHost, alpha.BaseURL("localhost"))
	got := reconBrokerCapture(t, brokered)

	if len(crt.Requests()) == 0 || len(alpha.Requests()) == 0 {
		t.Errorf("the brokers received %d and %d requests, want each source's", len(crt.Requests()), len(alpha.Requests()))
	}
	if n := len(crtCanary.requests()) + len(alphaCanary.requests()); n != 0 {
		t.Errorf("the sources were contacted directly %d times", n)
	}
	reconBrokerSame(t, got, want)
	reconBrokerAbsent(t, got, crt)
	reconBrokerAbsent(t, got, alpha)
}

// --- keys ---

// reconBrokerPlaceholder is a placeholder key, which the broker swaps for the real one.
const reconBrokerPlaceholder = "PLACEHOLDER-shodan-5d1c9e"

// A placeholder in keys.shodan is sent to the broker where the real key would be.
func TestReconBroker_PlaceholderKeyReachesTheBroker(t *testing.T) { // mutation target
	t.Parallel()
	h := clitest.New(t, reconBrokerProc("keyed", reconBrokerAlphaHost, "shodan", 1))
	canary := newReconBrokerFake(t)
	h.Egress.SourceBaseURLs = map[string]string{reconBrokerAlphaHost: canary.URL}
	h.SetKey("shodan", reconBrokerPlaceholder)
	b := newReconBroker(t)
	reconBrokerMap(h, b.CAFile, reconBrokerAlphaHost, b.BaseURL("localhost"))
	if code := h.Recon(reconBrokerArgs("--json")...); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	reqs := b.Requests()
	if len(reqs) != 1 {
		t.Fatalf("the broker received %d requests, want 1", len(reqs))
	}
	q, err := url.ParseQuery(reqs[0].RawQuery)
	if err != nil || q.Get("key") != reconBrokerPlaceholder || q.Get("job") != "j000" {
		t.Errorf("the broker's query is %q, want job=j000 and the placeholder as key", reqs[0].RawQuery)
	}
	if got := canary.requests(); len(got) != 0 {
		t.Errorf("the mapped source was contacted directly: %q", got)
	}
	if strings.Contains(h.Stdout.String()+h.Stderr.String(), reconBrokerPlaceholder) {
		t.Error("the placeholder reached the output")
	}
}

// When the broker refuses the connection, the error quotes the broker's URL with the placeholder
// masked, in --debug output and in meta.warnings alike.
func TestReconBroker_PlaceholderKeyIsMaskedInBrokerErrors(t *testing.T) { // mutation target
	t.Parallel()
	h := clitest.New(t, reconBrokerProc("keyed", reconBrokerAlphaHost, "shodan", 1))
	canary := newReconBrokerFake(t)
	h.Egress.SourceBaseURLs = map[string]string{reconBrokerAlphaHost: canary.URL}
	h.SetKey("shodan", reconBrokerPlaceholder)
	port := reconBrokerClosedPort(t)
	ca := egresstest.NewCA(t)
	reconBrokerMap(h, ca.WriteFile(t), reconBrokerAlphaHost, "https://localhost:"+port)
	masked := config.NewRedactor(reconBrokerPlaceholder).Redact(reconBrokerPlaceholder)
	broker := "localhost:" + port

	h.Partial(h.Recon(reconBrokerArgs("--json", "--debug")...), true)
	if got := canary.requests(); len(got) != 0 {
		t.Errorf("the mapped source was contacted directly: %q", got)
	}
	failed := h.FailedJobs("keyed")
	if len(failed) != 1 {
		t.Fatalf("keyed's failed jobs = %+v, want one", failed)
	}
	if msg := failed[0].Err; !strings.Contains(msg, broker) || !strings.Contains(msg, "key="+masked) {
		t.Errorf("the debug failure %q does not quote the broker's URL with the key masked", msg)
	}
	var warned []string
	for _, w := range h.Envelope().Meta.Warnings {
		if strings.Contains(w, "lookup of j000 failed") {
			warned = append(warned, w)
		}
	}
	if len(warned) != 1 || !strings.Contains(warned[0], broker) || !strings.Contains(warned[0], "key="+masked) {
		t.Errorf("meta.warnings hold %q, want the failure quoting the broker's URL with the key masked", warned)
	}
	if strings.Contains(h.Stdout.String()+h.Stderr.String(), reconBrokerPlaceholder) {
		t.Error("the placeholder reached the output")
	}
}

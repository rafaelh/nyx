package procedures_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// The threatfox procedure checks the engagement's own addresses and hostnames against a loopback
// ThreatFox fake, under --passive, and the findings it gives are read from risk-threatfox.csv and
// the query commands.

const (
	tfHost      = "threatfox-api.abuse.ch"
	tfKey       = "tf-key-SECRET-0004"
	tfProcedure = "threatfox"
	tfFile      = "risk-threatfox.csv"
	// tfFirstSeen and tfLastSeen are the risk file's columns of an IOC's first-seen and last-seen
	// dates, named apart from the run columns every file ends with.
	tfFirstSeen = "ioc_first_seen"
	tfLastSeen  = "ioc_last_seen"
)

// tfListColumns are the risk file's parallel list columns, one value per IOC, in file order.
var tfListColumns = []string{"ioc", "ioc_type", "threat_type", "malware", "confidence_level", "is_compromised", tfFirstSeen, tfLastSeen, "link"}

// tfIOC is one ThreatFox IOC entry as the fake lists it.
type tfIOC struct {
	id, value, typ, threat, malware string
	confidence                      int
	compromised                     bool
	firstSeen, lastSeen             string // as ThreatFox writes them; a lastSeen of "" is null
}

// tfDomain is a domain IOC with ordinary details.
func tfDomain(id, name string) tfIOC {
	return tfIOC{id: id, value: name, typ: "domain", threat: "botnet_cc", malware: "Mozi", confidence: 75,
		firstSeen: "2026-10-05 03:49:59 UTC", lastSeen: "2026-10-06 04:00:00 UTC"}
}

// tfAddrPort is an ip:port IOC with ordinary details.
func tfAddrPort(id, addrPort string) tfIOC {
	i := tfDomain(id, addrPort)
	i.typ = "ip:port"
	return i
}

// entry is the IOC as ThreatFox's search_ioc lists it, with every field it gives.
func (i tfIOC) entry() map[string]any {
	var last any
	if i.lastSeen != "" {
		last = i.lastSeen
	}
	return map[string]any{
		"id":                i.id,
		"ioc":               i.value,
		"ioc_type":          i.typ,
		"ioc_type_desc":     "description of " + i.typ,
		"threat_type":       i.threat,
		"threat_type_desc":  "description of " + i.threat,
		"malware":           "elf." + strings.ToLower(strings.ReplaceAll(i.malware, " ", "_")),
		"malware_printable": i.malware,
		"malware_alias":     nil,
		"malware_malpedia":  "https://malpedia.example/" + i.id,
		"confidence_level":  i.confidence,
		"is_compromised":    i.compromised,
		"first_seen":        i.firstSeen,
		"last_seen":         last,
		"reference":         nil,
		"reporter":          "abuse_ch",
		"tags":              []string{"tag-" + i.id},
	}
}

// tfReply is a status and body the fake answers with in place of a search result.
type tfReply struct {
	status int
	body   string
}

// tfWorld is a web world with an abuse.ch key and a ThreatFox fake that answers search_ioc by
// search term: with the IOCs listed for the term, or "no result" for a term it has none for.
type tfWorld struct {
	*web
	mu      sync.Mutex
	results map[string][]tfIOC // by search term
	replies map[string]tfReply // by search term, answered instead of its results
	all     *tfReply           // when set, the answer to every request
	asked   []string           // the search terms of well-formed requests, in order
}

func newTF(t *testing.T) *tfWorld {
	t.Helper()
	x := &tfWorld{web: newWeb(t), results: map[string][]tfIOC{}, replies: map[string]tfReply{}}
	x.h.SetKey("abusech", tfKey)
	x.serve(tfHost, x.answer)
	return x
}

// list sets the IOCs the fake lists for a search term.
func (x *tfWorld) list(term string, iocs ...tfIOC) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.results[term] = iocs
}

// reply makes the fake answer a search term with status and body; a status of 0 removes it.
func (x *tfWorld) reply(term string, status int, body string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if status == 0 {
		delete(x.replies, term)
		return
	}
	x.replies[term] = tfReply{status, body}
}

// replyAll makes the fake answer every request with status and body; a status of 0 stops it.
func (x *tfWorld) replyAll(status int, body string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.all = nil
	if status != 0 {
		x.all = &tfReply{status, body}
	}
}

// answer checks that a request is the documented search_ioc request, records its search term,
// and answers it as the real API would.
func (x *tfWorld) answer(rw http.ResponseWriter, r *http.Request) {
	term, ok := x.check(r)
	if !ok {
		http.Error(rw, "unexpected request", http.StatusBadRequest)
		return
	}
	x.mu.Lock()
	x.asked = append(x.asked, term)
	all := x.all
	rep, replied := x.replies[term]
	iocs := x.results[term]
	x.mu.Unlock()
	switch {
	case all != nil:
		rep, replied = *all, true
	case !replied && len(iocs) == 0:
		rep, replied = tfReply{http.StatusOK, `{"query_status":"no_result","data":"Your search did not yield any results"}`}, true
	}
	rw.Header().Set("Content-Type", "application/json")
	if replied {
		rw.WriteHeader(rep.status)
		_, _ = io.WriteString(rw, rep.body)
		return
	}
	data := make([]map[string]any, 0, len(iocs))
	for _, i := range iocs {
		data = append(data, i.entry())
	}
	_ = json.NewEncoder(rw).Encode(map[string]any{"query_status": "ok", "data": data})
}

// check reports the search term of a request, failing the test when the request is not a POST
// to /api/v1/ with the key in Auth-Key and a body of exactly query search_ioc, the search term
// and exact_match false.
func (x *tfWorld) check(r *http.Request) (string, bool) {
	ok := true
	if r.Method != http.MethodPost || r.URL.Path != "/api/v1/" {
		x.t.Errorf("ThreatFox request %s %s, want POST /api/v1/", r.Method, r.URL.RequestURI())
		ok = false
	}
	if got := r.Header.Get("Auth-Key"); got != tfKey {
		x.t.Errorf("ThreatFox request has Auth-Key %q, want the configured key", got)
		ok = false
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		x.t.Errorf("ThreatFox request body is not JSON: %v: %q", err, raw)
		return "", false
	}
	term, isText := body["search_term"].(string)
	exact, isBool := body["exact_match"].(bool)
	if len(body) != 3 || body["query"] != "search_ioc" || !isText || term == "" || !isBool || exact {
		x.t.Errorf(`ThreatFox request body = %s, want {"query":"search_ioc","search_term":<term>,"exact_match":false}`, raw)
		ok = false
	}
	return term, ok
}

// terms are the search terms the fake was asked, in order.
func (x *tfWorld) terms() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return slices.Clone(x.asked)
}

// timesAsked is how many times the fake was asked about term.
func (x *tfWorld) timesAsked(term string) int {
	n := 0
	for _, a := range x.terms() {
		if a == term {
			n++
		}
	}
	return n
}

func (x *tfWorld) wantAsked(term string) {
	x.t.Helper()
	if x.timesAsked(term) == 0 {
		x.t.Errorf("ThreatFox was not asked about %s; asked %q", term, x.terms())
	}
}

func (x *tfWorld) wantNotAsked(term, why string) {
	x.t.Helper()
	if x.timesAsked(term) != 0 {
		x.t.Errorf("ThreatFox was asked about %s (%s); asked %q", term, why, x.terms())
	}
}

// rows are the risk file's rows keyed by column name. A name the header holds twice takes its
// first column's value, so an IOC date column is read even where a run column shares its name.
func (x *tfWorld) rows() []map[string]string {
	x.t.Helper()
	recs := clitest.CSVRows(x.t, x.h.ReadOut(clitest.Engagement, tfFile))
	if len(recs) == 0 {
		return nil
	}
	var out []map[string]string
	for _, r := range recs[1:] {
		m := map[string]string{}
		for i, c := range recs[0] {
			if _, seen := m[c]; !seen && i < len(r) {
				m[c] = r[i]
			}
		}
		out = append(out, m)
	}
	return out
}

// row is the current risk file row of an asset, nil when there is none.
func (x *tfWorld) row(asset string) map[string]string {
	x.t.Helper()
	return clitest.Find(current(x.rows()), "asset", asset)
}

// mustRow is row, failing the test when the asset has no current row.
func (x *tfWorld) mustRow(asset string) map[string]string {
	x.t.Helper()
	r := x.row(asset)
	if r == nil {
		x.t.Fatalf("%s has no current row of %s:\n%s", asset, tfFile, x.file(clitest.Engagement, tfFile))
	}
	return r
}

// wantNoRow fails the test when the asset has a current finding.
func (x *tfWorld) wantNoRow(asset, why string) {
	x.t.Helper()
	if r := x.row(asset); r != nil {
		x.t.Errorf("%s has a current finding (%s): %v", asset, why, r)
	}
}

// wantDone fails the test unless the procedure finished the run with every job done.
func (x *tfWorld) wantDone() {
	x.t.Helper()
	if st, reason := stateOf(x.world, tfProcedure); st != "done" {
		x.t.Errorf("%s = %q (%s), want done", tfProcedure, st, reason)
	}
}

// passiveRoots runs nyx --passive for the given roots, in order, so the first names the
// engagement.
func (x *tfWorld) passiveRoots(roots []string, args ...string) int {
	x.t.Helper()
	x.fill()
	full := append([]string{"--passive", "--no-permutations"}, args...)
	return x.world.run(append(full, roots...)...)
}

// tfSplit is a list cell's values; an empty cell is no values.
func tfSplit(cell string) []string {
	if cell == "" {
		return nil
	}
	return strings.Split(cell, ";")
}

// tfWantLists checks a row's parallel list columns against want, one string per column with its
// values joined by ";", and that every list holds one value per IOC.
func tfWantLists(t *testing.T, r map[string]string, n int, want map[string]string) {
	t.Helper()
	for _, c := range tfListColumns {
		if _, ok := r[c]; !ok {
			t.Errorf("the row has no %s column: %v", c, r)
			continue
		}
		if got := strings.Split(r[c], ";"); len(got) != n {
			t.Errorf("%s = %q holds %d values, want one for each of the %d IOCs", c, r[c], len(got), n)
		}
		if w, ok := want[c]; ok && r[c] != w {
			t.Errorf("%s = %q, want %q", c, r[c], w)
		}
	}
}

// tfWantFlags checks an is_compromised list against want, accepting either way a yes/no value is
// written.
func tfWantFlags(t *testing.T, cell string, want ...bool) {
	t.Helper()
	got := tfSplit(cell)
	if len(got) != len(want) {
		t.Errorf("is_compromised = %q, want %v", cell, want)
		return
	}
	for i, v := range got {
		yes := v == "true" || v == "yes"
		no := v == "false" || v == "no"
		if (!yes && !no) || yes != want[i] {
			t.Errorf("is_compromised = %q, want %v", cell, want)
			return
		}
	}
}

// --- which assets are checked ---

// An address whose own IOCs ThreatFox lists gets a finding of those IOCs, not of one whose
// address only starts the same or names it only in a URL path.
func TestThreatFox_AddressWithAMatchingIOCGetsAFinding(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.names("app.example.com")
	x.host("app.example.com", "203.0.113.7")
	x.owner("203.0.113.7", 64500, "ACME-NET")
	x.list("203.0.113.7",
		tfAddrPort("5001", "203.0.113.7:4444"),
		tfAddrPort("5002", "203.0.113.70:80"), // a substring match the real search returns too
		tfIOC{id: "5003", value: "http://evil.example.net/203.0.113.7/x", typ: "url", threat: "payload_delivery", malware: "Mozi",
			confidence: 50, firstSeen: "2026-10-07 00:00:00 UTC"}, // the address only in the path
	)
	x.mustPassive()

	x.wantAsked("203.0.113.7")
	r := x.mustRow("203.0.113.7")
	if r["severity"] != "high" || r["asset_type"] != "ip" {
		t.Errorf("203.0.113.7 = %v, want a high finding of an ip", r)
	}
	if r["ioc"] != "203.0.113.7:4444" {
		t.Errorf("ioc = %q, want only 203.0.113.7:4444: a partial match and a URL naming the address in its path are not matches", r["ioc"])
	}
	x.wantNoRow("203.0.113.70", "it is not an engagement asset")
}

// An address nyx knows to be shared infrastructure is not checked by address, while a hostname
// on it is checked, and matched, by name.
func TestThreatFox_SharedAddressSkippedButItsHostnameMatched(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.names("cdn.example.com")
	x.host("cdn.example.com", "104.16.0.5") // a Cloudflare edge
	x.owner("104.16.0.5", 13335, "CLOUDFLARENET")
	x.list("104.16.0.5", tfAddrPort("5101", "104.16.0.5:443"))
	x.list("cdn.example.com", tfDomain("5102", "cdn.example.com"))
	x.mustPassive()

	if r := clitest.Find(x.table(clitest.Engagement, "ips.csv"), "ip", "104.16.0.5"); r == nil || r["provider"] == "" {
		t.Fatalf("precondition: 104.16.0.5 is not a known provider's address in ips.csv: %v", r)
	}
	x.wantNotAsked("104.16.0.5", "a shared-infrastructure address")
	x.wantNoRow("104.16.0.5", "a shared-infrastructure address is not matched by address")
	x.wantAsked("cdn.example.com")
	if r := x.mustRow("cdn.example.com"); r["asset_type"] != "hostname" || r["ioc"] != "cdn.example.com" {
		t.Errorf("cdn.example.com = %v, want its domain IOC", r)
	}
}

// An excluded hostname is not checked.
func TestThreatFox_ExcludedHostnameNotQueried(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.names("app.example.com", "ex.example.com")
	x.host("app.example.com", "203.0.113.7")
	x.owner("203.0.113.7", 64500, "ACME-NET")
	x.host("ex.example.com", "203.0.113.8")
	x.list("ex.example.com", tfDomain("5201", "ex.example.com"))
	x.mustPassive("-x", "ex.example.com")

	x.wantDone()
	x.wantAsked("app.example.com")
	x.wantNotAsked("ex.example.com", "it is excluded")
	x.wantNoRow("ex.example.com", "it is excluded")
}

// An input root is checked as a hostname though no source records it as one.
func TestThreatFox_InputRootQueried(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.list("example.com", tfDomain("5301", "example.com"))
	x.mustPassive()

	if _, ok := x.obsAttrs(clitest.Engagement, "hostname")["example.com"]; ok {
		t.Fatal("precondition: a source recorded the input root as a hostname")
	}
	x.wantAsked("example.com")
	if r := x.mustRow("example.com"); r["asset_type"] != "hostname" || r["ioc"] != "example.com" {
		t.Errorf("example.com = %v, want its domain IOC", r)
	}
}

// A name under 6 characters is not checked, and nothing is said about it; a name of 6 is checked.
func TestThreatFox_ShortNameNotQueriedWithoutANote(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.host("ab.co", "203.0.113.251")
	x.owner("203.0.113.251", 64500, "ACME-NET")
	x.host("abc.co", "203.0.113.252")
	x.owner("203.0.113.252", 64500, "ACME-NET")
	x.list("ab.co", tfDomain("5401", "ab.co"))
	x.list("abc.co", tfDomain("5402", "abc.co"))
	if code := x.passiveRoots([]string{"example.com", "ab.co", "abc.co"}); code != 0 {
		t.Fatalf("exit %d\n%s", code, x.h.Stdout.String())
	}
	if clitest.Find(x.table(clitest.Engagement, "ips.csv"), "ip", "203.0.113.251") == nil {
		t.Fatal("precondition: the short root's address is not in the engagement's ips.csv")
	}

	x.wantDone()
	x.wantNotAsked("ab.co", "it is under 6 characters")
	x.wantNoRow("ab.co", "it is under 6 characters")
	x.wantAsked("abc.co")
	x.mustRow("abc.co")
	var said []string
	for _, typ := range []string{"note", "warning"} {
		for _, e := range clitest.OfType(x.h.Events(), typ) {
			said = append(said, e.StringValue("message")+e.StringValue("text"))
		}
	}
	notes, _ := x.h.SummaryEvent()["notes"].([]any)
	for _, n := range notes {
		said = append(said, fmt.Sprint(n))
	}
	for _, s := range said {
		if l := strings.ToLower(s); strings.Contains(l, "threatfox") || strings.Contains(l, "6 char") {
			t.Errorf("the run noted %q: a short name is skipped without comment", s)
		}
	}
}

// A non-public address is not checked, while the hostname that gave it is.
func TestThreatFox_NonPublicAddressNotQueried(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.names("internal.example.com")
	x.host("internal.example.com", "10.0.0.5")
	x.list("10.0.0.5", tfAddrPort("5501", "10.0.0.5:8080"))
	x.mustPassive()

	if clitest.Find(x.table(clitest.Engagement, "ips.csv"), "ip", "10.0.0.5") == nil {
		t.Fatal("precondition: 10.0.0.5 is not in ips.csv")
	}
	x.wantNotAsked("10.0.0.5", "it is not public")
	x.wantNoRow("10.0.0.5", "it is not public")
	x.wantAsked("internal.example.com")
}

// --- the finding ---

// The risk file has one high row for the asset, with every IOC detail in parallel lists, IOCs in
// first-seen order then by id, dates as dates, a null last-seen left empty, the printable malware
// name and each IOC's ThreatFox page.
func TestThreatFox_RiskFileListsEveryFieldInParallel(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.names("app.example.com")
	x.host("app.example.com", "203.0.113.7")
	x.owner("203.0.113.7", 64500, "ACME-NET")
	x.list("203.0.113.7",
		tfIOC{id: "2001", value: "203.0.113.7:4444", typ: "ip:port", threat: "botnet_cc", malware: "Mozi", confidence: 100,
			firstSeen: "2026-10-20 08:00:00 UTC", lastSeen: "2026-10-31 23:59:59 UTC"},
		tfIOC{id: "2004", value: "https://203.0.113.7:8443/panel", typ: "url", threat: "botnet_cc", malware: "Cobalt Strike", confidence: 75,
			firstSeen: "2026-10-01 10:00:00 UTC", lastSeen: "2026-10-15 12:00:00 UTC"},
		tfIOC{id: "2003", value: "http://203.0.113.7/bins/x86", typ: "url", threat: "payload_delivery", malware: "Unknown malware", confidence: 50,
			compromised: true, firstSeen: "2026-10-01 10:00:00 UTC"},
	)
	x.mustPassive()

	header := clitest.CSVRows(t, x.file(clitest.Engagement, tfFile))
	if len(header) == 0 {
		t.Fatalf("%s is missing or empty", tfFile)
	}
	want := slices.Concat([]string{"severity", "asset", "asset_type"}, tfListColumns, []string{"current", "first_seen", "last_seen"})
	if !slices.Equal(header[0], want) {
		t.Errorf("%s columns = %q, want %q", tfFile, header[0], want)
	}
	r := x.mustRow("203.0.113.7")
	if r["severity"] != "high" || r["asset_type"] != "ip" {
		t.Errorf("203.0.113.7 = %v, want a high finding of an ip", r)
	}
	tfWantLists(t, r, 3, map[string]string{
		"ioc":              "http://203.0.113.7/bins/x86;https://203.0.113.7:8443/panel;203.0.113.7:4444",
		"ioc_type":         "url;url;ip:port",
		"threat_type":      "payload_delivery;botnet_cc;botnet_cc",
		"malware":          "Unknown malware;Cobalt Strike;Mozi",
		"confidence_level": "50;75;100",
		tfFirstSeen:        "2026-10-01;2026-10-01;2026-10-20",
		tfLastSeen:         "unknown;2026-10-15;2026-10-31",
		"link":             "https://threatfox.abuse.ch/ioc/2003/;https://threatfox.abuse.ch/ioc/2004/;https://threatfox.abuse.ch/ioc/2001/",
	})
	tfWantFlags(t, r["is_compromised"], true, false, false)
	if n := len(current(x.rows())); n != 1 {
		t.Errorf("%s has %d current rows, want one for the one matched asset", tfFile, n)
	}
}

// A ";" inside a URL IOC is written as %3B, so the lists stay one value per IOC.
func TestThreatFox_SemicolonInAURLIsEncoded(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.names("www.example.com")
	x.host("www.example.com", "203.0.113.8")
	x.owner("203.0.113.8", 64500, "ACME-NET")
	x.list("www.example.com",
		tfIOC{id: "3001", value: "http://www.example.com/a;b;c.php", typ: "url", threat: "payload_delivery", malware: "Mozi", confidence: 80,
			firstSeen: "2026-09-01 00:00:00 UTC", lastSeen: "2026-09-02 00:00:00 UTC"},
		tfIOC{id: "3002", value: "www.example.com", typ: "domain", threat: "botnet_cc", malware: "Mozi", confidence: 90,
			firstSeen: "2026-09-03 00:00:00 UTC", lastSeen: "2026-09-04 00:00:00 UTC"},
	)
	x.mustPassive()

	r := x.mustRow("www.example.com")
	tfWantLists(t, r, 2, map[string]string{
		"ioc":              "http://www.example.com/a%3Bb%3Bc.php;www.example.com",
		"ioc_type":         "url;domain",
		"confidence_level": "80;90",
		"link":             "https://threatfox.abuse.ch/ioc/3001/;https://threatfox.abuse.ch/ioc/3002/",
	})
}

// The finding is in nyx recon findings, in nyx recon asset for the address and for the hostname,
// and in the run summary as high.
func TestThreatFox_FindingAppearsWhereFindingsAppear(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.names("app.example.com", "www.example.com")
	x.host("app.example.com", "203.0.113.7")
	x.owner("203.0.113.7", 64500, "ACME-NET")
	x.host("www.example.com", "203.0.113.8")
	x.owner("203.0.113.8", 64500, "ACME-NET")
	x.list("203.0.113.7", tfAddrPort("6001", "203.0.113.7:4444"))
	x.list("www.example.com", tfDomain("6002", "www.example.com"))
	x.mustPassive()

	for _, asset := range []string{"203.0.113.7", "www.example.com"} {
		if f := tfFind(summaryFindingsOf(x.h), asset, "target"); f == nil {
			t.Errorf("the run summary lacks the threatfox finding of %s: %v", asset, summaryFindingsOf(x.h))
		} else if f["severity"] != "high" {
			t.Errorf("the summary's finding of %s is %v, want high", asset, f["severity"])
		}
	}

	list := x.query("findings", "-e", clitest.Engagement)["findings"]
	for _, asset := range []string{"203.0.113.7", "www.example.com"} {
		if f := tfFind(list, asset, ""); f == nil {
			t.Errorf("nyx recon findings has no threatfox finding of %s: %v", asset, list)
		} else if f["severity"] != "high" || f["type"] != "ioc" {
			t.Errorf("nyx recon findings lists %s as %v, want a high ioc finding", asset, f)
		}
	}
	if out := x.text("findings", "-e", clitest.Engagement); !strings.Contains(out, "threatfox") || !strings.Contains(out, "www.example.com") {
		t.Errorf("the text of nyx recon findings lacks the threatfox finding:\n%s", out)
	}

	for _, asset := range []string{"203.0.113.7", "www.example.com"} {
		if f := tfFind(x.query("asset", "-e", clitest.Engagement, asset)["findings"], asset, ""); f == nil {
			t.Errorf("nyx recon asset %s shows no threatfox finding of it", asset)
		} else if f["severity"] != "high" || f["file"] != tfFile {
			t.Errorf("nyx recon asset %s shows %v, want a high finding from %s", asset, f, tfFile)
		}
	}
}

// query runs nyx recon <command> --json and returns the envelope's data.
func (x *tfWorld) query(command string, args ...string) map[string]any {
	x.t.Helper()
	code := x.h.Run(append([]string{"recon", command, "--output-dir", x.h.OutputDir, "--json"}, args...)...)
	if code != 0 {
		x.t.Fatalf("nyx recon %s %q: exit %d\n%s", command, args, code, x.h.Stderr.String())
	}
	var env struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(x.h.Stdout.Bytes(), &env); err != nil {
		x.t.Fatalf("nyx recon %s %q: %v\n%s", command, args, err, x.h.Stdout.String())
	}
	return env.Data
}

// text runs nyx recon <command> and returns its output.
func (x *tfWorld) text(command string, args ...string) string {
	x.t.Helper()
	if code := x.h.Run(append([]string{"recon", command, "--output-dir", x.h.OutputDir}, args...)...); code != 0 {
		x.t.Fatalf("nyx recon %s %q: exit %d\n%s", command, args, code, x.h.Stderr.String())
	}
	return x.h.Stdout.String()
}

// tfFind is the first threatfox finding of a list (a []any of objects, or summary rows) that
// concerns asset: whose field equals it, or, when field is "", whose JSON holds it.
func tfFind(list any, asset, field string) map[string]any {
	var entries []map[string]any
	switch l := list.(type) {
	case []map[string]any:
		entries = l
	case []any:
		for _, e := range l {
			if m, ok := e.(map[string]any); ok {
				entries = append(entries, m)
			}
		}
	}
	for _, m := range entries {
		if !strings.Contains(fmt.Sprint(m["category"]), tfProcedure) {
			continue
		}
		if field == "" && tfMentions(m, asset) || field != "" && m[field] == asset {
			return m
		}
	}
	return nil
}

// tfMentions reports whether the JSON of v holds s.
func tfMentions(v any, s string) bool {
	b, _ := json.Marshal(v)
	return strings.Contains(string(b), s)
}

// An IOC of low confidence and old dates is still listed: nyx filters neither.
func TestThreatFox_LowConfidenceAndOldIOCsAreListed(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.names("www.example.com")
	x.host("www.example.com", "203.0.113.8")
	x.owner("203.0.113.8", 64500, "ACME-NET")
	x.list("www.example.com", tfIOC{id: "4001", value: "www.example.com", typ: "domain", threat: "botnet_cc", malware: "Mozi",
		confidence: 10, firstSeen: "2025-03-01 00:00:00 UTC", lastSeen: "2025-03-02 00:00:00 UTC"})
	x.mustPassive()

	r := x.mustRow("www.example.com")
	tfWantLists(t, r, 1, map[string]string{"ioc": "www.example.com", "confidence_level": "10", tfFirstSeen: "2025-03-01", tfLastSeen: "2025-03-02"})
	if r["severity"] != "high" {
		t.Errorf("www.example.com = %v, want high", r)
	}
}

// --- external dependency errors ---

// With no key the procedure is not configured, and ThreatFox is not asked.
func TestThreatFox_NoKeyIsNotConfigured(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.h.SetKey("abusech", "")
	x.list("example.com", tfDomain("7001", "example.com"))
	x.mustPassive()

	if st, reason := stateOf(x.world, tfProcedure); st != "not-configured" || reason != "no key" {
		t.Errorf("%s = %q (%s), want not-configured (no key)", tfProcedure, st, reason)
	}
	if n := len(x.requests(tfHost)); n != 0 {
		t.Errorf("ThreatFox got %d requests without a key", n)
	}
}

// A rejected key (403 unknown_auth_key) or a rate limit (429) stops the procedure after one
// request with one warning, and its jobs are done on the next run.
func TestThreatFox_RejectedKeyAndRateLimitAreRetriedNextRun(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		transient bool
	}{
		{"403 unknown_auth_key", http.StatusForbidden, `{"query_status":"unknown_auth_key"}`, false},
		{"429", http.StatusTooManyRequests, `Too Many Requests`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			x := newTF(t)
			x.names("app.example.com")
			x.host("app.example.com", "203.0.113.7")
			x.owner("203.0.113.7", 64500, "ACME-NET")
			x.list("app.example.com", tfDomain("7101", "app.example.com"))
			x.replyAll(tc.status, tc.body)
			f := x.partialPassive("--concurrency", "1")
			if !strings.Contains(f.Message, tfProcedure) || f.Transient != tc.transient {
				t.Errorf("error = %+v, want one naming %s, transient %v", f, tfProcedure, tc.transient)
			}
			if st, _ := stateOf(x.world, tfProcedure); st != "failed" {
				t.Errorf("%s = %q, want failed", tfProcedure, st)
			}
			if n := len(x.terms()); n != 1 {
				t.Errorf("ThreatFox was asked %q, want one request before the procedure stops", x.terms())
			}
			if w := x.h.Messages("warning", tfProcedure); len(w) != 1 {
				t.Errorf("warnings naming %s = %q, want one", tfProcedure, w)
			}
			if done := x.completedKeys(tfProcedure); len(done) != 0 {
				t.Errorf("completed = %q, want none", done)
			}

			x.replyAll(0, "")
			x.mustPassive()
			x.wantDone()
			done := x.completedKeys(tfProcedure)
			for _, k := range []string{"host|app.example.com", "host|example.com", "ip|203.0.113.7", "ip|203.0.113.250"} {
				if !slices.Contains(done, k) {
					t.Errorf("completed = %q after the next run, want %s among them", done, k)
				}
			}
			x.mustRow("app.example.com")
		})
	}
}

// --- batch ---

// One asset's failed query (a 500, or a status ThreatFox does not document for a search) fails
// only its job: the others complete, and the failure is in the summary's failed jobs.
func TestThreatFox_OneFailedQueryFailsOnlyItsJob(t *testing.T) {
	t.Parallel()
	for name, rep := range map[string]tfReply{
		"500":               {http.StatusInternalServerError, "Internal Server Error"},
		"unknown_operation": {http.StatusOK, `{"query_status":"unknown_operation"}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newTF(t)
			x.names("app.example.com", "bad.example.com")
			x.host("app.example.com", "203.0.113.7")
			x.owner("203.0.113.7", 64500, "ACME-NET")
			x.host("bad.example.com", "203.0.113.8")
			x.owner("203.0.113.8", 64500, "ACME-NET")
			x.list("app.example.com", tfDomain("8001", "app.example.com"))
			x.reply("bad.example.com", rep.status, rep.body)
			partialFailed(x.h, x.passive(), tfProcedure, 1)

			fails := x.h.FailedJobs(tfProcedure)
			if len(fails) != 1 || fails[0].Key != "host|bad.example.com" {
				t.Errorf("failed jobs = %+v, want host|bad.example.com alone", fails)
			}
			failed, _ := x.h.SummaryEvent()["failed"].(map[string]any)
			if failed[tfProcedure] != float64(1) {
				t.Errorf("the summary's failed jobs = %v, want %s 1", failed, tfProcedure)
			}
			done := x.completedKeys(tfProcedure)
			for _, k := range []string{"host|app.example.com", "host|example.com", "ip|203.0.113.7", "ip|203.0.113.8", "ip|203.0.113.250"} {
				if !slices.Contains(done, k) {
					t.Errorf("completed = %q, want %s among them", done, k)
				}
			}
			if slices.Contains(done, "host|bad.example.com") {
				t.Errorf("completed = %q: the failed job is not completed", done)
			}
			x.mustRow("app.example.com")
		})
	}
}

// --- state across runs ---

// A plain re-run the same day asks ThreatFox nothing new, and keeps the finding.
func TestThreatFox_PlainRerunSameDaySendsNoQueries(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.names("app.example.com")
	x.host("app.example.com", "203.0.113.7")
	x.owner("203.0.113.7", 64500, "ACME-NET")
	x.list("app.example.com", tfDomain("9001", "app.example.com"))
	x.mustPassive()
	before := len(x.terms())
	if before == 0 {
		t.Fatal("the first run asked ThreatFox nothing")
	}

	x.mustPassive()
	if after := x.terms(); len(after) != before {
		t.Errorf("the re-run asked %q, want nothing more", after[before:])
	}
	x.mustRow("app.example.com")
}

// --resume after a partial failure asks again only about the asset whose query failed.
func TestThreatFox_ResumeRetriesOnlyTheFailedJob(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.names("app.example.com", "bad.example.com")
	x.host("app.example.com", "203.0.113.7")
	x.owner("203.0.113.7", 64500, "ACME-NET")
	x.host("bad.example.com", "203.0.113.8")
	x.owner("203.0.113.8", 64500, "ACME-NET")
	x.list("app.example.com", tfDomain("9101", "app.example.com"))
	x.list("bad.example.com", tfDomain("9102", "bad.example.com"))
	x.reply("bad.example.com", http.StatusInternalServerError, "Internal Server Error")
	partialFailed(x.h, x.passive(), tfProcedure, 1)
	before := len(x.terms())

	x.reply("bad.example.com", 0, "")
	x.mustPassive("--resume")
	if again := x.terms()[before:]; !slices.Equal(again, []string{"bad.example.com"}) {
		t.Errorf("--resume asked %q, want only bad.example.com", again)
	}
	x.mustRow("bad.example.com")
	x.mustRow("app.example.com")
}

// When ThreatFox stops listing an asset's IOC, the next refresh leaves its finding not current.
func TestThreatFox_DroppedIOCMakesTheFindingNotCurrent(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.names("app.example.com", "www.example.com")
	x.host("app.example.com", "203.0.113.7")
	x.owner("203.0.113.7", 64500, "ACME-NET")
	x.host("www.example.com", "203.0.113.8")
	x.owner("203.0.113.8", 64500, "ACME-NET")
	x.list("203.0.113.7", tfAddrPort("9201", "203.0.113.7:4444"))
	x.list("www.example.com", tfDomain("9202", "www.example.com"))
	x.mustPassive()
	x.mustRow("203.0.113.7")
	x.mustRow("www.example.com")

	// A day later, so the keyed procedure's jobs are due again.
	x.h.Now = x.h.Now.Add(24 * time.Hour)
	x.list("203.0.113.7")
	asked := x.timesAsked("203.0.113.7")
	x.mustPassive()
	if x.timesAsked("203.0.113.7") == asked {
		t.Fatal("the refresh did not ask about 203.0.113.7 again")
	}
	x.wantNoRow("203.0.113.7", "ThreatFox no longer lists its IOC")
	x.mustRow("www.example.com")
}

// When the scope changes to exclude a matched hostname, its finding is no longer current.
func TestThreatFox_ScopeChangeExcludingTheAssetEndsTheFinding(t *testing.T) {
	t.Parallel()
	x := newTF(t)
	x.names("app.example.com", "www.example.com")
	x.host("app.example.com", "203.0.113.7")
	x.owner("203.0.113.7", 64500, "ACME-NET")
	x.host("www.example.com", "203.0.113.8")
	x.owner("203.0.113.8", 64500, "ACME-NET")
	x.list("app.example.com", tfDomain("9301", "app.example.com"))
	x.list("www.example.com", tfDomain("9302", "www.example.com"))
	x.mustPassive()
	x.mustRow("app.example.com")

	x.mustPassive("-x", "app.example.com")
	x.wantNoRow("app.example.com", "it is now excluded")
	x.mustRow("www.example.com")
}

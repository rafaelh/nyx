package lookup_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/relayfixture"
	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// ThreatFox tests add a loopback ThreatFox fake to the ipWorld. It checks that each request is
// the search nyx ip makes (a POST of a wildcard search_ioc with the key in Auth-Key), counts the
// requests per search term, and answers each term as scripted, or with no result.

// tfHost is ThreatFox's API host.
const tfHost = "threatfox-api.abuse.ch"

// tfKey is the abuse.ch key of the tests: distinctive and lower case, so that it reads the same
// as a hostname or a field name.
const tfKey = "tfleakcanary4821qv"

// tfKeyPart is the start of tfKey, which a refusal may echo.
var tfKeyPart = tfKey[:12]

// tfIOCKeys are the keys of one entry of threatfox_iocs, in order.
var tfIOCKeys = []string{"asset", "ioc", "ioc_type", "threat_type", "malware", "confidence_level", "is_compromised",
	"first_seen", "last_seen", "link"}

// tfNoResult is ThreatFox's answer to a search that found nothing.
const tfNoResult = `{"query_status":"no_result","data":"Your search did not yield any results"}`

// tfIOC is one IOC as ThreatFox lists it.
type tfIOC struct {
	ID, IOC, Type, Threat, Malware string // Malware is the printable name
	Confidence                     int
	Compromised                    bool
	First, Last                    string // as ThreatFox writes them; a Last of "" is null
}

// entry is the IOC as a ThreatFox search result writes it, with every field it has.
func (i tfIOC) entry() map[string]any {
	var last any
	if i.Last != "" {
		last = i.Last
	}
	return map[string]any{
		"id": i.ID, "ioc": i.IOC, "threat_type": i.Threat, "threat_type_desc": "Indicator of " + i.Threat,
		"ioc_type": i.Type, "ioc_type_desc": "Indicator of type " + i.Type,
		"malware": "elf." + strings.ToLower(strings.ReplaceAll(i.Malware, " ", "_")), "malware_printable": i.Malware,
		"malware_alias": nil, "malware_malpedia": "https://malpedia.caad.fkie.fraunhofer.de/details/elf.x",
		"confidence_level": i.Confidence, "first_seen": i.First, "last_seen": last, "reference": nil,
		"reporter": "abuse_ch", "tags": []string{"tag"}, "is_compromised": i.Compromised,
	}
}

// tfFound is ThreatFox's answer to a search that found the IOCs.
func tfFound(iocs ...tfIOC) http.HandlerFunc {
	data := []any{}
	for _, i := range iocs {
		data = append(data, i.entry())
	}
	b, _ := json.Marshal(map[string]any{"query_status": "ok", "data": data})
	return ipReply(http.StatusOK, string(b))
}

// tfSource is the ThreatFox fake.
type tfSource struct {
	t *testing.T

	mu     sync.Mutex
	terms  []string // each request's search term
	keys   []string // each request's Auth-Key
	byTerm map[string]http.HandlerFunc
	all    http.HandlerFunc
}

// newThreatFox starts the ThreatFox fake of the world, maps ThreatFox's host to it at the fast
// pace of the other fakes, and closes it with the test.
func newThreatFox(w *ipWorld) *tfSource {
	s := &tfSource{t: w.t, byTerm: map[string]http.HandlerFunc{}}
	srv := httptest.NewServer(http.HandlerFunc(s.serve))
	w.t.Cleanup(srv.Close)
	w.h.Egress.SourceBaseURLs[tfHost] = srv.URL
	w.h.Egress.SourceRates[tfHost] = 1000
	return s
}

func (s *tfSource) serve(rw http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	var q map[string]any
	if err == nil {
		err = json.Unmarshal(body, &q)
	}
	term, _ := q["search_term"].(string)
	if err != nil || r.Method != http.MethodPost || r.URL.Path != "/api/v1/" || r.URL.RawQuery != "" || len(q) != 3 ||
		q["query"] != "search_ioc" || q["exact_match"] != false || term == "" {
		s.t.Errorf("ThreatFox was sent a request nyx ip does not make: %s %s %s", r.Method, r.URL.RequestURI(), body)
		http.Error(rw, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.terms = append(s.terms, term)
	s.keys = append(s.keys, r.Header.Get("Auth-Key"))
	h := s.all
	if h == nil {
		h = s.byTerm[term]
	}
	s.mu.Unlock()
	if h == nil {
		h = ipReply(http.StatusOK, tfNoResult)
	}
	h(rw, r)
}

// set answers the searches for term with h.
func (s *tfSource) set(term string, h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byTerm[term] = h
}

// setAll answers every search with h.
func (s *tfSource) setAll(h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.all = h
}

// searched are the terms searched for, sorted.
func (s *tfSource) searched() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.terms)
	slices.Sort(out)
	return out
}

// count is how many searches were made.
func (s *tfSource) count() int { return len(s.searched()) }

// countFor is how many searches were made for the term.
func (s *tfSource) countFor(term string) int {
	n := 0
	for _, t := range s.searched() {
		if t == term {
			n++
		}
	}
	return n
}

// authKeys are the Auth-Key of each search.
func (s *tfSource) authKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.keys)
}

// tfKeyed is a world with the ThreatFox fake and keys.abusech set to tfKey.
func tfKeyed(t *testing.T) (*ipWorld, *tfSource) {
	t.Helper()
	w := newIPWorld(t)
	tf := newThreatFox(w)
	w.h.SetKey("abusech", tfKey)
	return w, tf
}

// tfKeyedKeys are the keys of a record in the default mode with a key: threatfox_iocs comes last,
// before failures.
func tfKeyedKeys() []string {
	return slices.Insert(slices.Clone(ipDefaultKeys), len(ipDefaultKeys)-1, "threatfox_iocs")
}

// tfIOCsOf are the entries of the record's threatfox_iocs, failing the test unless it is a list
// whose entries have the keys of an IOC, in order. A null gives nil.
func tfIOCsOf(t *testing.T, r ipRecord) []map[string]any {
	t.Helper()
	var wrap struct {
		L []json.RawMessage `json:"threatfox_iocs"`
	}
	if err := json.Unmarshal(r.raw, &wrap); err != nil {
		t.Fatalf("%s: threatfox_iocs is not a list: %v: %s", r.address(), err, r.raw)
	}
	var out []map[string]any
	for _, raw := range wrap.L {
		if keys := clitest.KeysOf(t, raw); !slices.Equal(keys, tfIOCKeys) {
			t.Errorf("%s: IOC keys %v, want %v", r.address(), keys, tfIOCKeys)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

// tfEmptyList fails the test unless the record's threatfox_iocs is present as an empty list.
func tfEmptyList(t *testing.T, r ipRecord) {
	t.Helper()
	if l, ok := r.m["threatfox_iocs"].([]any); !ok || len(l) != 0 {
		t.Errorf("%s: threatfox_iocs = %v, want []: %s", r.address(), r.m["threatfox_iocs"], r.raw)
	}
}

// tfWant is an IOC a record should show: the asset it was found for, and the dates nyx shows.
type tfWant struct {
	asset       string
	ioc         tfIOC
	first, last string // last "" is a null last_seen, shown as null or ""
}

// tfCheckIOCs fails the test unless the record's threatfox_iocs are exactly the wanted IOCs, in
// any order, each with every detail.
func tfCheckIOCs(t *testing.T, r ipRecord, want ...tfWant) {
	t.Helper()
	got := tfIOCsOf(t, r)
	var gotIOCs, wantIOCs []string
	for _, g := range got {
		gotIOCs = append(gotIOCs, fmt.Sprint(g["asset"], " ", g["ioc"]))
	}
	for _, w := range want {
		wantIOCs = append(wantIOCs, w.asset+" "+w.ioc.IOC)
	}
	slices.Sort(gotIOCs)
	slices.Sort(wantIOCs)
	if !slices.Equal(gotIOCs, wantIOCs) {
		t.Errorf("%s: IOCs %q, want %q", r.address(), gotIOCs, wantIOCs)
		return
	}
	for _, w := range want {
		i := slices.IndexFunc(got, func(g map[string]any) bool { return g["asset"] == w.asset && g["ioc"] == w.ioc.IOC })
		g := got[i]
		exp := map[string]any{
			"ioc_type": w.ioc.Type, "threat_type": w.ioc.Threat, "malware": w.ioc.Malware,
			"confidence_level": float64(w.ioc.Confidence), "is_compromised": w.ioc.Compromised,
			"first_seen": w.first, "link": "https://threatfox.abuse.ch/ioc/" + w.ioc.ID + "/",
		}
		for k, v := range exp {
			if g[k] != v {
				t.Errorf("%s: IOC %s: %s = %#v, want %#v", r.address(), w.ioc.IOC, k, g[k], v)
			}
		}
		if w.last == "" {
			if g["last_seen"] != nil && g["last_seen"] != "" {
				t.Errorf("%s: IOC %s: last_seen = %#v, want none", r.address(), w.ioc.IOC, g["last_seen"])
			}
		} else if g["last_seen"] != w.last {
			t.Errorf("%s: IOC %s: last_seen = %#v, want %q", r.address(), w.ioc.IOC, g["last_seen"], w.last)
		}
	}
}

// tfNoFailure fails the test if the record lists a ThreatFox failure.
func tfNoFailure(t *testing.T, r ipRecord) {
	t.Helper()
	if fs := ipoFailuresOf(r, "threatfox"); len(fs) != 0 {
		t.Errorf("%s: ThreatFox failures %+v", r.address(), fs)
	}
}

// The IOCs of the tests. ThreatFox's wildcard search returns more than the asset's own IOCs, so
// each search also answers with IOCs that only partly match, or are file hashes.
var (
	tfAddrPort = tfIOC{ID: "1650001", IOC: "8.8.4.4:443", Type: "ip:port", Threat: "botnet_cc", Malware: "Cobalt Strike",
		Confidence: 100, First: "2026-12-01 10:00:00 UTC", Last: "2026-12-14 23:59:59 UTC"}
	tfAddrURL = tfIOC{ID: "1650002", IOC: "http://8.8.4.4:8080/bins/x86", Type: "url", Threat: "payload_delivery", Malware: "Mozi",
		Confidence: 50, Compromised: true, First: "2026-11-20 03:49:59 UTC"}
	tfAddrLonger = tfIOC{ID: "1650003", IOC: "8.8.4.45:80", Type: "ip:port", Threat: "botnet_cc", Malware: "Mirai",
		Confidence: 75, First: "2026-12-02 00:00:00 UTC"}
	tfAddrHash = tfIOC{ID: "1650004", IOC: "d41d8cd98f00b204e9800998ecf8427e", Type: "md5_hash", Threat: "payload", Malware: "Mozi",
		Confidence: 75, First: "2026-12-02 00:00:00 UTC"}
	tfAddrInPath = tfIOC{ID: "1650005", IOC: "http://198.51.100.9/8.8.4.4/x", Type: "url", Threat: "payload_delivery", Malware: "Mozi",
		Confidence: 75, First: "2026-12-02 00:00:00 UTC"}

	tfHostDomain = tfIOC{ID: "1650010", IOC: "web.example.com", Type: "domain", Threat: "botnet_cc", Malware: "Emotet",
		Confidence: 75, First: "2026-10-05 08:00:00 UTC", Last: "2026-12-10 12:00:00 UTC"}
	tfHostURL = tfIOC{ID: "1650011", IOC: "https://web.example.com:8443/login", Type: "url", Threat: "payload_delivery",
		Malware: "Unknown malware", Confidence: 25, Compromised: true, First: "2026-12-12 01:02:03 UTC", Last: "2026-12-13 04:05:06 UTC"}
	tfHostLonger = tfIOC{ID: "1650012", IOC: "evil-web.example.com", Type: "domain", Threat: "botnet_cc", Malware: "Emotet",
		Confidence: 75, First: "2026-12-02 00:00:00 UTC"}
	tfHostInPath = tfIOC{ID: "1650013", IOC: "https://cdn.example.net/web.example.com/x", Type: "url", Threat: "payload_delivery",
		Malware: "Mozi", Confidence: 75, First: "2026-12-02 00:00:00 UTC"}
)

// tfAddrIOCs are what a search for 8.8.4.4 finds; tfHostIOCs, what a search for web.example.com finds.
var (
	tfAddrIOCs = []tfIOC{tfAddrPort, tfAddrURL, tfAddrLonger, tfAddrHash, tfAddrInPath}
	tfHostIOCs = []tfIOC{tfHostDomain, tfHostURL, tfHostLonger, tfHostInPath}
)

// The IOCs records should show of them.
var (
	tfWantAddr = []tfWant{{"8.8.4.4", tfAddrPort, "2026-12-01", "2026-12-14"}, {"8.8.4.4", tfAddrURL, "2026-11-20", ""}}
	tfWantHost = []tfWant{{"web.example.com", tfHostDomain, "2026-10-05", "2026-12-10"}, {"web.example.com", tfHostURL, "2026-12-12", "2026-12-13"}}
)

// ---- with a key ----

// With keys.abusech, the record has threatfox_iocs after the threat-data keys, listing each IOC of
// the address that ThreatFox gives, with every detail; other results of the search are left out.
// The text output has a ThreatFox section that names each IOC.
func TestIPThreatFox_TheRecordListsTheAddressesIOCs(t *testing.T) {
	t.Parallel()
	w, tf := tfKeyed(t)
	facts := w.seed("8.8.4.4")
	tf.set("8.8.4.4", tfFound(tfAddrIOCs...))
	rec := w.record("8.8.4.4")
	if want := tfKeyedKeys(); !slices.Equal(rec.keys, want) {
		t.Errorf("keys %v, want %v", rec.keys, want)
	}
	tfCheckIOCs(t, rec, tfWantAddr...)
	facts.check(t, rec)
	tfNoFailure(t, rec)
	if got := tf.searched(); !slices.Equal(got, []string{"8.8.4.4"}) {
		t.Errorf("searches %q, want one for 8.8.4.4", got)
	}
	for _, k := range tf.authKeys() {
		if k != tfKey {
			t.Errorf("ThreatFox was sent the key %q, want keys.abusech", k)
		}
	}

	if code := w.run("8.8.4.4"); code != 0 {
		t.Fatalf("text: exit %d: %s", code, w.h.Stderr.String())
	}
	out := w.h.Stdout.String()
	for _, want := range []string{"ThreatFox", tfAddrPort.IOC, tfAddrURL.IOC} {
		if !strings.Contains(out, want) {
			t.Errorf("the text lacks %q:\n%s", want, out)
		}
	}
	for _, not := range []string{tfAddrLonger.IOC, tfAddrHash.IOC, tfAddrInPath.IOC} {
		if strings.Contains(out, not) {
			t.Errorf("the text shows %q, which is not an IOC of the address:\n%s", not, out)
		}
	}

	// Under --active the field comes before the keys only --active gives.
	w.sealProbes([]string{"8.8.4.4"})
	rec = w.record("8.8.4.4", "--active", "--fields", "all")
	all := ipAllKeys(true)
	want := slices.Insert(slices.Clone(all), slices.Index(all, "drop_asn")+1, "threatfox_iocs")
	if !slices.Equal(rec.keys, want) {
		t.Errorf("--active keys %v, want %v", rec.keys, want)
	}
}

// With a key, an address ThreatFox lists nothing for has an empty list, and its text has no
// ThreatFox section; so does one whose search finds only IOCs that partly match it.
func TestIPThreatFox_AnAddressWithNoIOCsHasAnEmptyList(t *testing.T) {
	t.Parallel()
	w, tf := tfKeyed(t)
	w.seed("8.8.4.5")
	w.seed("8.8.4.6")
	tf.set("8.8.4.6", tfFound(tfIOC{ID: "1650020", IOC: "8.8.4.60:80", Type: "ip:port", Threat: "botnet_cc", Malware: "Mirai",
		Confidence: 75, First: "2026-12-02 00:00:00 UTC"}))
	env := w.lookup("8.8.4.5", "8.8.4.6")
	if len(env.Records) != 2 {
		t.Fatalf("records %v", env.addresses())
	}
	for _, r := range env.Records {
		tfEmptyList(t, r)
		tfNoFailure(t, r)
	}
	if code := w.run("8.8.4.5", "8.8.4.6"); code != 0 {
		t.Fatalf("text: exit %d: %s", code, w.h.Stderr.String())
	}
	if out := w.h.Stdout.String(); strings.Contains(out, "ThreatFox") || strings.Contains(out, "8.8.4.60") {
		t.Errorf("the text has a ThreatFox section:\n%s", out)
	}
}

// A hostname's own IOCs are on each address record it gave, with asset naming the hostname,
// beside the address's own IOCs. The hostname is searched for in lower case, once.
func TestIPThreatFox_AHostnamesIOCsAreOnEachAddressItGave(t *testing.T) {
	t.Parallel()
	w, tf := tfKeyed(t)
	w.dns.A("web.example.com", "8.8.4.4", "8.8.4.5")
	w.seed("8.8.4.4")
	w.seed("8.8.4.5")
	tf.set("8.8.4.4", tfFound(tfAddrIOCs...))
	tf.set("web.example.com", tfFound(tfHostIOCs...))
	env := w.lookup("Web.Example.COM.")
	if got := env.addresses(); !slices.Equal(got, []string{"8.8.4.4", "8.8.4.5"}) {
		t.Fatalf("records %v", got)
	}
	tfCheckIOCs(t, env.Records[0], append(slices.Clone(tfWantAddr), tfWantHost...)...)
	tfCheckIOCs(t, env.Records[1], tfWantHost...)
	for _, r := range env.Records {
		tfNoFailure(t, r)
	}
	if got := tf.searched(); !slices.Equal(got, []string{"8.8.4.4", "8.8.4.5", "web.example.com"}) {
		t.Errorf("searches %q, want each address and the hostname, once each", got)
	}
}

// A hostname is searched for once per call however many addresses it gives and however often it
// is named.
func TestIPThreatFox_AHostnameIsSearchedForOnce(t *testing.T) {
	t.Parallel()
	w, tf := tfKeyed(t)
	w.dns.A("web.example.com", "8.8.4.1", "8.8.4.2", "8.8.4.3")
	tf.set("web.example.com", tfFound(tfHostIOCs...))
	env := w.lookup("web.example.com", "8.8.4.2", "WEB.example.com")
	if len(env.Records) != 3 {
		t.Fatalf("records %v", env.addresses())
	}
	for _, r := range env.Records {
		tfCheckIOCs(t, r, tfWantHost...)
	}
	if n := tf.countFor("web.example.com"); n != 1 {
		t.Errorf("web.example.com was searched for %d times, want 1: %q", n, tf.searched())
	}
	for _, a := range []string{"8.8.4.1", "8.8.4.2", "8.8.4.3"} {
		if n := tf.countFor(a); n != 1 {
			t.Errorf("%s was searched for %d times, want 1", a, n)
		}
	}
}

// A non-public address has an empty list and is not sent to ThreatFox.
func TestIPThreatFox_ANonPublicAddressIsNotSearchedFor(t *testing.T) { // mutation target
	t.Parallel()
	w, tf := tfKeyed(t)
	w.seed("8.8.4.4")
	env := w.lookup("10.0.0.1", "192.168.1.1", "8.8.4.4")
	if len(env.Records) != 3 {
		t.Fatalf("records %v", env.addresses())
	}
	for _, r := range env.Records {
		tfEmptyList(t, r)
		tfNoFailure(t, r)
	}
	if got := tf.searched(); !slices.Equal(got, []string{"8.8.4.4"}) {
		t.Errorf("searches %q, want 8.8.4.4 alone", got)
	}
}

// A hostname under 6 characters is not searched for, and has no failure; one of 6 is.
func TestIPThreatFox_AShortHostnameIsNotSearchedFor(t *testing.T) {
	t.Parallel()
	w, tf := tfKeyed(t)
	w.dns.A("ab.io", "8.8.4.4")
	w.dns.A("abc.io", "8.8.4.5")
	env := w.lookup("ab.io", "abc.io")
	if got := env.addresses(); !slices.Equal(got, []string{"8.8.4.4", "8.8.4.5"}) {
		t.Fatalf("records %v", got)
	}
	for _, r := range env.Records {
		tfEmptyList(t, r)
		tfNoFailure(t, r)
	}
	if got := tf.searched(); !slices.Equal(got, []string{"8.8.4.4", "8.8.4.5", "abc.io"}) {
		t.Errorf("searches %q, want both addresses and abc.io, and not ab.io", got)
	}
}

// ---- without a key ----

// Without keys.abusech, threatfox_iocs is absent from the JSON and the text, with any selection,
// the text is as it was, and nothing is sent to ThreatFox.
func TestIPThreatFox_WithoutAKeyTheFieldIsAbsent(t *testing.T) { // mutation target
	t.Parallel()
	w := newIPWorld(t)
	tf := newThreatFox(w)
	tf.setAll(tfFound(tfAddrIOCs...)) // what it would say if it were asked
	w.dns.A("web.example.com", "8.8.4.4")
	w.seed("8.8.4.4")
	if code := w.run("web.example.com"); code != 0 {
		t.Fatalf("exit %d\nstderr %s", code, w.h.Stderr.String())
	}
	goldenIP(t, "record-plain", w.h.Stdout.String())

	rec := w.record("8.8.4.4")
	if !slices.Equal(rec.keys, ipDefaultKeys) {
		t.Errorf("keys %v, want %v", rec.keys, ipDefaultKeys)
	}
	rec = w.record("8.8.4.4", "--fields", "all")
	if !slices.Equal(rec.keys, ipAllKeys(false)) {
		t.Errorf("--fields all: keys %v, want %v", rec.keys, ipAllKeys(false))
	}
	w.sealProbes([]string{"8.8.4.4"})
	rec = w.record("8.8.4.4", "--active", "--fields", "all")
	if !slices.Equal(rec.keys, ipAllKeys(true)) {
		t.Errorf("--active --fields all: keys %v, want %v", rec.keys, ipAllKeys(true))
	}
	if strings.Contains(strings.ToLower(w.h.Stdout.String()+w.h.Stderr.String()), "threatfox") {
		t.Errorf("the output mentions ThreatFox:\n%s\n%s", w.h.Stdout.String(), w.h.Stderr.String())
	}
	if n := tf.count(); n != 0 {
		t.Errorf("ThreatFox was asked %d times without a key: %q", n, tf.searched())
	}
}

// Without keys.abusech, asking for threatfox_iocs is refused with a problem that says it needs
// the key, and nothing is sent.
func TestIPThreatFox_AskingForTheFieldWithoutAKeyIsRefused(t *testing.T) { // mutation target
	t.Parallel()
	for _, fields := range []string{"threatfox_iocs", "asn,threatfox_iocs"} {
		for _, jsonMode := range clitest.Modes {
			w := newIPWorld(t)
			tf := newThreatFox(w)
			f := w.h.Failed(ipoRun(w, jsonMode, "8.8.4.4", "--fields", fields), 2, jsonMode)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "threatfox_iocs") || !strings.Contains(f.Message, "needs keys.abusech") {
				t.Errorf("--fields %s (json=%v): %+v", fields, jsonMode, f)
			}
			if jsonMode && !slices.Contains(f.InputOf("fields"), "threatfox_iocs") {
				t.Errorf("--fields %s: input %v", fields, f.Input)
			}
			w.untouched()
			if n := tf.count(); n != 0 {
				t.Errorf("--fields %s (json=%v): ThreatFox was asked %d times", fields, jsonMode, n)
			}
		}
	}
	// With a key the same selection is accepted.
	w, _ := tfKeyed(t)
	w.seed("8.8.4.4")
	rec := w.record("8.8.4.4", "--fields", "threatfox_iocs")
	if want := []string{"address", "hostnames", "kind", "threatfox_iocs", "failures"}; !slices.Equal(rec.keys, want) {
		t.Errorf("with a key: keys %v, want %v", rec.keys, want)
	}
}

// The help always lists threatfox_iocs, marked as needing keys.abusech, and says the key is
// optional, that it adds ThreatFox IOCs, and that hostnames under 6 characters aren't checked.
func TestIPThreatFox_TheHelpListsTheFieldWithItsMarker(t *testing.T) {
	t.Parallel()
	for _, keyed := range []bool{false, true} {
		h := clitest.New(t)
		if keyed {
			h.SetKey("abusech", tfKey)
		}
		if code := h.Run("ip", "--help"); code != 0 {
			t.Fatalf("keyed=%v: exit %d: %s", keyed, code, h.Stderr.String())
		}
		help := h.Stdout.String()
		if fields := ipoFieldsLine(t, help); !strings.Contains(fields, "threatfox_iocs (with keys.abusech)") {
			t.Errorf("keyed=%v: the fields line does not list threatfox_iocs with its marker: %s", keyed, fields)
		}
		// The description is the text between the examples and the usage line.
		_, rest, _ := strings.Cut(help, "Examples:\n")
		_, rest, _ = strings.Cut(rest, "\n\n")
		long, _, _ := strings.Cut(rest, "\nUsage:")
		for _, want := range []string{"keys.abusech", "optional", "ThreatFox"} {
			if !strings.Contains(long, want) {
				t.Errorf("keyed=%v: the description lacks %q:\n%s", keyed, want, long)
			}
		}
		if !strings.Contains(long, "6 characters") && !strings.Contains(long, "six characters") {
			t.Errorf("keyed=%v: the description does not give the hostname length limit:\n%s", keyed, long)
		}
		if strings.Contains(long, "no key") {
			t.Errorf("keyed=%v: the description still says no key is needed:\n%s", keyed, long)
		}
		configLine := ""
		for l := range strings.SplitSeq(help, "\n") {
			if strings.Contains(l, "--config string") {
				configLine = l
			}
		}
		if !strings.Contains(configLine, "keys.abusech") {
			t.Errorf("keyed=%v: the --config help does not name keys.abusech: %q", keyed, configLine)
		}
	}
}

// ---- failures ----

// A ThreatFox error is a failure of source threatfox in the record: the field is null, the other
// fields are there, and the call still succeeds, with no retry hint. When the hostname's search
// fails, the failure names the hostname.
func TestIPThreatFox_AnErrorIsListedAndDoesNotFailTheAddress(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range []struct {
		name  string
		reply http.HandlerFunc
	}{
		{"500", ipStatus(http.StatusInternalServerError)},
		{"unknown operation", ipReply(http.StatusOK, `{"query_status":"unknown_operation"}`)},
		{"malformed body", ipReply(http.StatusOK, `{"query_status":"ok","data":[`)},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			for _, jsonMode := range clitest.Modes {
				tfCheckErrorIsListed(t, c.reply, jsonMode)
			}
		})
	}

	t.Run("the hostname's search", func(t *testing.T) {
		t.Parallel()
		w, tf := tfKeyed(t)
		w.dns.A("web.example.com", "8.8.4.4")
		w.seed("8.8.4.4")
		tf.set("8.8.4.4", tfFound(tfAddrIOCs...))
		tf.set("web.example.com", ipStatus(http.StatusInternalServerError))
		rec := w.record("web.example.com")
		if f := rec.failureOf("threatfox"); !strings.Contains(f.Message, "web.example.com") {
			t.Errorf("failure %+v does not name the hostname", f)
		}
		if !rec.isNull("threatfox_iocs") {
			t.Errorf("threatfox_iocs = %v, want null", rec.m["threatfox_iocs"])
		}
	})

	t.Run("beside an address that fails", func(t *testing.T) {
		t.Parallel()
		w, tf := tfKeyed(t)
		w.seed("8.8.4.4")
		w.seed("8.8.4.5")
		tf.set("8.8.4.4", ipStatus(http.StatusInternalServerError))
		w.idb.set("8.8.4.5", ipStatus(http.StatusInternalServerError))
		env, f := w.partial("8.8.4.4", "8.8.4.5")
		if inputs, _ := ipoRetry(t, f.Hint); !slices.Equal(inputs, []string{"8.8.4.5"}) {
			t.Errorf("hint %q, want 8.8.4.5 alone", f.Hint)
		}
		if len(env.Records) != 2 || len(env.Meta.Errors) != 1 || env.Meta.Errors[0].address() != "8.8.4.5" {
			t.Errorf("envelope %s", w.h.Stdout.String())
		}
	})
}

// tfCheckErrorIsListed runs nyx ip for one address while ThreatFox gives reply, and checks that
// the call succeeds with the failure listed in the record and every other field there.
func tfCheckErrorIsListed(t *testing.T, reply http.HandlerFunc, jsonMode bool) {
	t.Helper()
	w, tf := tfKeyed(t)
	facts := w.seed("8.8.4.4")
	tf.setAll(reply)
	if code := ipoRun(w, jsonMode, "8.8.4.4"); code != 0 {
		t.Fatalf("json=%v: exit %d, want 0\nstdout %q\nstderr %q", jsonMode, code, w.h.Stdout.String(), w.h.Stderr.String())
	}
	if !jsonMode {
		out := w.h.Stdout.String()
		if !strings.Contains(out, "Failures") || !strings.Contains(out, "threatfox: ") {
			t.Errorf("the text does not list the ThreatFox failure:\n%s", out)
		}
		if errs := w.h.Stderr.String(); strings.Contains(errs, "error:") || strings.Contains(errs, "hint:") {
			t.Errorf("stderr %q", errs)
		}
		return
	}
	env := readIPEnvelope(w.h)
	if len(env.Records) != 1 || len(env.Meta.Errors) != 0 || env.Meta.Hint != nil {
		t.Fatalf("envelope %s", w.h.Stdout.String())
	}
	rec := env.Records[0]
	if f := rec.failureOf("threatfox"); f.Message == "" || f.Quota {
		t.Errorf("failure %+v", f)
	}
	if !rec.isNull("threatfox_iocs") {
		t.Errorf("threatfox_iocs = %v, want null", rec.m["threatfox_iocs"])
	}
	if len(rec.failures()) != 1 {
		t.Errorf("failures %+v, want ThreatFox's alone", rec.failures())
	}
	facts.check(t, rec)
}

// A 429 or a 403 from ThreatFox stops it being asked for the rest of the call, with one warning:
// the address it refused lists the refusal, and every later address a "not asked" failure. The
// call still succeeds.
func TestIPThreatFox_ARefusalLatchesThreatFox(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		reply http.HandlerFunc
	}{
		{"429", ipStatus(http.StatusTooManyRequests)},
		{"403", ipReply(http.StatusForbidden, `{"query_status":"unknown_auth_key"}`)},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			for _, jsonMode := range clitest.Modes {
				tfCheckLatch(t, c.reply, jsonMode)
			}
		})
	}
}

// tfCheckLatch runs nyx ip for four addresses while ThreatFox refuses with reply, and checks
// that ThreatFox was asked once, with one warning, and that the call succeeds.
func tfCheckLatch(t *testing.T, reply http.HandlerFunc, jsonMode bool) {
	t.Helper()
	addrs := []string{"8.8.4.1", "8.8.4.2", "8.8.4.3", "8.8.4.4"}
	w, tf := tfKeyed(t)
	w.h.Egress.SourceRates[tfHost] = 5 // so the first answer is known before the next request
	tf.setAll(reply)
	if code := ipoRun(w, jsonMode, addrs...); code != 0 {
		t.Fatalf("json=%v: exit %d, want 0\nstdout %q\nstderr %q", jsonMode, code, w.h.Stdout.String(), w.h.Stderr.String())
	}
	if n := tf.count(); n != 1 {
		t.Errorf("json=%v: ThreatFox was asked %d times, want only the request it refused", jsonMode, n)
	}
	warns := w.h.LogMsgs("WARN")
	if jsonMode {
		env := readIPEnvelope(w.h)
		warns = env.Meta.Warnings
		if len(env.Records) != len(addrs) || len(env.Meta.Errors) != 0 {
			t.Fatalf("envelope %s", w.h.Stdout.String())
		}
		tfCheckRefusedOnce(t, env.Records)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], tfHost) || !strings.Contains(warns[0], "ThreatFox is not asked again in this call") {
		t.Errorf("json=%v: warnings %q, want one about ThreatFox", jsonMode, warns)
	}
}

// tfCheckRefusedOnce checks that each record has a null threatfox_iocs and one ThreatFox
// failure: one record the refusal, and every other a "not asked" failure.
func tfCheckRefusedOnce(t *testing.T, records []ipRecord) {
	t.Helper()
	var refused, notAsked int
	for _, r := range records {
		f := r.failureOf("threatfox")
		if f.Quota || !r.isNull("threatfox_iocs") {
			t.Errorf("%s: %s", r.address(), r.raw)
		}
		if strings.Contains(f.Message, "not asked") {
			notAsked++
		} else {
			refused++
		}
	}
	if refused != 1 || notAsked != len(records)-1 {
		t.Errorf("%d refused and %d not asked, want 1 and %d", refused, notAsked, len(records)-1)
	}
}

// Asking for threatfox_iocs alone, a failing ThreatFox fails the address: beside an address it
// answered for, the call is partial and the hint retries the failing one.
func TestIPThreatFox_TheFieldAloneWithAFailingThreatFoxFails(t *testing.T) { // mutation target
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		w, tf := tfKeyed(t)
		tf.set("8.8.4.5", ipStatus(http.StatusInternalServerError))
		f := ipoPartial(w, jsonMode, "8.8.4.4", "8.8.4.5", "--fields", "threatfox_iocs")
		if inputs, _ := ipoRetry(t, f.Hint); !slices.Equal(inputs, []string{"8.8.4.5"}) {
			t.Errorf("json=%v: hint %q, want 8.8.4.5 alone", jsonMode, f.Hint)
		}
	}
	w, tf := tfKeyed(t)
	tf.setAll(ipStatus(http.StatusInternalServerError))
	if code := w.runJSON("8.8.4.5", "--fields", "threatfox_iocs"); code == 0 {
		t.Errorf("one address with ThreatFox failing: exit 0\nstdout %q", w.h.Stdout.String())
	}
}

// A ThreatFox failure the relay caused still fails the address, whatever else is selected.
func TestIPThreatFox_ARelayFailureStillFailsTheAddress(t *testing.T) { // mutation target
	t.Parallel()
	w, tf := tfKeyed(t)
	rig := relayfixture.New(t)
	rig.Behind(w.h, w.dns)
	rig.SetHandshake(egresstest.HandshakeNoAcceptable)
	w.h.Relay(rig.Addr)
	f := w.h.Failed(w.runJSON("8.8.4.4", "--fields", "threatfox_iocs,abusive_networks"), clierr.ExitCode(clierr.NetworkError), true)
	if f.Code != "NETWORK_ERROR" || !f.Transient {
		t.Errorf("error %+v, want a transient NETWORK_ERROR", f)
	}
	if n := tf.count(); n != 0 {
		t.Errorf("ThreatFox was reached past the relay %d times", n)
	}
	rig.Silent(w.h)
}

// ---- the key ----

// The key never appears in the output, the errors, the events or the --json envelope, from the
// default file or from --config: not when ThreatFox answers, not when it refuses the key with a
// body that echoes it, and not when the key is given as a field name or an input.
func TestIPThreatFox_TheKeyIsNeverPrinted(t *testing.T) { // mutation target
	t.Parallel()
	for _, source := range []string{"default file", "--config"} {
		for _, jsonMode := range clitest.Modes {
			tfCheckKeyHidden(t, source, jsonMode)
		}
	}
}

// tfCheckKeyHidden runs nyx ip with the key from source, in the mode, through an answer, two
// refusals that echo the key or its start, and the key given as a field name and as an input,
// and checks that no output holds the key or its start, while ThreatFox was sent the key.
func tfCheckKeyHidden(t *testing.T, source string, jsonMode bool) {
	t.Helper()
	w := newIPWorld(t)
	tf := newThreatFox(w)
	var keyArgs []string
	if source == "default file" {
		w.h.SetKey("abusech", tfKey)
	} else {
		keyArgs = []string{"--config", clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "keys:\n  abusech: "+tfKey+"\n")}
	}
	w.seed("8.8.4.4")
	tf.set("8.8.4.4", tfFound(tfAddrIOCs...))
	tf.set("8.8.4.5", ipReply(http.StatusForbidden, `{"query_status":"unknown_auth_key","auth_key":"`+tfKeyPart+`"}`))
	tf.set("8.8.4.6", ipReply(http.StatusForbidden, `{"query_status":"unknown_auth_key","detail":"no such key: `+tfKey+`"}`))
	for _, args := range [][]string{
		{"8.8.4.4", "--debug"},
		{"8.8.4.5", "--debug"},
		{"8.8.4.6", "--debug"},
		{"8.8.4.4", "--fields", tfKey},
		{tfKey, "8.8.4.4"},
	} {
		code := ipoRun(w, jsonMode, append(slices.Clone(args), keyArgs...)...)
		all := w.h.Stdout.String() + "\n" + w.h.Stderr.String() + "\n" + w.h.EventText()
		if strings.Contains(all, tfKeyPart) {
			t.Errorf("%s, json=%v, %v: exit %d, and the key was printed:\n%s", source, jsonMode, args, code, all)
		}
		if args[0] == "8.8.4.5" && jsonMode {
			if rec := readIPEnvelope(w.h).Records; len(rec) != 1 || len(ipoFailuresOf(rec[0], "threatfox")) != 1 {
				t.Errorf("%s: the refusal is not a ThreatFox failure: %s", source, w.h.Stdout.String())
			}
		}
	}
	if tf.count() == 0 {
		t.Errorf("%s, json=%v: ThreatFox was never asked", source, jsonMode)
	}
	for _, k := range tf.authKeys() {
		if k != tfKey {
			t.Errorf("%s: ThreatFox saw the key %q", source, k)
		}
	}
}

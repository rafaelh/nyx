package iplookup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
)

// tfHTTP is a ThreatFox that answers each search term as scripted, with no result otherwise, and
// records the terms searched for.
type tfHTTP struct {
	mu      sync.Mutex
	terms   []string
	replies map[string]fakeReply
	all     *fakeReply
}

func newTFHTTP() *tfHTTP { return &tfHTTP{replies: map[string]fakeReply{}} }

func (f *tfHTTP) Do(_ context.Context, r egress.ThirdPartyRequest) (egress.ThirdPartyResponse, error) {
	var q struct {
		Query      string `json:"query"`
		SearchTerm string `json:"search_term"`
		ExactMatch bool   `json:"exact_match"`
	}
	if r.Method != http.MethodPost || r.KeySource != "abusech" || json.Unmarshal(r.Body, &q) != nil || q.Query != "search_ioc" || q.ExactMatch {
		return egress.ThirdPartyResponse{}, fmt.Errorf("unexpected request %s %s %s", r.Method, r.URL, r.Body)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.terms = append(f.terms, q.SearchTerm)
	rep, ok := f.replies[q.SearchTerm]
	if f.all != nil {
		rep, ok = *f.all, true
	}
	if !ok {
		return egress.ThirdPartyResponse{Status: 200, Body: []byte(`{"query_status":"no_result","data":"none"}`)}, nil
	}
	if rep.err != nil {
		return egress.ThirdPartyResponse{}, rep.err
	}
	return egress.ThirdPartyResponse{Status: rep.status, Body: []byte(rep.body)}, nil
}

func (f *tfHTTP) searched() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := slices.Clone(f.terms)
	slices.Sort(out)
	return out
}

// found scripts the term to find the IOCs given as ioc, type and id triples.
func (f *tfHTTP) found(term string, iocs ...[3]string) {
	data := []map[string]any{}
	for _, i := range iocs {
		data = append(data, map[string]any{"id": i[2], "ioc": i[0], "ioc_type": i[1], "threat_type": "botnet_cc",
			"malware_printable": "Mozi", "confidence_level": 75, "is_compromised": i[1] == "url",
			"first_seen": "2026-12-01 10:00:00 UTC", "last_seen": nil})
	}
	b, _ := json.Marshal(map[string]any{"query_status": "ok", "data": data})
	f.replies[term] = fakeReply{status: 200, body: string(b)}
}

// keyedFields is the selection of spec by a call with an abuse.ch key and without --active.
func keyedFields(t *testing.T, spec string) Fields {
	t.Helper()
	f, unknown, activeOnly, keyedOnly := SelectKeyed(spec, false, true)
	if unknown != nil || activeOnly != nil || keyedOnly != nil {
		t.Fatalf("SelectKeyed(%q): %v %v %v", spec, unknown, activeOnly, keyedOnly)
	}
	return f
}

// tfWorld is a lookup of the threatfox_iocs field alone against the fake ThreatFox.
func tfWorld(t *testing.T) (*world, *tfHTTP) {
	t.Helper()
	w := newWorld(t, false, "")
	tf := newTFHTTP()
	w.cfg.Fields, w.cfg.ThirdParty = keyedFields(t, "threatfox_iocs"), tf
	return w, tf
}

// lookupNamed looks up each address with the hostnames that gave it.
func (w *world) lookupNamed(entries ...Address) []AddressResult {
	w.t.Helper()
	return Lookup(w.ctx(), w.cfg, Resolved{Addresses: entries})
}

func tfAddress(a string, hosts ...string) Address {
	return Address{Addr: addr(a), Hostnames: append([]string{}, hosts...), Found: FoundPublicDNS}
}

// An address's IOCs are the ones that name it, and a hostname's are on each address it gave,
// with the asset naming the hostname; the hostname is searched for once, in lower case.
func TestThreatFox_ListsTheAddressAndHostnameIOCs(t *testing.T) {
	t.Parallel()
	w, tf := tfWorld(t)
	tf.found("8.8.4.4", [3]string{"8.8.4.4:443", "ip:port", "1"}, [3]string{"8.8.4.45:80", "ip:port", "2"})
	tf.found("web.example.com", [3]string{"web.example.com", "domain", "3"}, [3]string{"evil-web.example.com", "domain", "4"})
	res := w.lookupNamed(tfAddress("8.8.4.4", "web.example.com"), tfAddress("8.8.4.5", "web.example.com"))
	var got [][]string
	for _, r := range res {
		var l []string
		for _, i := range r.Record.ThreatFoxIOCs {
			l = append(l, i.Asset+" "+i.IOC)
		}
		got = append(got, l)
		if len(r.Record.Failures) != 0 || !slices.Equal(r.Asked, []Source{SourceThreatFox}) {
			t.Errorf("%s: failures %+v, asked %v", r.Record.Address, r.Record.Failures, r.Asked)
		}
	}
	want := [][]string{{"8.8.4.4 8.8.4.4:443", "web.example.com web.example.com"}, {"web.example.com web.example.com"}}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("IOCs %q, want %q", got, want)
	}
	if got, want := tf.searched(), []string{"8.8.4.4", "8.8.4.5", "web.example.com"}; !slices.Equal(got, want) {
		t.Errorf("searched %q, want %q", got, want)
	}
	first := res[0].Record.ThreatFoxIOCs[0]
	if first.IOCType != "ip:port" || first.ThreatType != "botnet_cc" || first.Malware != "Mozi" || first.Confidence != 75 ||
		first.Compromised || first.FirstSeen != "2026-12-01" || first.LastSeen != nil || first.Link != "https://threatfox.abuse.ch/ioc/1/" {
		t.Errorf("IOC %+v", first)
	}
}

// A hostname is searched for once however many addresses ask at once.
func TestThreatFox_AHostnameIsSearchedForOnceAcrossManyAddresses(t *testing.T) {
	t.Parallel()
	w, tf := tfWorld(t)
	var in []Address
	for i := range 20 {
		in = append(in, tfAddress(fmt.Sprintf("8.8.8.%d", i+1), "web.example.com", "WEB.example.com."))
	}
	w.lookupNamed(in...)
	searched := tf.searched()
	n := 0
	for _, term := range searched {
		if term == "web.example.com" {
			n++
		}
	}
	if n != 1 || len(searched) != 21 {
		t.Errorf("searched %d times for the hostname, %d searches in all, want 1 and 21", n, len(searched))
	}
}

// Non-public addresses have an empty list and are not asked, nor are their hostnames; a hostname
// under 6 characters is not searched for and is no failure.
func TestThreatFox_NonPublicAndShortNamesAreNotSearchedFor(t *testing.T) {
	t.Parallel()
	w, tf := tfWorld(t)
	res := w.lookupNamed(tfAddress("10.0.0.1", "internal.example.com"), tfAddress("8.8.4.4", "a.io", "ab.io", "abc.io"))
	if r := res[0]; r.Record.ThreatFoxIOCs == nil || len(r.Record.ThreatFoxIOCs) != 0 || len(r.Asked) != 0 || len(r.Record.Failures) != 0 {
		t.Errorf("non-public: %+v asked %v", r.Record, r.Asked)
	}
	if got, want := tf.searched(), []string{"8.8.4.4", "abc.io"}; !slices.Equal(got, want) {
		t.Errorf("searched %q, want %q", got, want)
	}
	if r := res[1]; r.Record.ThreatFoxIOCs == nil || len(r.Record.ThreatFoxIOCs) != 0 || len(r.Record.Failures) != 0 {
		t.Errorf("public: %+v", r.Record)
	}
}

// When ThreatFox fails for the address, or for a hostname, the field is null and one failure of
// source threatfox says why; a failed hostname is named, and its failure is shared by every address
// it gave.
func TestThreatFox_AFailureNullsTheFieldAndNamesTheHostname(t *testing.T) {
	t.Parallel()
	w, tf := tfWorld(t)
	tf.replies["8.8.4.4"] = fakeReply{status: 500}
	tf.replies["web.example.com"] = fakeReply{status: 200, body: `{"query_status":"unknown_operation"}`}
	res := w.lookupNamed(tfAddress("8.8.4.4", "web.example.com"), tfAddress("8.8.4.5", "web.example.com"), tfAddress("8.8.4.6"))
	for _, r := range res[:2] {
		if r.Record.ThreatFoxIOCs != nil || len(r.Record.Failures) != 1 {
			t.Fatalf("%s: iocs %v, failures %+v", r.Record.Address, r.Record.ThreatFoxIOCs, r.Record.Failures)
		}
	}
	f := res[0].Record.Failures[0]
	if f.Source != SourceThreatFox || f.Code != clierr.UpstreamError || !f.Transient || f.Quota ||
		f.Message != `HTTP 500; web.example.com: ThreatFox answered "unknown_operation"` {
		t.Errorf("both failed: %+v", f)
	}
	if f := res[1].Record.Failures[0]; f.Message != `web.example.com: ThreatFox answered "unknown_operation"` {
		t.Errorf("hostname failed: %+v", f)
	}
	if r := res[2]; r.Record.ThreatFoxIOCs == nil || len(r.Record.Failures) != 0 {
		t.Errorf("an address with nothing wrong: %+v", r.Record)
	}
}

// A refusal of the key latches ThreatFox with one warning that says so; the address it refused
// has the refusal, later ones a "not asked" failure that says the key was refused; neither is a
// quota failure. A 429 is the same with its own wording.
func TestThreatFox_ARefusalLatchesTheHost(t *testing.T) {
	t.Parallel()
	type refusal struct {
		status       int
		warn         string
		first, later string
		code         clierr.Code
	}
	cases := []refusal{{429, "threatfox-api.abuse.ch refused with HTTP 429: ThreatFox is not asked again in this call",
		"HTTP 429 from threatfox-api.abuse.ch", latchedMessage, clierr.RateLimited}}
	for _, status := range []int{401, 403} {
		cases = append(cases, refusal{status,
			fmt.Sprintf("threatfox-api.abuse.ch refused the key with HTTP %d: ThreatFox is not asked again in this call", status),
			fmt.Sprintf("ThreatFox refused the key (keys.abusech): HTTP %d: key rejected", status), keyRefusedMessage, clierr.AuthFailed})
	}
	for _, c := range cases {
		t.Run(fmt.Sprint(c.status), func(t *testing.T) {
			t.Parallel()
			w, tf := tfWorld(t)
			tf.all = &fakeReply{status: c.status, body: `{"query_status":"unknown_auth_key"}`}
			var in []Address
			for i := range 6 {
				in = append(in, tfAddress(fmt.Sprintf("8.8.8.%d", i+1)))
			}
			res := w.lookupNamed(in...)
			if n := len(tf.searched()); n != 1 {
				t.Errorf("%d searches, want only the refused one", n)
			}
			if got := w.warnings(); !slices.Equal(got, []string{c.warn}) {
				t.Errorf("warnings %q, want %q", got, c.warn)
			}
			var firsts, laters int
			for _, r := range res {
				f := r.Record.Failures[0]
				switch {
				case f.Message == c.first && f.Code == c.code:
					firsts++
				case f.Message == c.later && f.Code == c.code:
					laters++
				default:
					t.Errorf("failure %+v", f)
				}
				if f.Quota || r.Record.ThreatFoxIOCs != nil {
					t.Errorf("%+v", r.Record)
				}
			}
			if firsts != 1 || laters != 5 {
				t.Errorf("%d refused, %d not asked, want 1 and 5", firsts, laters)
			}
		})
	}
}

// A 401 or 403 to a request with no key is no refusal of a key and does not latch the host; to a
// request with one, it does.
func TestGuard_OnlyAKeyedRequestLatchesOnAKeyRefusal(t *testing.T) {
	t.Parallel()
	const u = "https://internetdb.shodan.io/8.8.4.4"
	for _, status := range []int{401, 403} {
		var warns []string
		g := newGuard(statusHTTP(status), func(s string) { warns = append(warns, s) })
		for range 2 { // the second answer proves the first did not latch the host
			resp, err := g.Do(t.Context(), egress.ThirdPartyRequest{Method: "GET", URL: u})
			if err != nil || resp.Status != status {
				t.Fatalf("status %d: %v, %v", status, resp.Status, err)
			}
		}
		if len(warns) != 0 {
			t.Errorf("status %d: warnings %q", status, warns)
		}
		if _, err := g.Do(t.Context(), egress.ThirdPartyRequest{Method: "GET", URL: u, KeySource: "abusech"}); err != nil {
			t.Fatalf("status %d, keyed: %v", status, err)
		}
		var latched *latchedError
		if _, err := g.Do(t.Context(), egress.ThirdPartyRequest{Method: "GET", URL: u}); !errors.As(err, &latched) || !latched.keyRefused {
			t.Errorf("status %d: after a keyed refusal, err %v, want the key-refused latch", status, err)
		}
	}
}

// A ThreatFox failure through the relay carries the relay's error, even when an earlier search
// of the record failed otherwise, so that the address fails.
func TestThreatFox_ARelayFailureKeepsTheRelayError(t *testing.T) {
	t.Parallel()
	w, tf := tfWorld(t)
	tf.replies["8.8.4.4"] = fakeReply{status: 500}
	tf.replies["web.example.com"] = fakeReply{err: &egress.RelayError{Relay: testRelay, Kind: egress.ErrRelayUnusable}}
	res := w.lookupNamed(tfAddress("8.8.4.4", "web.example.com"))
	f := res[0].Record.Failures[0]
	if f.Source != SourceThreatFox || f.relayErr == nil || f.relayErr.Code != clierr.NetworkError || !f.Transient ||
		!strings.HasPrefix(f.Message, "HTTP 500; web.example.com: ") {
		t.Errorf("failure %+v", f)
	}
}

// ---- the field ----

// The field is after drop_asn and before the keys only --active has, is chosen by name and by
// all only with a key, and without one asking for it is a keyed-field problem, not an unknown name.
func TestFields_ThreatFoxNeedsTheKey(t *testing.T) {
	t.Parallel()
	if got := KeyedFieldNames(); !slices.Equal(got, []string{"threatfox_iocs"}) {
		t.Errorf("keyed fields %v", got)
	}
	names := AllFieldsKeyed(true, true).Names()
	if i := slices.Index(names, "threatfox_iocs"); i < 0 || names[i-1] != "drop_asn" || names[i+1] != "not_contacted" {
		t.Errorf("keyed, active: %v", names)
	}
	if AllFields(false).Has("threatfox_iocs") || AllFieldsKeyed(false, false).Has("threatfox_iocs") || !AllFieldsKeyed(false, true).Has("threatfox_iocs") {
		t.Error("all fields has threatfox_iocs without a key, or lacks it with one")
	}
	if got := strings.Join(AllFieldsKeyed(false, true).Names(), ","); got != strings.Replace(defaultKeys, ",drop_asn,", ",drop_asn,threatfox_iocs,", 1) {
		t.Errorf("keyed default keys %s", got)
	}
	// Selected by name or by all, with a key.
	for _, spec := range []string{"threatfox_iocs", "asn, threatfox_iocs", "all"} {
		f := keyedFields(t, spec)
		if got := f.Sources(); !f.Has("threatfox_iocs") || !slices.Contains(got, SourceThreatFox) {
			t.Errorf("keyed %q: fields %v, sources %v", spec, f.Names(), got)
		}
	}
	if only := keyedFields(t, "threatfox_iocs"); only.Sourceless() || !slices.Equal(only.Sources(), []Source{SourceThreatFox}) {
		t.Errorf("threatfox_iocs alone: sources %v, sourceless %v", only.Sources(), only.Sourceless())
	}
	// Without one: all leaves it out, and the name is refused whatever else is asked for.
	f, unknown, activeOnly, keyedOnly := SelectKeyed("all", false, false)
	if unknown != nil || activeOnly != nil || keyedOnly != nil || f.Has("threatfox_iocs") || f.Needs(SourceThreatFox) {
		t.Errorf("keyless all: %v %v %v %v", f.Names(), unknown, activeOnly, keyedOnly)
	}
	f, unknown, activeOnly, keyedOnly = SelectKeyed("asn,threatfox_iocs,ports,bogus", false, false)
	if !slices.Equal(unknown, []string{"bogus"}) || !slices.Equal(activeOnly, []string{"ports"}) || !slices.Equal(keyedOnly, []string{"threatfox_iocs"}) || len(f.Names()) != 0 {
		t.Errorf("keyless: %v %v %v %v", f.Names(), unknown, activeOnly, keyedOnly)
	}
	// The keyless Select has no such name.
	if _, unknown, _ := Select("threatfox_iocs", false); !slices.Equal(unknown, []string{"threatfox_iocs"}) {
		t.Errorf("Select: unknown %v", unknown)
	}
}

// The help's names list the keyed field whatever the key; the hint lists it only with one.
func TestFields_ThreatFoxInTheNamesAndHints(t *testing.T) {
	t.Parallel()
	for _, active := range []bool{false, true} {
		if !slices.Contains(ChoosableFieldNames(active), "threatfox_iocs") {
			t.Errorf("active=%v: the choosable names lack threatfox_iocs", active)
		}
		if strings.Contains(ValidFields(active), "threatfox_iocs") || !strings.Contains(ValidFieldsKeyed(active, true), "drop_asn, threatfox_iocs") {
			t.Errorf("active=%v: hints %q, %q", active, ValidFields(active), ValidFieldsKeyed(active, true))
		}
	}
	if slices.Contains(ActiveFieldNames(), "threatfox_iocs") {
		t.Error("threatfox_iocs is an active-only name")
	}
}

// The field encodes as a list of objects in order, null for a failed search and [] for none.
func TestProjected_ThreatFoxEncodes(t *testing.T) {
	t.Parallel()
	last := "2026-12-14"
	r := Record{Address: "8.8.4.4", Hostnames: []string{}, Kind: "public", Failures: []Failure{}, ThreatFoxIOCs: []ThreatFoxIOC{
		{Asset: "8.8.4.4", IOC: "8.8.4.4:443", IOCType: "ip:port", ThreatType: "botnet_cc", Malware: "Mozi", Confidence: 75, FirstSeen: "2026-12-01", LastSeen: &last, Link: "https://threatfox.abuse.ch/ioc/1/"},
		{Asset: "web.example.com", IOC: "http://web.example.com/x?a=1&b=2", IOCType: "url", Compromised: true, FirstSeen: "2026-11-20", Link: "https://threatfox.abuse.ch/ioc/2/"},
	}}
	f := AllFieldsKeyed(false, true)
	want := `"threatfox_iocs":[{"asset":"8.8.4.4","ioc":"8.8.4.4:443","ioc_type":"ip:port","threat_type":"botnet_cc","malware":"Mozi","confidence_level":75,"is_compromised":false,"first_seen":"2026-12-01","last_seen":"2026-12-14","link":"https://threatfox.abuse.ch/ioc/1/"},` +
		`{"asset":"web.example.com","ioc":"http://web.example.com/x?a=1&b=2","ioc_type":"url","threat_type":"","malware":"","confidence_level":0,"is_compromised":true,"first_seen":"2026-11-20","last_seen":null,"link":"https://threatfox.abuse.ch/ioc/2/"}],"failures":[]}`
	if got := encode(t, f.Project(r)); !strings.HasSuffix(got, want) {
		t.Errorf("record\n got %s\nwant ...%s", got, want)
	}
	r.ThreatFoxIOCs = nil
	if got := encode(t, f.Project(r)); !strings.HasSuffix(got, `"threatfox_iocs":null,"failures":[]}`) {
		t.Errorf("failed: %s", got)
	}
	r.ThreatFoxIOCs = []ThreatFoxIOC{}
	if got := encode(t, f.Project(r)); !strings.HasSuffix(got, `"threatfox_iocs":[],"failures":[]}`) {
		t.Errorf("none: %s", got)
	}
	if got := encode(t, AllFields(false).Project(r)); strings.Contains(got, "threatfox") {
		t.Errorf("keyless: %s", got)
	}
}

// ---- the text ----

func tfRecord() Record {
	last := "2026-12-14"
	return Record{Address: "8.8.4.4", Hostnames: []string{"web.example.com"}, Kind: "public", Failures: []Failure{}, ThreatFoxIOCs: []ThreatFoxIOC{
		{Asset: "8.8.4.4", IOC: "8.8.4.4:443", IOCType: "ip:port", ThreatType: "botnet_cc", Malware: "Cobalt Strike", Confidence: 100,
			FirstSeen: "2026-12-01", LastSeen: &last, Link: "https://threatfox.abuse.ch/ioc/1/"},
		{Asset: "web.example.com", IOC: "http://web.example.com/\x1b[31mx", IOCType: "url", ThreatType: "payload_delivery", Malware: "Unknown malware",
			Confidence: 25, Compromised: true, FirstSeen: "2026-11-20", Link: "https://threatfox.abuse.ch/ioc/2/"},
	}}
}

func renderKeyed(t *testing.T, r Record, spec string, s layout.Stream) string {
	t.Helper()
	var b bytes.Buffer
	if err := Render(&b, []Projected{keyedFields(t, spec).Project(r)}, s); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// The ThreatFox section has one line per IOC with the asset, the IOC and what ThreatFox says, with
// control characters cleaned, and the same lines on a terminal without colour.
func TestRender_ThreatFoxSection(t *testing.T) {
	t.Parallel()
	lines := []string{
		"- 8.8.4.4: 8.8.4.4:443 (ip:port); botnet_cc; Cobalt Strike; confidence 100%; first seen 2026-12-01, last seen 2026-12-14; https://threatfox.abuse.ch/ioc/1/",
		"- web.example.com: http://web.example.com/",
		"(url); payload_delivery; Unknown malware; confidence 25%; compromised site; first seen 2026-11-20; https://threatfox.abuse.ch/ioc/2/",
	}
	for _, term := range []bool{false, true} {
		got := renderKeyed(t, tfRecord(), "threatfox_iocs", stream(term, palette.None, 400))
		got = strings.ReplaceAll(got, "\n  - ", "\n- ") // a terminal indents its rows
		if strings.Contains(got, "\x1b") {
			t.Errorf("terminal=%v: an escape reached the text: %q", term, got)
		}
		if !strings.Contains(got, "ThreatFox\n"+lines[0]+"\n") {
			t.Errorf("terminal=%v: text\n%s", term, got)
		}
		if !strings.Contains(got, lines[1]) || !strings.Contains(got, lines[2]) {
			t.Errorf("terminal=%v: the second IOC's line:\n%s", term, got)
		}
		if strings.Count(got, "\n- ") != 2 {
			t.Errorf("terminal=%v: want one line per IOC:\n%s", term, got)
		}
	}
}

// An empty list shows nothing, a failed search shows unknown under its heading, and an unselected
// field shows nothing.
func TestRender_ThreatFoxEmptyUnknownAndUnselected(t *testing.T) {
	t.Parallel()
	r := tfRecord()
	r.ThreatFoxIOCs = []ThreatFoxIOC{}
	if got := renderKeyed(t, r, "threatfox_iocs", stream(false, palette.None, 100)); strings.Contains(got, "ThreatFox") {
		t.Errorf("an empty list has a section:\n%s", got)
	}
	r.ThreatFoxIOCs = nil
	r.AddFailure(Failure{Source: SourceThreatFox, Code: clierr.UpstreamError, Message: "HTTP 500", Transient: true})
	got := renderKeyed(t, r, "threatfox_iocs", stream(false, palette.None, 100))
	if !strings.Contains(got, "ThreatFox\nunknown\n") || !strings.Contains(got, "Failures\n- threatfox: HTTP 500 (UPSTREAM_ERROR, transient)") {
		t.Errorf("a failed search:\n%s", got)
	}
	if got := renderKeyed(t, tfRecord(), "asn", stream(false, palette.None, 100)); strings.Contains(got, "ThreatFox") {
		t.Errorf("an unselected field has a section:\n%s", got)
	}
}

// A key refused in the body of a 200 answer latches ThreatFox as a 401 or 403 does, with one
// warning, so later searches do not send the refused key again.
func TestThreatFox_AKeyRefusedInTheBodyLatchesTheHost(t *testing.T) {
	t.Parallel()
	var warns []string
	tf := newTFHTTP()
	tf.all = &fakeReply{status: 200, body: `{"query_status":"unknown_auth_key"}`}
	s := newState(Config{ThirdParty: tf, Warn: func(m string) { warns = append(warns, m) }})
	if _, err := s.threatFoxSearch(t.Context(), "8.8.4.4"); err == nil {
		t.Fatal("a refused key gave no error")
	}
	_, err := s.threatFoxSearch(t.Context(), "8.8.4.5")
	var latched *latchedError
	if !errors.As(err, &latched) || !latched.keyRefused {
		t.Errorf("after a key refused in the body, err %v, want the key-refused latch", err)
	}
	if n := len(tf.searched()); n != 1 {
		t.Errorf("%d searches, want only the refused one", n)
	}
	if want := []string{"threatfox-api.abuse.ch refused the key: ThreatFox is not asked again in this call"}; !slices.Equal(warns, want) {
		t.Errorf("warnings %q, want %q", warns, want)
	}
}

// An IOC with no known first-seen date leaves the date out of its line rather than showing an
// empty one.
func TestRender_ThreatFoxWithoutAFirstSeenDate(t *testing.T) {
	t.Parallel()
	last := "2026-12-14"
	line := threatFoxLine(ThreatFoxIOC{Asset: "8.8.4.4", IOC: "8.8.4.4:443", IOCType: "ip:port", LastSeen: &last})
	if strings.Contains(line, "first seen") || !strings.Contains(line, "; last seen 2026-12-14") {
		t.Errorf("line %q", line)
	}
	if line := threatFoxLine(ThreatFoxIOC{Asset: "8.8.4.4", IOC: "8.8.4.4:443", IOCType: "ip:port"}); strings.Contains(line, "seen") {
		t.Errorf("line with no dates %q", line)
	}
}

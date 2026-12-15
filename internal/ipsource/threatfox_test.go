package ipsource_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/ipsource"
)

// threatFoxFake records every request and answers each with the same reply.
type threatFoxFake struct {
	mu   sync.Mutex
	resp egress.ThirdPartyResponse
	err  error
	got  []egress.ThirdPartyRequest
}

func (f *threatFoxFake) Do(_ context.Context, r egress.ThirdPartyRequest) (egress.ThirdPartyResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, r)
	return f.resp, f.err
}

// ioc builds an IOC with just the fields matching looks at.
func ioc(id, typ, value string) ipsource.IOC {
	return ipsource.IOC{ID: id, Type: typ, Value: value}
}

// ids lists the IOCs' ids in sorted order, so matches compare as sets.
func ids(iocs []ipsource.IOC) []string {
	out := make([]string, 0, len(iocs))
	for _, i := range iocs {
		out = append(out, i.ID)
	}
	slices.Sort(out)
	return out
}

// Each case that checks an IOC is left out also carries one that matches, so a matcher that
// returns nothing fails the case too.
func TestMatchThreatFoxAddr(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		addr string
		iocs []ipsource.IOC
		want []string
	}{
		{"ip:port with the same address on another port", "1.2.3.4",
			[]ipsource.IOC{ioc("1", "ip:port", "1.2.3.4:443"), ioc("2", "ip:port", "1.2.3.4:15987")},
			[]string{"1", "2"}},
		{"ip:port whose address only starts with the asset's is not a match", "1.2.3.4",
			[]ipsource.IOC{ioc("1", "ip:port", "1.2.3.45:80"), ioc("2", "ip:port", "11.2.3.4:80"),
				ioc("3", "ip:port", "1.2.3.4:80")},
			[]string{"3"}},
		{"URL whose host is the address with a port", "1.2.3.4",
			[]ipsource.IOC{ioc("1", "url", "http://1.2.3.4:8080/bins/x86"), ioc("2", "url", "http://1.2.3.45:8080/bins/x86")},
			[]string{"1"}},
		{"URL whose host is the address without a port", "180.93.63.2",
			[]ipsource.IOC{ioc("1", "url", "http://180.93.63.2/x86_64")},
			[]string{"1"}},
		{"URL with a bracketed IPv6 host", "2001:db8::1",
			[]ipsource.IOC{ioc("1", "url", "http://[2001:db8::1]:8080/x"), ioc("2", "url", "https://[2001:db8::1]/y"),
				ioc("3", "url", "http://[2001:db8::10]/z")},
			[]string{"1", "2"}},
		{"addresses compare as parsed addresses, not as text", "2001:db8::1",
			[]ipsource.IOC{ioc("1", "ip:port", "[2001:0db8:0:0::0001]:443"), ioc("2", "url", "http://[2001:DB8::1]/x")},
			[]string{"1", "2"}},
		{"unbracketed IPv6 ip:port splits at the last colon", "2001:db8::1",
			[]ipsource.IOC{ioc("1", "ip:port", "2001:db8::1:443")},
			[]string{"1"}},
		{"URL naming the address only in its path is not a match", "1.2.3.4",
			[]ipsource.IOC{ioc("1", "url", "http://evil.example.net/1.2.3.4/x"), ioc("2", "url", "http://1.2.3.4/x")},
			[]string{"2"}},
		{"hash IOCs are ignored", "1.2.3.4",
			[]ipsource.IOC{ioc("1", "sha256_hash", "1.2.3.4:80"), ioc("2", "md5_hash", "http://1.2.3.4/x"),
				ioc("3", "ip:port", "1.2.3.4:80")},
			[]string{"3"}},
		{"domain and URL IOCs naming a hostname are not address matches", "1.2.3.4",
			[]ipsource.IOC{ioc("1", "domain", "example.com"), ioc("2", "url", "http://example.com/1.2.3.4"),
				ioc("3", "ip:port", "1.2.3.4:80")},
			[]string{"3"}},
		{"IOCs are deduplicated by id", "1.2.3.4",
			[]ipsource.IOC{ioc("7", "ip:port", "1.2.3.4:80"), ioc("7", "ip:port", "1.2.3.4:80"), ioc("8", "url", "http://1.2.3.4/")},
			[]string{"7", "8"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := ipsource.MatchThreatFoxAddr(c.iocs, netip.MustParseAddr(c.addr))
			if g := ids(got); !slices.Equal(g, c.want) {
				t.Errorf("MatchThreatFoxAddr(%s) matched ids %q; want %q", c.addr, g, c.want)
			}
		})
	}
}

func TestMatchThreatFoxHost(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		host string
		iocs []ipsource.IOC
		want []string
	}{
		{"domain equal to the hostname", "example.com",
			[]ipsource.IOC{ioc("1", "domain", "example.com")},
			[]string{"1"}},
		{"domain in upper case or with a trailing dot", "example.com",
			[]ipsource.IOC{ioc("1", "domain", "EXAMPLE.Com"), ioc("2", "domain", "example.com.")},
			[]string{"1", "2"}},
		{"asset name in upper case or with a trailing dot", "Example.COM.",
			[]ipsource.IOC{ioc("1", "domain", "example.com"), ioc("2", "url", "https://example.com/x")},
			[]string{"1", "2"}},
		{"URL whose host is the hostname, any case, port or trailing dot", "example.com",
			[]ipsource.IOC{ioc("1", "url", "https://example.com/payload"), ioc("2", "url", "http://EXAMPLE.COM:8080/x"),
				ioc("3", "url", "http://example.com./y")},
			[]string{"1", "2", "3"}},
		{"URL naming the hostname only in its path is not a match", "example.com",
			[]ipsource.IOC{ioc("1", "url", "https://raw.githubusercontent.com/u/example.com/main/x"),
				ioc("2", "url", "http://evil.example.net/?u=example.com"), ioc("3", "url", "https://example.com/x")},
			[]string{"3"}},
		{"URL naming the hostname only in its user info is not a match", "example.com",
			[]ipsource.IOC{ioc("1", "url", "http://example.com@evil.example.net/x"), ioc("2", "domain", "example.com")},
			[]string{"2"}},
		{"names that only contain the hostname are not matches", "example.com",
			[]ipsource.IOC{ioc("1", "domain", "evil-example.com"), ioc("2", "domain", "sub.example.com"),
				ioc("3", "url", "http://sub.example.com/x"), ioc("4", "domain", "example.com.evil.net"),
				ioc("5", "domain", "example.com")},
			[]string{"5"}},
		{"hash IOCs are ignored", "example.com",
			[]ipsource.IOC{ioc("1", "md5_hash", "example.com"), ioc("2", "sha1_hash", "https://example.com/x"),
				ioc("3", "domain", "example.com")},
			[]string{"3"}},
		{"IOCs are deduplicated by id", "example.com",
			[]ipsource.IOC{ioc("9", "domain", "example.com"), ioc("9", "domain", "example.com"), ioc("10", "url", "http://example.com/")},
			[]string{"10", "9"}},
		{"IOCs without an id are each kept", "example.com",
			[]ipsource.IOC{ioc("", "domain", "example.com"), ioc("", "url", "http://example.com/")},
			[]string{"", ""}},
		{"URL that does not parse still names its host", "example.com",
			[]ipsource.IOC{ioc("1", "url", "http://example.com/a%zz"), ioc("2", "url", "http://user@EXAMPLE.com:8080/%"),
				ioc("3", "url", "http://evil.example.net/%zz?u=example.com")},
			[]string{"1", "2"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := ipsource.MatchThreatFoxHost(c.iocs, c.host)
			if g := ids(got); !slices.Equal(g, c.want) {
				t.Errorf("MatchThreatFoxHost(%q) matched ids %q; want %q", c.host, g, c.want)
			}
		})
	}
}

// threatFoxOK is an "ok" reply carrying every field ThreatFox sends for an IOC.
const threatFoxOK = `{"query_status":"ok","data":[
{"id":"1640231","ioc":"1.2.3.4:15987","threat_type":"botnet_cc","threat_type_desc":"Indicator that identifies a botnet command&control server (C&C)",
 "ioc_type":"ip:port","ioc_type_desc":"ip:port combination that is used for botnet Command&control (C&C)",
 "malware":"elf.mozi","malware_printable":"Mozi","malware_alias":null,"malware_malpedia":"https://malpedia.caad.fkie.fraunhofer.de/details/elf.mozi",
 "confidence_level":100,"is_compromised":false,"first_seen":"2026-12-15 03:49:59 UTC","last_seen":null,
 "reference":null,"reporter":"abuse_ch","tags":["Mozi"]},
{"id":"1500002","ioc":"https://example.com/payload.bin","threat_type":"payload_delivery","threat_type_desc":"Indicator that identifies a malware distribution server (payload delivery)",
 "ioc_type":"url","ioc_type_desc":"URL that is used for payload delivery",
 "malware":"unknown","malware_printable":"Unknown malware","malware_alias":null,"malware_malpedia":null,
 "confidence_level":50,"is_compromised":true,"first_seen":"2026-07-01 23:59:59 UTC","last_seen":"2026-11-30 00:00:01 UTC",
 "reference":"https://example.net/report","reporter":"someone","tags":null}
]}`

func TestParseThreatFox_OK(t *testing.T) {
	t.Parallel()
	got, err := ipsource.ParseThreatFox([]byte(threatFoxOK))
	// Sorted by id: the order the parser returns them in is not part of the contract.
	want := []ipsource.IOC{
		{ID: "1500002", Value: "https://example.com/payload.bin", Type: "url", ThreatType: "payload_delivery",
			Malware: "Unknown malware", Confidence: 50, Compromised: true, FirstSeen: "2026-07-01", LastSeen: "2026-11-30"},
		{ID: "1640231", Value: "1.2.3.4:15987", Type: "ip:port", ThreatType: "botnet_cc", Malware: "Mozi",
			Confidence: 100, Compromised: false, FirstSeen: "2026-12-15", LastSeen: ""},
	}
	slices.SortFunc(got, func(a, b ipsource.IOC) int { return strings.Compare(a.ID, b.ID) })
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("ParseThreatFox = %+v, %v; want %+v", got, err, want)
	}
}

func TestParseThreatFox_Statuses(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, body string
		fail       bool
	}{
		{"no_result is no IOCs", `{"query_status":"no_result","data":"Your search did not yield any results"}`, false},
		{"unknown_auth_key is an error", `{"query_status":"unknown_auth_key"}`, true},
		{"illegal_search_term is an error", `{"query_status":"illegal_search_term","data":"Your search term is not valid"}`, true},
		{"unknown_operation is an error", `{"query_status":"unknown_operation"}`, true},
		{"no_json is an error", `{"query_status":"no_json"}`, true},
		{"a body that is not JSON is an error", `<html><body>Bad gateway</body></html>`, true},
		{"a cut-off body is an error", `{"query_status":"ok","data":[{"id":"1","ioc":"1.2.3.4:80"`, true},
		{"an empty body is an error", ``, true},
		{"ok whose data is not a list is an error", `{"query_status":"ok","data":"oops"}`, true},
		{"a body without a status is an error", `{"data":[]}`, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := ipsource.ParseThreatFox([]byte(c.body))
			if (err != nil) != c.fail || len(got) != 0 {
				t.Errorf("ParseThreatFox = %+v, %v; want error=%v and no IOCs", got, err, c.fail)
			}
		})
	}
}

func TestThreatFoxTerms(t *testing.T) {
	t.Parallel()
	addrs := []struct{ in, want string }{
		{"1.2.3.4", "1.2.3.4"},
		{"2001:0DB8:0000:0000::0001", "2001:db8::1"},
	}
	for _, c := range addrs {
		if got := ipsource.ThreatFoxAddrTerm(netip.MustParseAddr(c.in)); got != c.want {
			t.Errorf("ThreatFoxAddrTerm(%s) = %q; want %q", c.in, got, c.want)
		}
	}
	hosts := []struct{ in, want string }{
		{"evil.example.com", "evil.example.com"},
		{"Evil.Example.COM.", "evil.example.com"},
	}
	for _, c := range hosts {
		if got := ipsource.ThreatFoxHostTerm(c.in); got != c.want {
			t.Errorf("ThreatFoxHostTerm(%q) = %q; want %q", c.in, got, c.want)
		}
	}
}

// checkThreatFoxRequest checks r is the keyed wildcard search for term.
func checkThreatFoxRequest(t *testing.T, r egress.ThirdPartyRequest, term string) {
	t.Helper()
	if r.Method != http.MethodPost || r.URL != "https://threatfox-api.abuse.ch/api/v1/" || r.KeySource != "abusech" {
		t.Errorf("request = %s %s with key source %q; want POST https://threatfox-api.abuse.ch/api/v1/ with abusech",
			r.Method, r.URL, r.KeySource)
	}
	var body map[string]any
	if err := json.Unmarshal(r.Body, &body); err != nil {
		t.Fatalf("request body %q is not JSON: %v", r.Body, err)
	}
	want := map[string]any{"query": "search_ioc", "search_term": term, "exact_match": false}
	if len(body) != len(want) || body["query"] != want["query"] || body["search_term"] != want["search_term"] ||
		body["exact_match"] != want["exact_match"] {
		t.Errorf("request body = %s; want %v", r.Body, want)
	}
}

func TestThreatFoxRequest(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, term, want string }{
		{"IPv4 address", ipsource.ThreatFoxAddrTerm(netip.MustParseAddr("1.2.3.4")), "1.2.3.4"},
		{"IPv6 address", ipsource.ThreatFoxAddrTerm(netip.MustParseAddr("2001:db8:0::0001")), "2001:db8::1"},
		{"hostname", ipsource.ThreatFoxHostTerm("Evil.Example.com."), "evil.example.com"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if c.term != c.want {
				t.Errorf("term = %q; want %q", c.term, c.want)
			}
			checkThreatFoxRequest(t, ipsource.ThreatFoxRequest(c.term), c.want)
		})
	}
}

func TestIOCLink(t *testing.T) {
	t.Parallel()
	if got := (ipsource.IOC{ID: "1640231"}).Link(); got != "https://threatfox.abuse.ch/ioc/1640231/" {
		t.Errorf("Link = %q; want https://threatfox.abuse.ch/ioc/1640231/", got)
	}
}

func TestThreatFoxSearch(t *testing.T) {
	t.Parallel()
	for _, term := range []string{"1.2.3.4", "example.com"} {
		f := &threatFoxFake{resp: ok(threatFoxOK)}
		got, err := ipsource.ThreatFoxSearch(context.Background(), f, term)
		if err != nil || !slices.Equal(ids(got), []string{"1500002", "1640231"}) {
			t.Errorf("ThreatFoxSearch(%q) = %+v, %v; want the two parsed IOCs", term, got, err)
		}
		if len(f.got) != 1 {
			t.Fatalf("ThreatFoxSearch(%q) sent %d requests; want 1", term, len(f.got))
		}
		checkThreatFoxRequest(t, f.got[0], term)
	}
}

func TestThreatFoxSearch_Statuses(t *testing.T) {
	t.Parallel()
	boom := errors.New("connection reset")
	cases := []struct {
		name     string
		resp     egress.ThirdPartyResponse
		err      error
		fail     bool
		quota    bool
		rejected bool
	}{
		{"no_result is no IOCs", ok(`{"query_status":"no_result","data":"Your search did not yield any results"}`), nil, false, false, false},
		{"illegal_search_term is an error", ok(`{"query_status":"illegal_search_term"}`), nil, true, false, false},
		{"unreadable body is an error", ok(`<html>oops</html>`), nil, true, false, false},
		{"429 is the quota", egress.ThirdPartyResponse{Status: 429}, nil, true, true, false},
		{"401 is a rejected key", egress.ThirdPartyResponse{Status: 401}, nil, true, false, true},
		{"403 is a rejected key", egress.ThirdPartyResponse{Status: 403, Body: []byte(`{"query_status":"unknown_auth_key"}`)}, nil, true, false, true},
		{"500 is an error", egress.ThirdPartyResponse{Status: 500}, nil, true, false, false},
		{"404 is an error", egress.ThirdPartyResponse{Status: 404}, nil, true, false, false},
		{"transport error", egress.ThirdPartyResponse{}, boom, true, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := &threatFoxFake{resp: c.resp, err: c.err}
			got, err := ipsource.ThreatFoxSearch(context.Background(), f, "1.2.3.4")
			if len(f.got) != 1 {
				t.Fatalf("sent %d requests; want 1", len(f.got))
			}
			if (err != nil) != c.fail || errors.Is(err, egress.ErrQuota) != c.quota ||
				errors.Is(err, ipsource.ErrKeyRejected) != c.rejected || len(got) != 0 {
				t.Errorf("ThreatFoxSearch = %+v, %v; want error=%v quota=%v rejected=%v and no IOCs",
					got, err, c.fail, c.quota, c.rejected)
			}
			if c.err != nil && !errors.Is(err, c.err) {
				t.Errorf("err = %v; want it to wrap %v", err, c.err)
			}
			if c.quota {
				var rl *ipsource.RateLimitedError
				if !errors.As(err, &rl) || rl.Host != ipsource.ThreatFoxHost {
					t.Errorf("err = %v; want a RateLimitedError naming %s", err, ipsource.ThreatFoxHost)
				}
			}
		})
	}
}

// A 200 answer that says the key is unknown is a refusal of the key, like a 401 or 403.
func TestParseThreatFox_UnknownAuthKeyIsKeyRejected(t *testing.T) {
	t.Parallel()
	if _, err := ipsource.ParseThreatFox([]byte(`{"query_status":"unknown_auth_key"}`)); !errors.Is(err, ipsource.ErrKeyRejected) {
		t.Errorf("ParseThreatFox = %v, want ErrKeyRejected", err)
	}
}

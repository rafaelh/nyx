package threatfox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// fakeThirdParty answers every request with one status and body, and keeps the requests.
type fakeThirdParty struct {
	status int
	body   string
	got    []egress.ThirdPartyRequest
}

func (f *fakeThirdParty) Do(_ context.Context, r egress.ThirdPartyRequest) (egress.ThirdPartyResponse, error) {
	f.got = append(f.got, r)
	return egress.ThirdPartyResponse{Status: f.status, Body: []byte(f.body)}, nil
}

const listed = `{"query_status":"ok","data":[
 {"id":"11","ioc":"203.0.113.7:4444","ioc_type":"ip:port","threat_type":"botnet_cc","malware_printable":"Mozi","confidence_level":90,"is_compromised":false,"first_seen":"2026-10-05 03:49:59 UTC","last_seen":null},
 {"id":"12","ioc":"203.0.113.70:80","ioc_type":"ip:port","threat_type":"botnet_cc","malware_printable":"Mozi","confidence_level":90,"is_compromised":false,"first_seen":"2026-10-05 03:49:59 UTC","last_seen":null},
 {"id":"13","ioc":"http://App.Example.com./x","ioc_type":"url","threat_type":"payload_delivery","malware_printable":"Unknown malware","confidence_level":40,"is_compromised":true,"first_seen":"2026-10-06 23:59:59 UTC","last_seen":"2026-10-07 00:00:00 UTC"},
 {"id":"14","ioc":"app.example.com","ioc_type":"domain","threat_type":"botnet_cc","malware_printable":"Mozi","confidence_level":75,"is_compromised":false,"first_seen":"2026-10-05 03:49:59 UTC","last_seen":null},
 {"id":"15","ioc":"d41d8cd98f00b204e9800998ecf8427e","ioc_type":"md5_hash","threat_type":"payload","malware_printable":"Mozi","confidence_level":75,"is_compromised":false,"first_seen":"2026-10-05 03:49:59 UTC","last_seen":null}]}`

func runJob(t *testing.T, a asset, status int, body string) ([]run.Observation, *fakeThirdParty, error) {
	t.Helper()
	f := &fakeThirdParty{status: status, body: body}
	key := "host|"
	if a.typ == kinds.ThreatFoxAssetIP {
		key = "ip|"
	}
	obs, err := New().Run(context.Background(), run.Job{Key: key + a.text, Input: a}, egress.Clients{ThirdParty: f})
	return obs, f, err
}

// An address keeps the ip:port IOC of its own address and nothing a partial match or a hash
// brings, and one search is sent, with the address as the wildcard search term.
func TestRun_AddressStoresItsOwnIOCs(t *testing.T) {
	t.Parallel()
	obs, f, err := runJob(t, asset{typ: kinds.ThreatFoxAssetIP, text: "203.0.113.7", addr: netip.MustParseAddr("203.0.113.7")}, 200, listed)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Kind != "threatfox_ioc" || obs[0].Key != "203.0.113.7|11" {
		t.Fatalf("observations = %+v, want only 203.0.113.7|11", obs)
	}
	if obs[0].Attrs["asset"] != "203.0.113.7" || obs[0].Attrs["asset_type"] != "ip" || obs[0].Attrs["ioc"] != "203.0.113.7:4444" ||
		obs[0].Attrs["first_seen"] != "2026-10-05" || obs[0].Attrs["last_seen"] != "" || obs[0].Attrs["malware"] != "Mozi" ||
		obs[0].Attrs["confidence_level"] != float64(90) || obs[0].Attrs["is_compromised"] != false || obs[0].Attrs["threat_type"] != "botnet_cc" {
		t.Errorf("attrs = %v", obs[0].Attrs)
	}
	if len(f.got) != 1 || f.got[0].Method != http.MethodPost || f.got[0].KeySource != "abusech" {
		t.Fatalf("requests = %+v", f.got)
	}
	var body map[string]any
	if err := json.Unmarshal(f.got[0].Body, &body); err != nil || body["search_term"] != "203.0.113.7" || body["exact_match"] != false {
		t.Errorf("body = %s (%v)", f.got[0].Body, err)
	}
}

// A hostname keeps its domain IOC and the URL IOC on its host, ignoring case and a trailing dot.
func TestRun_HostnameStoresItsOwnIOCs(t *testing.T) {
	t.Parallel()
	obs, _, err := runJob(t, asset{typ: kinds.ThreatFoxAssetHostname, text: "app.example.com"}, 200, listed)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, o := range obs {
		keys = append(keys, o.Key)
	}
	if len(keys) != 2 || keys[0] != "app.example.com|13" || keys[1] != "app.example.com|14" {
		t.Errorf("keys = %v, want app.example.com|13 and |14", keys)
	}
	if obs[0].Attrs["last_seen"] != "2026-10-07" || obs[0].Attrs["is_compromised"] != true || obs[0].Attrs["asset_type"] != "hostname" {
		t.Errorf("attrs = %v", obs[0].Attrs)
	}
}

// No result completes with nothing; a refused key or a rate limit aborts the procedure; other
// failures, and an answer that is not a result, fail the job only.
func TestRun_Outcomes(t *testing.T) {
	t.Parallel()
	a := asset{typ: kinds.ThreatFoxAssetHostname, text: "app.example.com"}
	noResult := `{"query_status":"no_result","data":"Your search did not yield any results"}`
	if obs, _, err := runJob(t, a, 200, noResult); err != nil || len(obs) != 0 {
		t.Errorf("no result gave %v, %v, want nothing and no error", obs, err)
	}
	if _, _, err := runJob(t, a, 403, `{"query_status":"unknown_auth_key"}`); !errors.Is(err, run.ErrKeyRejected) {
		t.Errorf("403 gave %v, want a rejected key", err)
	}
	if _, _, err := runJob(t, a, 401, `{"error":"no key"}`); !errors.Is(err, run.ErrKeyRejected) {
		t.Errorf("401 gave %v, want a rejected key", err)
	}
	if _, _, err := runJob(t, a, 429, "Too Many Requests"); !errors.Is(err, run.ErrAbortProcedure) {
		t.Errorf("429 gave %v, want the procedure aborted", err)
	}
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"500":               {500, "Internal Server Error"},
		"unknown_operation": {200, `{"query_status":"unknown_operation"}`},
		"illegal term":      {200, `{"query_status":"illegal_search_term"}`},
		"not JSON":          {200, `<html>`},
	} {
		_, _, err := runJob(t, a, tc.status, tc.body)
		if err == nil || errors.Is(err, run.ErrAbortProcedure) {
			t.Errorf("%s gave %v, want a failure of the job alone", name, err)
		}
	}
}

// The procedure needs the abusech key, contacts only ThreatFox and has no budget.
func TestDescribe(t *testing.T) {
	t.Parallel()
	p := New()
	if d := p.Describe(); d.Key != "abusech" || d.KeyOptional || d.Does == "" {
		t.Errorf("Describe = %+v", d)
	}
	if got := p.Sources(); len(got) != 1 || got[0] != "threatfox-api.abuse.ch" {
		t.Errorf("Sources = %v", got)
	}
	if p.Contact() != run.ThirdParty || p.Name() != "threatfox" {
		t.Errorf("contact %v, name %q", p.Contact(), p.Name())
	}
	if _, ok := any(p).(run.Budgeted); ok {
		t.Error("the procedure has a budget")
	}
}

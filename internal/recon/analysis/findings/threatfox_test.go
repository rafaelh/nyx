package findings_test

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// iocRec is a current threatfox_ioc record of an asset.
func iocRec(asset, assetType, id, value, typ, malware string, confidence int, compromised bool, first, last string) store.Record {
	a := kinds.ThreatFoxIOCAttrs{Asset: asset, AssetType: assetType, ID: id, IOC: value, IOCType: typ, ThreatType: "botnet_cc",
		Malware: malware, Confidence: confidence, IsCompromised: compromised, FirstSeen: first, LastSeen: last}
	o := kinds.ThreatFoxIOC.Obs(a)
	return store.Record{Kind: o.Kind, Key: o.Key, Current: true, Attrs: o.Attrs}
}

// ioc adds a current threatfox_ioc record to the world, and hostRec a current hostname record.
func (w *abusiveWorld) ioc(r store.Record) {
	w.recs["threatfox_ioc"] = append(w.recs["threatfox_ioc"], r)
}

func (w *abusiveWorld) hostRec(name string) {
	w.recs["hostname"] = append(w.recs["hostname"], rec("hostname", name))
}

// docPublic counts the documentation ranges the fixtures use as public, as a test's egress does,
// and leaves private and loopback addresses non-public.
func docPublic(a netip.Addr) bool { return !a.IsPrivate() && !a.IsLoopback() }

func (w *abusiveWorld) threatFox(t *testing.T) map[string]findings.Finding {
	t.Helper()
	out := map[string]findings.Finding{}
	in := w.input(t)
	in.Public, in.Roots = docPublic, []string{"example.com"}
	for _, f := range derive(in) {
		if f.Category == findings.ThreatFox {
			out[f.Target] = f
		}
	}
	return out
}

// A finding lists an asset's IOCs in first-seen then id order, with a value's ";" encoded, and
// names the IOC records as evidence.
func TestThreatFox_FindingListsIOCsInOrder(t *testing.T) {
	t.Parallel()
	w := newAbusiveWorld()
	w.host("app.example.com", "203.0.113.9")
	w.ioc(iocRec("203.0.113.9", "ip", "20", "203.0.113.9:4444", "ip:port", "Mozi", 100, false, "2026-10-20", "2026-10-31"))
	w.ioc(iocRec("203.0.113.9", "ip", "9", "http://203.0.113.9/a;b", "url", "Unknown malware", 50, true, "2026-10-01", ""))
	w.ioc(iocRec("203.0.113.9", "ip", "10", "http://203.0.113.9/c", "url", "Cobalt; Strike", 75, false, "2026-10-01", "2026-10-15"))
	got := w.threatFox(t)
	f, ok := got["203.0.113.9"]
	if !ok || len(got) != 1 {
		t.Fatalf("findings = %v, want one for 203.0.113.9", got)
	}
	if f.Type != "ioc" || f.Severity != findings.High || f.Key() != "threatfox|ioc|203.0.113.9" {
		t.Errorf("finding = %s %s %s", f.Key(), f.Type, f.Severity)
	}
	want := map[string][]string{
		"ioc":              {"http://203.0.113.9/a%3Bb", "http://203.0.113.9/c", "203.0.113.9:4444"},
		"ioc_type":         {"url", "url", "ip:port"},
		"malware":          {"Unknown malware", "Cobalt%3B Strike", "Mozi"},
		"confidence_level": {"50", "75", "100"},
		"is_compromised":   {"yes", "no", "no"},
		"ioc_first_seen":   {"2026-10-01", "2026-10-01", "2026-10-20"},
		"ioc_last_seen":    {"unknown", "2026-10-15", "2026-10-31"},
		"link":             {"https://threatfox.abuse.ch/ioc/9/", "https://threatfox.abuse.ch/ioc/10/", "https://threatfox.abuse.ch/ioc/20/"},
	}
	for k, w := range want {
		if g := strs(f.Attrs[k]); !slices.Equal(g, w) {
			t.Errorf("%s = %q, want %q", k, g, w)
		}
	}
	if f.Attrs["asset"] != "203.0.113.9" || f.Attrs["asset_type"] != "ip" {
		t.Errorf("asset = %v (%v)", f.Attrs["asset"], f.Attrs["asset_type"])
	}
	if len(f.Evidence) != 3 {
		t.Errorf("evidence = %v, want the three IOC records", f.Evidence)
	}
	if text := f.FoundText(); text != "address 203.0.113.9 listed by ThreatFox (3 IOCs)" {
		t.Errorf("found text = %q", text)
	}
}

// Only the assets the check asks about now keep a finding: one excluded, out of scope or on shared
// infrastructure, or a hostname that is neither recorded nor a root, has none.
func TestThreatFox_FindingKeptOnlyForCurrentAssets(t *testing.T) {
	t.Parallel()
	w := newAbusiveWorld()
	w.excl = []string{"ex.example.com"}
	w.host("app.example.com", "203.0.113.9")
	w.hostRec("app.example.com")
	w.host("cdn.example.com", "104.16.0.5")
	w.owner("104.16.0.5", 13335)
	w.host("ex.example.com", "203.0.113.80")
	w.hostRec("ex.example.com")
	for _, a := range []struct{ asset, typ string }{
		{"203.0.113.9", "ip"}, {"104.16.0.5", "ip"}, {"203.0.113.80", "ip"}, {"192.0.2.20", "ip"}, {"10.0.0.5", "ip"},
		{"app.example.com", "hostname"}, {"cdn.example.com", "hostname"}, {"ex.example.com", "hostname"},
		{"example.com", "hostname"}, {"gone.example.com", "hostname"}, {"cand.other.org", "hostname"},
	} {
		w.ioc(iocRec(a.asset, a.typ, "1", a.asset, "domain", "Mozi", 75, false, "2026-10-01", ""))
	}
	w.host("cdn.example.com") // its addresses came above; the host is in scope with no hostname record
	got := w.threatFox(t)
	var assets []string
	for a := range got {
		assets = append(assets, a)
	}
	slices.Sort(assets)
	if want := []string{"203.0.113.9", "app.example.com", "example.com"}; !slices.Equal(assets, want) {
		t.Errorf("findings for %v, want %v", assets, want)
	}
}

// With no IOC records there are no findings, and a record that is not current gives none.
func TestThreatFox_NoCurrentRecordsNoFindings(t *testing.T) {
	t.Parallel()
	w := newAbusiveWorld()
	w.host("app.example.com", "203.0.113.9")
	if got := w.threatFox(t); len(got) != 0 {
		t.Errorf("findings = %v, want none", got)
	}
	r := iocRec("203.0.113.9", "ip", "1", "203.0.113.9:80", "ip:port", "Mozi", 75, false, "2026-10-01", "")
	r.Current = false
	w.ioc(r)
	if got := w.threatFox(t); len(got) != 0 {
		t.Errorf("findings = %v, want none for a record that is not current", got)
	}
}

// The addresses to ask about are the abusive-check addresses less non-public and shared ones.
func TestThreatFoxAddrs_LeavesOutNonPublicAndShared(t *testing.T) {
	t.Parallel()
	w := newAbusiveWorld()
	w.host("app.example.com", "203.0.113.9")
	w.host("cdn.example.com", "104.16.0.5")
	w.owner("104.16.0.5", 13335)
	w.host("lan.example.com", "10.0.0.5")
	in := w.input(t)
	got := findings.ThreatFoxAddrs(in.Scope, in.Inv, nil, nil, docPublic)
	if want := []netip.Addr{ip("203.0.113.9")}; !slices.Equal(got, want) {
		t.Errorf("addresses = %v, want %v", got, want)
	}
	if plain := findings.ThreatFoxAddrs(in.Scope, in.Inv, nil, nil, nil); len(plain) != 0 {
		t.Errorf("addresses by addrkind alone = %v, want none: documentation ranges are not public", plain)
	}
	all := findings.AbusiveAddrs(in.Scope, in.Inv, nil, nil)
	if want := []netip.Addr{ip("10.0.0.5"), ip("104.16.0.5"), ip("203.0.113.9")}; !slices.Equal(all, want) {
		t.Errorf("abusive-check addresses = %v, want %v", all, want)
	}
}

// The hostnames to ask about are the in-scope current names and roots, normalised and once each,
// without wildcard patterns, exclusions or names that are not current.
func TestThreatFoxHosts_NormalisedDedupedAndInScope(t *testing.T) {
	t.Parallel()
	w := newAbusiveWorld()
	w.excl = []string{"ex.example.com"}
	in := w.input(t)
	old := rec("hostname", "old.example.com")
	old.Current = false
	recs := []store.Record{rec("hostname", "App.Example.com."), rec("hostname", "app.example.com"), rec("hostname", "*.example.com"),
		rec("hostname", "ex.example.com"), rec("hostname", "cand.other.org"), old}
	got := findings.ThreatFoxHosts(in.Scope, recs, []string{"Example.com", "app.example.com", "ex.example.com"})
	if want := []string{"app.example.com", "example.com"}; !slices.Equal(got, want) {
		t.Errorf("hostnames = %v, want %v", got, want)
	}
}

// A finding no longer derived still has its row in the risk file, with its asset and type read
// from its key, and a current one lists its lists under the file's columns.
func TestThreatFox_RiskFile(t *testing.T) {
	t.Parallel()
	w := newAbusiveWorld()
	w.host("app.example.com", "203.0.113.9")
	w.ioc(iocRec("203.0.113.9", "ip", "7", "203.0.113.9:80", "ip:port", "Mozi", 75, true, "2026-10-01", ""))
	f := w.threatFox(t)["203.0.113.9"]
	var file findings.File
	for _, x := range findings.Files() {
		if x.Name == "risk-threatfox.csv" {
			file = x
		}
	}
	if want := []string{"severity", "asset", "asset_type", "ioc", "ioc_type", "threat_type", "malware", "confidence_level",
		"is_compromised", "ioc_first_seen", "ioc_last_seen", "link"}; !slices.Equal(file.Columns, want) {
		t.Fatalf("columns = %v, want %v", file.Columns, want)
	}
	stored, _ := json.Marshal(f.Attrs)
	var attrs map[string]any
	if err := json.Unmarshal(stored, &attrs); err != nil {
		t.Fatal(err)
	}
	current := store.Record{Kind: "finding", Key: f.Key(), Current: true, Attrs: attrs}
	goneIP := store.Record{Kind: "finding", Key: "threatfox|ioc|203.0.113.77"}
	goneHost := store.Record{Kind: "finding", Key: "threatfox|ioc|old.example.com"}
	rows := file.Rows(findings.Listing{Records: map[string][]store.Record{"finding": {current, goneIP, goneHost}}})
	if len(rows) != 3 {
		t.Fatalf("%d rows, want 3", len(rows))
	}
	if got := strings.Join(rows[0].Cells, "|"); got != "high|203.0.113.9|ip|203.0.113.9:80|ip:port|botnet_cc|Mozi|75|yes|2026-10-01|unknown|https://threatfox.abuse.ch/ioc/7/" {
		t.Errorf("current row = %q", got)
	}
	if got := rows[1].Cells[:3]; !slices.Equal(got, []string{"", "203.0.113.77", "ip"}) {
		t.Errorf("gone address row = %q", got)
	}
	if got := rows[2].Cells[:3]; !slices.Equal(got, []string{"", "old.example.com", "hostname"}) {
		t.Errorf("gone hostname row = %q", got)
	}
}

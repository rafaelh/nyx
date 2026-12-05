package procedures_test

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// The geolocation and internetdb procedures, and rdns's lookups outside the in-scope netblocks,
// against loopback RIPEstat and InternetDB fakes. These ask about public addresses only, so the
// tests use public ones; --passive keeps nyx from contacting them.

// ipDetailWorld answers RIPEstat and InternetDB by address. An address with no answer is a 404.
type ipDetailWorld struct {
	*world
	mu       sync.Mutex
	geo, idb map[string]string // address -> response body
	idbCode  int               // when set, InternetDB answers every request with this status
}

func newIPDetail(t *testing.T, hosts ...string) *ipDetailWorld {
	t.Helper()
	x := &ipDetailWorld{world: newWorld(t), geo: map[string]string{}, idb: map[string]string{}}
	var names []string
	for _, h := range hosts {
		name, addr, _ := strings.Cut(h, "=")
		names = append(names, name+".example.com")
		x.dns.A(name+".example.com", addr)
	}
	x.crtsh(map[string][]string{"example.com": names}, nil)
	x.handle("stat.ripe.net", func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/data/maxmind-geo-lite/data.json" {
			http.NotFound(rw, r)
			return
		}
		x.reply(rw, r, x.geo, r.URL.Query().Get("resource"))
	})
	x.handle("internetdb.shodan.io", func(rw http.ResponseWriter, r *http.Request) {
		x.mu.Lock()
		code := x.idbCode
		x.mu.Unlock()
		if code != 0 {
			http.Error(rw, "no", code)
			return
		}
		x.reply(rw, r, x.idb, strings.TrimPrefix(r.URL.Path, "/"))
	})
	return x
}

func (x *ipDetailWorld) reply(rw http.ResponseWriter, r *http.Request, bodies map[string]string, addr string) {
	x.mu.Lock()
	body, ok := bodies[addr]
	x.mu.Unlock()
	if !ok {
		http.NotFound(rw, r)
		return
	}
	_, _ = rw.Write([]byte(body))
}

func (x *ipDetailWorld) set(m map[string]string, addr, body string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	m[addr] = body
}

func (x *ipDetailWorld) setIDBCode(code int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.idbCode = code
}

// located is a RIPEstat answer placing the address in one city.
func located(country, city string) string {
	return `{"status":"ok","data":{"located_resources":[{"locations":[{"country":"` + country + `","city":"` + city + `","covered_percentage":100}]}]}}`
}

// asked are the addresses RIPEstat's geolocation and InternetDB were asked about, sorted.
func (x *ipDetailWorld) asked() (geo, idb []string) {
	for _, r := range x.requests("stat.ripe.net") {
		if r.path() == "/data/maxmind-geo-lite/data.json" {
			q, _, _ := strings.Cut(strings.TrimPrefix(r.query(), "resource="), "&")
			geo = append(geo, q)
		}
	}
	for _, r := range x.requests("internetdb.shodan.io") {
		idb = append(idb, strings.TrimPrefix(r.path(), "/"))
	}
	slices.Sort(geo)
	slices.Sort(idb)
	return geo, idb
}

func (x *ipDetailWorld) scan(args ...string) int {
	x.t.Helper()
	return x.run(rootArgs(append([]string{"--no-permutations"}, args...))...)
}

func (x *ipDetailWorld) ipRow(addr string) map[string]string {
	return clitest.Find(x.table(clitest.Engagement, "ips.csv"), "ip", addr)
}

// An unshared public address gets its location, InternetDB's tags, CPEs and CVE IDs, and its PTR
// names in its ips.csv row, each asked once per engagement. A PTR name of an address outside the
// in-scope netblocks is no hostname of the target's.
func TestIPDetail_FillsTheAddressRow(t *testing.T) {
	t.Parallel()
	x := newIPDetail(t, "app=8.8.4.4")
	x.owner("8.8.4.4", 64501, "EXAMPLE-NET")
	x.set(x.geo, "8.8.4.4", located("AU", "Sydney"))
	x.set(x.idb, "8.8.4.4", `{"ip":"8.8.4.4","ports":[443],"hostnames":[],"tags":["self-signed","cloud"],"cpes":["cpe:/a:nginx:nginx"],"vulns":["CVE-2021-23017"]}`)
	x.dns.PTR("8.8.4.4", "host-8-8-4-4.isp.example.net")
	if code := x.scan(); code != 0 {
		t.Fatalf("exit %d\n%s", code, x.h.Stderr.String())
	}
	r := x.ipRow("8.8.4.4")
	want := map[string]string{
		"geo_country": "AU", "geo_city": "Sydney", "internetdb_tags": "cloud;self-signed",
		"internetdb_cpes": "cpe:/a:nginx:nginx", "internetdb_vulns": "CVE-2021-23017",
		"hostnames": "app.example.com;host-8-8-4-4.isp.example.net",
	}
	for col, v := range want {
		if r[col] != v {
			t.Errorf("ips.csv %s = %q, want %q (row %v)", col, r[col], v, r)
		}
	}
	if _, ok := x.obsAttrs(clitest.Engagement, "hostname")["host-8-8-4-4.isp.example.net"]; ok {
		t.Error("the PTR name of an address outside the netblocks became a hostname")
	}
	if c := clitest.Find(x.table(clitest.Engagement, "candidates.csv"), "value", "isp.example.net"); c != nil {
		t.Errorf("the PTR name's domain became a candidate: %v", c)
	}
	if !slices.Contains(x.h.Completed(clitest.Engagement, "rdns"), "8.8.4.4|outside") {
		t.Errorf("rdns jobs = %v, want 8.8.4.4|outside", x.h.Completed(clitest.Engagement, "rdns"))
	}

	if code := x.scan("--resume", "-e", clitest.Engagement); code != 0 {
		t.Fatalf("second run: exit %d", code)
	}
	if geo, idb := x.asked(); !slices.Equal(geo, []string{"8.8.4.4"}) || !slices.Equal(idb, []string{"8.8.4.4"}) {
		t.Errorf("asked geolocation %v and InternetDB %v, want 8.8.4.4 once each", geo, idb)
	}
}

// What a source does not know leaves the columns empty and completes the job, and an address
// RIPEstat cannot place, or InternetDB knows nothing of, records nothing.
func TestIPDetail_UnknownAddressCompletesEmpty(t *testing.T) {
	t.Parallel()
	x := newIPDetail(t, "app=8.8.4.5")
	x.set(x.geo, "8.8.4.5", located("?", ""))
	x.set(x.idb, "8.8.4.5", `{"ip":"8.8.4.5","ports":[80],"hostnames":[],"tags":[],"cpes":[],"vulns":[]}`)
	if code := x.scan(); code != 0 {
		t.Fatalf("exit %d\n%s", code, x.h.Stderr.String())
	}
	r := x.ipRow("8.8.4.5")
	for _, col := range []string{"geo_country", "geo_city", "internetdb_tags", "internetdb_cpes", "internetdb_vulns"} {
		if r[col] != "" {
			t.Errorf("ips.csv %s = %q, want empty", col, r[col])
		}
	}
	for _, p := range []string{"geolocation", "internetdb"} {
		if got := x.h.Completed(clitest.Engagement, p); !slices.Equal(got, []string{"8.8.4.5"}) {
			t.Errorf("%s completed %v, want 8.8.4.5", p, got)
		}
	}
	for _, kind := range []string{"ip_geo", "ip_internetdb"} {
		if got := x.obsAttrs(clitest.Engagement, kind); len(got) != 0 {
			t.Errorf("%s records %v, want none", kind, got)
		}
	}
}

// Shared CDN edges and non-public addresses are never sent to RIPEstat or InternetDB, nor looked
// up for PTR names outside the netblocks.
func TestIPDetail_SkipsSharedAndNonPublicAddresses(t *testing.T) {
	t.Parallel()
	x := newIPDetail(t, "cdn=104.16.0.5", "internal=10.0.0.5", "app=8.8.4.6")
	if code := x.scan(); code != 0 {
		t.Fatalf("exit %d\n%s", code, x.h.Stderr.String())
	}
	if x.ipRow("104.16.0.5") == nil || x.ipRow("10.0.0.5") == nil {
		t.Fatal("the shared and internal addresses are not in ips.csv")
	}
	if geo, idb := x.asked(); !slices.Equal(geo, []string{"8.8.4.6"}) || !slices.Equal(idb, []string{"8.8.4.6"}) {
		t.Errorf("asked geolocation %v and InternetDB %v, want only 8.8.4.6", geo, idb)
	}
	for _, k := range x.h.Completed(clitest.Engagement, "rdns") {
		if strings.HasPrefix(k, "104.16.0.5") || strings.HasPrefix(k, "10.0.0.5") {
			t.Errorf("rdns looked up %s", k)
		}
	}
}

// A 429 from InternetDB stops the procedure for the run, leaving the run partial; the next run asks
// again.
func TestIPDetail_RateLimitIsRetriedNextRun(t *testing.T) {
	t.Parallel()
	x := newIPDetail(t, "a=8.8.4.7", "b=8.8.4.8")
	x.setIDBCode(http.StatusTooManyRequests)
	if code := x.scan(); code != 7 {
		t.Fatalf("exit %d, want 7 (partial)", code)
	}
	if _, idb := x.asked(); len(idb) != 1 {
		t.Errorf("InternetDB was asked %v after a 429, want one request", idb)
	}
	x.setIDBCode(0)
	x.set(x.idb, "8.8.4.7", `{"tags":["vpn"],"cpes":[],"vulns":[]}`)
	if code := x.scan("-e", clitest.Engagement); code != 0 {
		t.Fatalf("second run: exit %d\n%s", code, x.h.Stderr.String())
	}
	if got := x.ipRow("8.8.4.7")["internetdb_tags"]; got != "vpn" {
		t.Errorf("internetdb_tags = %q after the retry, want vpn", got)
	}
}

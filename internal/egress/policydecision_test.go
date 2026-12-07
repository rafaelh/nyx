package egress_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/knowledge/addrkind"
	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/scope"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// matrixPort is the one configured port of the matrix's settings.
const matrixPort = 22

// policyMatrix is a scope and inventory holding every case the contact verdict distinguishes, with
// the settings a run would record.
type policyMatrix struct {
	sc       *scope.Scope
	inv      *inventory.Inventory
	settings config.Settings
	addrs    []netip.Addr // every address the matrix names, for the dial map
}

// newPolicyMatrix builds the matrix. Documentation addresses are public here, as the harness has
// them (egresstest.DocumentationRanges).
func newPolicyMatrix(t *testing.T) policyMatrix {
	t.Helper()
	var d inventory.Data
	d.Roots = []string{"example.com"}
	seen := map[netip.Addr]bool{}
	var all []netip.Addr
	note := func(a netip.Addr) {
		if !seen[a] {
			seen[a] = true
			all = append(all, a)
			d.IPs = append(d.IPs, a)
		}
	}
	resolveTo := func(name string, addrs ...string) {
		for _, s := range addrs {
			a := netip.MustParseAddr(s)
			d.Resolutions = append(d.Resolutions, inventory.Resolution{Name: name, Type: "A", Value: s})
			note(a)
		}
		d.Hosts = append(d.Hosts, inventory.Host{Name: name, Producers: []string{"crtsh"}})
	}
	alias := func(name, target string) {
		d.Resolutions = append(d.Resolutions, inventory.Resolution{Name: name, Type: "CNAME", Value: target})
	}
	resolveTo("www.example.com", "203.0.113.10")
	resolveTo("ec2.example.com", "203.0.113.20")
	resolveTo("cdn.example.com", "203.0.113.30")
	alias("cdn.example.com", "d1.cloudfront.net")
	resolveTo("app.example.com", "203.0.113.40")
	alias("app.example.com", "acme.azurewebsites.net")
	resolveTo("azure.example.com", "203.0.113.50")
	resolveTo("unknown.example.com", "203.0.113.60")
	resolveTo("cf.example.com", "203.0.113.65")
	resolveTo("wild.example.com", "203.0.113.70")
	d.Wildcards = []inventory.Wildcard{{Zone: "example.com", Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.70")}}}
	resolveTo("old.example.com", "203.0.113.100")
	resolveTo("partner.example.org", "203.0.113.110")
	resolveTo("intranet.example.com", "10.1.2.3")
	resolveTo("shop.example.net", "198.51.100.5", "203.0.113.90")
	for _, s := range []string{"203.0.113.80", "203.0.113.120", "198.51.100.20", "198.51.100.130"} {
		note(netip.MustParseAddr(s))
	}
	acme := provider.Owner{ASN: 64500, Holder: "ACME-NET", Known: true}
	microsoft := provider.Owner{ASN: 8075, Holder: "MICROSOFT-CORP", Known: true}
	d.Owners = map[netip.Addr]provider.Owner{
		netip.MustParseAddr("203.0.113.20"): {ASN: 16509, Holder: "AMAZON-02", Known: true},
		netip.MustParseAddr("203.0.113.40"): microsoft,
		netip.MustParseAddr("203.0.113.50"): microsoft,
		netip.MustParseAddr("203.0.113.65"): {ASN: 13335, Holder: "CLOUDFLARENET", Known: true},
	}
	for _, s := range []string{"203.0.113.10", "203.0.113.30", "203.0.113.70", "203.0.113.80", "203.0.113.90",
		"203.0.113.100", "203.0.113.110", "203.0.113.120", "198.51.100.5", "198.51.100.20", "198.51.100.130"} {
		d.Owners[netip.MustParseAddr(s)] = acme
	}
	d.Ranges = provider.NewRanges([]provider.Range{
		{Prefix: netip.MustParsePrefix("203.0.113.16/28"), Provider: "aws", Service: "EC2", Region: "ap-southeast-2"},
	})
	inv := inventory.New(d, provider.Default())
	sc := fixture.Scope(t, "example.com").Netblocks("198.51.100.0/24").
		Exclude("old.example.com", "198.51.100.128/25").Inventory(inv).
		Lookup("shop.example.net", "198.51.100.5", "203.0.113.90").MaxNamesPerAddress(5).Build()
	s := config.Defaults()
	s.Ports = []int{matrixPort}
	s.SensitivePathEntries = []config.SensitivePath{{Path: "/.git/config"}}
	return policyMatrix{sc: sc, inv: inv, settings: s, addrs: all}
}

// runnerPolicy is the policy Runner.installPolicy built at the base commit
// (internal/recon/run/runner.go:449-469), field for field: the reference the constructor must
// match.
func (m policyMatrix) runnerPolicy(passive bool, excluded func(value, reason string)) *egress.Policy {
	var sensitivePaths []string
	for _, e := range m.settings.SensitivePathEntries {
		sensitivePaths = append(sensitivePaths, e.Path)
	}
	inv, sc := m.inv, m.sc
	return &egress.Policy{
		Scope: sc, Passive: passive,
		Ports: m.settings.Ports, SensitivePaths: sensitivePaths,
		Shared:               inv.Shared,
		SharedInfrastructure: inv.SharedInfrastructure,
		OwnerUnknown:         func(a netip.Addr) bool { return !inv.OwnerKnown(a, sc) },
		Excluded:             excluded,
	}
}

// docPublic is the public predicate of an egress built with egresstest.DocumentationRanges.
func docPublic(a netip.Addr) bool {
	a = a.Unmap()
	return addrkind.Of(a) == addrkind.Public ||
		slices.ContainsFunc(egresstest.DocumentationRanges, func(p netip.Prefix) bool { return p.Contains(a) })
}

// matrixServer is one HTTP server that every matrix address dials, on port 80 and the matrix port.
type matrixServer struct {
	srv  *httptest.Server
	mu   sync.Mutex
	uris []string
}

func newMatrixServer(t *testing.T) *matrixServer {
	t.Helper()
	l := &matrixServer{}
	l.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.uris = append(l.uris, r.URL.RequestURI())
		l.mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(l.srv.Close)
	return l
}

func (l *matrixServer) seen() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.uris)
}

// egressFor is an Egress enforcing p whose every matrix address and port dials the matrix server.
func (m policyMatrix) egressFor(l *matrixServer, p *egress.Policy) *egress.Egress {
	dm := map[string]string{}
	host := l.srv.Listener.Addr().String()
	for _, a := range m.addrs {
		for _, port := range []int{80, 443, 8443, matrixPort} {
			dm[net.JoinHostPort(a.String(), strconv.Itoa(port))] = host
		}
	}
	e := egress.New(egress.Options{RatePerHost: 1000, HTTPTimeout: 2 * time.Second, ConnectTimeout: time.Second,
		BannerWait: 10 * time.Millisecond, DialMap: dm, PublicRanges: egresstest.DocumentationRanges})
	e.SetPolicy(p)
	return e
}

// refusalOf is the reason egress refused a request or connection, and whether it did.
func refusalOf(t *testing.T, res any, err error) (string, bool) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	r, ok := res.(egress.Refused)
	return r.Reason, ok
}

func webRefusal(t *testing.T, e *egress.Egress, scheme, host string, port int) (string, bool) {
	t.Helper()
	res, err := e.Clients(true, nil).HTTP.Get(context.Background(), egress.Root(host, scheme, port))
	return refusalOf(t, res, err)
}

func portRefusal(t *testing.T, e *egress.Egress, a netip.Addr) (string, bool) {
	t.Helper()
	res, err := e.Clients(true, nil).TCP.Connect(context.Background(), a, matrixPort)
	return refusalOf(t, res, err)
}

type webCase struct {
	name, scheme, host string
	port               int
	allowed            bool
	addrs              []string // the addresses an allowed request dials, in order
}

type portCase struct {
	name, addr string
	allowed    bool
	result     scope.PortResult
}

var webMatrix = []webCase{
	{"in-scope name", "http", "www.example.com", 80, true, []string{"203.0.113.10"}},
	{"in-scope name over https", "https", "www.example.com", 443, true, []string{"203.0.113.10"}},
	{"candidate", "http", "partner.example.org", 80, false, nil},
	{"excluded name", "http", "old.example.com", 80, false, nil},
	{"excluded CIDR address", "http", "198.51.100.130", 80, false, nil},
	{"name in scope by address dials only inside its netblock", "http", "shop.example.net", 80, true, []string{"198.51.100.5"}},
	{"name with only a non-public address", "http", "intranet.example.com", 80, false, nil},
	{"EC2 name", "http", "ec2.example.com", 80, true, []string{"203.0.113.20"}},
	{"CloudFront CNAME name", "http", "cdn.example.com", 80, true, []string{"203.0.113.30"}},
	{"Azure ASN-only name", "http", "azure.example.com", 80, true, []string{"203.0.113.50"}},
	{"unknown-owner name", "http", "unknown.example.com", 80, true, []string{"203.0.113.60"}},
	{"wildcard-only name", "http", "wild.example.com", 80, true, []string{"203.0.113.70"}},
	{"history-only address", "http", "203.0.113.80", 80, false, nil},
	{"dedicated address outside the netblocks", "http", "203.0.113.10", 80, false, nil},
	{"address inside a netblock", "http", "198.51.100.20", 80, true, []string{"198.51.100.20"}},
	{"port not configured", "http", "www.example.com", 8443, false, nil},
	{"scheme not http or https", "ftp", "www.example.com", 21, false, nil},
}

var portMatrix = []portCase{
	{"in-scope name's dedicated address", "203.0.113.10", true, scope.PortOK},
	{"candidate's address", "203.0.113.110", false, scope.PortOutsideScope},
	{"excluded name's address", "203.0.113.100", false, scope.PortExcluded},
	{"excluded CIDR address", "198.51.100.130", false, scope.PortExcluded},
	{"by-address name, inside its netblock", "198.51.100.5", true, scope.PortOK},
	{"by-address name, outside its netblock", "203.0.113.90", false, scope.PortOutsideScope},
	{"non-public address", "10.1.2.3", false, scope.PortUnknownOwner},
	{"EC2", "203.0.113.20", true, scope.PortOK},
	{"CloudFront CNAME", "203.0.113.30", false, scope.PortSharedInfrastructure},
	{"App Service CNAME on an Azure AS", "203.0.113.40", false, scope.PortSharedInfrastructure},
	{"Azure ASN-only", "203.0.113.50", false, scope.PortCloudNotDedicated},
	{"unknown owner", "203.0.113.60", false, scope.PortUnknownOwner},
	{"CDN AS, no CNAME", "203.0.113.65", false, scope.PortSharedInfrastructure},
	{"wildcard-only name's address", "203.0.113.70", false, scope.PortOutsideScope},
	{"history-only address", "203.0.113.80", false, scope.PortOutsideScope},
	{"address no name uses", "203.0.113.120", false, scope.PortOutsideScope},
	{"address inside a netblock", "198.51.100.20", true, scope.PortOK},
}

// The policy a run installs and the policy a query constructs give the same decisions over the
// matrix. The reference is the run's policy as it was built before the constructor, enforced by
// egress; the constructed policy must allow and refuse the same requests with the same reasons,
// both through its pure decision methods and when installed in an egress as a run installs it.
func TestNewPolicy_MatchesRunnerPolicy(t *testing.T) {
	t.Parallel()
	m := newPolicyMatrix(t)
	l := newMatrixServer(t)
	ref := m.egressFor(l, m.runnerPolicy(false, nil))
	installed := m.egressFor(l, egress.NewPolicy(m.sc, m.inv, m.settings, false, func(string, string) {}))
	query := egress.NewPolicy(m.sc, m.inv, m.settings, false, nil)
	if query == nil {
		t.Fatal("NewPolicy returned nil")
	}
	for _, c := range webMatrix {
		why, refused := webRefusal(t, ref, c.scheme, c.host, c.port)
		if refused == c.allowed {
			t.Fatalf("%s: the run's policy refused=%v (%s); the matrix expects allowed=%v", c.name, refused, why, c.allowed)
		}
		if got, gotRefused := webRefusal(t, installed, c.scheme, c.host, c.port); got != why || gotRefused != refused {
			t.Errorf("%s: installed NewPolicy refused=%v (%q), the run's policy refused=%v (%q)", c.name, gotRefused, got, refused, why)
		}
		dec := query.WebDecision(c.scheme, c.host, c.port, docPublic)
		if dec.Allowed != c.allowed || dec.Reason != why {
			t.Errorf("%s: WebDecision(%s, %s, %d) = allowed %v (%q), want allowed %v (%q)",
				c.name, c.scheme, c.host, c.port, dec.Allowed, dec.Reason, c.allowed, why)
		}
		var want []netip.Addr
		for _, a := range c.addrs {
			want = append(want, netip.MustParseAddr(a))
		}
		if !slices.Equal(dec.Addrs, want) {
			t.Errorf("%s: WebDecision dials %v, want %v", c.name, dec.Addrs, want)
		}
	}
	for _, c := range portMatrix {
		a := netip.MustParseAddr(c.addr)
		why, refused := portRefusal(t, ref, a)
		if refused == c.allowed {
			t.Fatalf("%s: the run's policy refused=%v (%s); the matrix expects allowed=%v", c.name, refused, why, c.allowed)
		}
		if got, gotRefused := portRefusal(t, installed, a); got != why || gotRefused != refused {
			t.Errorf("%s: installed NewPolicy refused=%v (%q), the run's policy refused=%v (%q)", c.name, gotRefused, got, refused, why)
		}
		dec := query.PortDecision(a)
		if dec.Allowed != c.allowed || dec.Reason != why || dec.Port != c.result {
			t.Errorf("%s: PortDecision(%s) = allowed %v, result %d (%q); want allowed %v, result %d (%q)",
				c.name, c.addr, dec.Allowed, dec.Port, dec.Reason, c.allowed, c.result, why)
		}
	}
}

// Passive is an input of the constructor: the policy a run builds under --passive refuses every
// target contact, and the query's (passive false) does not.
func TestNewPolicy_Passive(t *testing.T) {
	t.Parallel()
	m := newPolicyMatrix(t)
	www, addr := "www.example.com", netip.MustParseAddr("203.0.113.10")
	active := egress.NewPolicy(m.sc, m.inv, m.settings, false, nil)
	if d := active.WebDecision("http", www, 80, docPublic); !d.Allowed {
		t.Errorf("active WebDecision(%s) refused: %q", www, d.Reason)
	}
	if d := active.PortDecision(addr); !d.Allowed {
		t.Errorf("active PortDecision(%s) refused: %q", addr, d.Reason)
	}
	passive := egress.NewPolicy(m.sc, m.inv, m.settings, true, nil)
	if d := passive.WebDecision("http", www, 80, docPublic); d.Allowed || d.Reason != "passive-only" {
		t.Errorf("passive WebDecision(%s) = allowed %v (%q), want refused as passive-only", www, d.Allowed, d.Reason)
	}
	if d := passive.PortDecision(addr); d.Allowed || d.Reason != "passive-only" {
		t.Errorf("passive PortDecision(%s) = allowed %v (%q), want refused as passive-only", addr, d.Allowed, d.Reason)
	}
}

// The decision methods are pure: they record no exclusion, although the same policy installed
// in an egress reports one when it refuses to dial.
func TestNewPolicy_DecisionsRecordNothing(t *testing.T) {
	t.Parallel()
	m := newPolicyMatrix(t)
	var mu sync.Mutex
	var recorded []string
	record := func(value, reason string) {
		mu.Lock()
		defer mu.Unlock()
		recorded = append(recorded, value)
	}
	p := egress.NewPolicy(m.sc, m.inv, m.settings, false, record)
	excluded := netip.MustParseAddr("198.51.100.130")
	if d := p.PortDecision(excluded); d.Allowed || d.Port != scope.PortExcluded || d.Reason == "" {
		t.Errorf("PortDecision(%s) = %+v, want refused as excluded with its reason", excluded, d)
	}
	if d := p.WebDecision("http", excluded.String(), 80, docPublic); d.Allowed || d.Reason == "" {
		t.Errorf("WebDecision(%s) = %+v, want refused with a reason", excluded, d)
	}
	mu.Lock()
	if len(recorded) != 0 {
		t.Errorf("the decision methods recorded exclusions %v", recorded)
	}
	mu.Unlock()
	e := m.egressFor(newMatrixServer(t), p)
	if _, refused := portRefusal(t, e, excluded); !refused {
		t.Fatalf("egress with the policy installed connected to excluded %s", excluded)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(recorded, excluded.String()) {
		t.Errorf("egress with NewPolicy installed recorded %v, want %s: the constructor drops Excluded", recorded, excluded)
	}
}

// The constructor carries the configured sensitive paths, which a sensitive-path request names
// by index.
func TestNewPolicy_SensitivePaths(t *testing.T) {
	t.Parallel()
	m := newPolicyMatrix(t)
	l := newMatrixServer(t)
	e := m.egressFor(l, egress.NewPolicy(m.sc, m.inv, m.settings, false, nil))
	svc := egress.Service{Host: "www.example.com", Scheme: "http", Port: 80}
	res, err := e.Clients(true, nil).HTTP.Get(context.Background(), egress.SensitivePath(svc, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := res.(egress.Response); !ok {
		t.Fatalf("sensitive path 0 of %s: %#v, want a response", svc.Host, res)
	}
	if got := l.seen(); !slices.Equal(got, []string{"/.git/config"}) {
		t.Errorf("requested %v, want the configured sensitive path", got)
	}
}

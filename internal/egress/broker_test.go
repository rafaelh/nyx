package egress_test

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// routingUserAgent is the User-Agent the routing tests configure, so that a request can be shown
// to carry it.
const routingUserAgent = "nyx-routing-test/1.0"

// routingKeys are the keys the routing tests configure: one source takes its key in a query
// parameter, one in a header and one in a JSON body field.
var routingKeys = map[string]config.Secret{
	"shodan":     "routing-shodan-key-5h2",
	"virustotal": "routing-vt-key-8q1",
	"whoisxml":   "routing-whois-key-3m7",
}

// routingCanary is a loopback HTTP server standing in for a source's own host. Every request it
// receives fails the test when it ends, naming what.
func routingCanary(t *testing.T, what string) string {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("canary"))
	}))
	t.Cleanup(func() {
		srv.Close()
		if n := hits.Load(); n != 0 {
			t.Errorf("%s was contacted %d times", what, n)
		}
	})
	return srv.URL
}

// routingEgress is an Egress built from o overlaid with sources settings that send each source
// host in brokers to its base URL and trust cas. Each such host is also mapped, through the test
// hook that brokers take precedence over, to a canary that fails the test if the request goes
// there instead. o's own test hook entries are kept.
func routingEgress(t *testing.T, o egress.Options, brokers map[string]string, cas ...*x509.Certificate) *egress.Egress {
	t.Helper()
	canary := routingCanary(t, "the source's own host (not its broker)")
	hook := maps.Clone(o.SourceBaseURLs)
	if hook == nil {
		hook = map[string]string{}
	}
	for h := range brokers {
		if _, ok := hook[h]; !ok {
			hook[h] = canary
		}
	}
	o.SourceBaseURLs = hook
	o.RatePerSource = cmp.Or(o.RatePerSource, 1000)
	o.HTTPTimeout = cmp.Or(o.HTTPTimeout, 5*time.Second)
	o.ConnectTimeout = cmp.Or(o.ConnectTimeout, 2*time.Second)
	return egress.New(o.WithSources(config.Sources{BaseURLs: brokers, CAs: cas}))
}

// routingDirect is a server that records what a source receives when its requests go to it
// directly, through the test hook, with no sources settings.
func routingDirect(t *testing.T) *egresstest.Broker {
	t.Helper()
	return egresstest.NewBroker(t, egresstest.BrokerOptions{Plain: true})
}

// routingOnly is the one request b received, failing the test unless there was exactly one.
func routingOnly(t *testing.T, what string, b *egresstest.Broker) egresstest.BrokerRequest {
	t.Helper()
	got := b.Requests()
	if len(got) != 1 {
		t.Fatalf("%s: the broker received %d requests, want 1", what, len(got))
	}
	return got[0]
}

// --- Mapping: everything but the destination is unchanged ---

// routingSameRequest fails unless got, which broker b received for req, is want, what the source
// receives directly, but for the broker's own Host header and TLS server name (localhost).
func routingSameRequest(t *testing.T, b *egresstest.Broker, got, want egresstest.BrokerRequest, req egress.ThirdPartyRequest) {
	t.Helper()
	if got.Method != want.Method || got.Path != want.Path || got.RawQuery != want.RawQuery || string(got.Body) != string(want.Body) {
		t.Errorf("the broker received %s %s?%s %q; the source directly receives %s %s?%s %q",
			got.Method, got.Path, got.RawQuery, got.Body, want.Method, want.Path, want.RawQuery, want.Body)
	}
	if !reflect.DeepEqual(got.Header, want.Header) {
		t.Errorf("the broker received headers %v; the source directly receives %v", got.Header, want.Header)
	}
	if got.Method != req.Method {
		t.Errorf("method %s, want %s", got.Method, req.Method)
	}
	if ua := got.Header.Get("User-Agent"); ua != routingUserAgent {
		t.Errorf("User-Agent %q, want %q", ua, routingUserAgent)
	}
	if wantHost := "localhost:" + b.Port; got.Host != wantHost || got.ServerName != "localhost" {
		t.Errorf("Host %q and TLS server name %q; want the broker's, %q and %q", got.Host, got.ServerName, wantHost, "localhost")
	}
}

// A remapped GET, HEAD and POST each arrive at the broker exactly as the source would have
// received them directly (method, path, query, body, headers, key and User-Agent), but with the
// broker's Host header and TLS server name. A localhost broker keeps localhost in both.
func TestBrokerReceivesTheRequestUnchanged(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		source string
		req    egress.ThirdPartyRequest
		// key checks that the request carries the key where its source takes it.
		key func(r egresstest.BrokerRequest) bool
	}{
		{
			name: "GET with the key in a query parameter", source: "api.shodan.io",
			req: egress.ThirdPartyRequest{Method: http.MethodGet, URL: "https://api.shodan.io/shodan/host/192.0.2.1?minify=true&history=false",
				Accept: "application/json", KeySource: "shodan"},
			key: func(r egresstest.BrokerRequest) bool {
				q, err := url.ParseQuery(r.RawQuery)
				return err == nil && q.Get("key") == routingKeys["shodan"].Reveal() &&
					q.Get("minify") == "true" && q.Get("history") == "false"
			},
		},
		{
			name: "HEAD with the key in a header", source: "www.virustotal.com",
			req: egress.ThirdPartyRequest{Method: http.MethodHead, URL: "https://www.virustotal.com/api/v3/domains/example.org?relationships=resolutions",
				Accept: "application/json", KeySource: "virustotal"},
			key: func(r egresstest.BrokerRequest) bool {
				return r.Header.Get("x-apikey") == routingKeys["virustotal"].Reveal() && r.RawQuery == "relationships=resolutions"
			},
		},
		{
			name: "POST with the key in a JSON body field", source: "subdomains.whoisxmlapi.com",
			req: egress.ThirdPartyRequest{Method: http.MethodPost, URL: "https://subdomains.whoisxmlapi.com/api/v1",
				ContentType: "application/json", Body: []byte(`{"domains":{"include":["example.org"]},"mode":"purchase"}`),
				KeySource: "whoisxml"},
			key: func(r egresstest.BrokerRequest) bool {
				var obj map[string]any
				if err := json.Unmarshal(r.Body, &obj); err != nil {
					return false
				}
				return obj["apiKey"] == routingKeys["whoisxml"].Reveal() && obj["mode"] == "purchase" && obj["domains"] != nil &&
					r.Header.Get("Content-Type") == "application/json"
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
			o := egress.Options{UserAgent: routingUserAgent, Keys: routingKeys}
			e := routingEgress(t, o, map[string]string{tc.source: b.BaseURL("localhost")}, b.CA.Cert)
			resp, err := e.Clients(false, []string{tc.source}).ThirdParty.Do(context.Background(), tc.req)
			if err != nil || resp.Status != http.StatusOK {
				t.Fatalf("remapped request: %+v, %v; want the broker's 200", resp, err)
			}
			got := routingOnly(t, "remapped", b)

			// The same request sent to the source directly, as it is without the settings.
			d := routingDirect(t)
			direct := egress.New(egress.Options{UserAgent: routingUserAgent, Keys: routingKeys, RatePerSource: 1000,
				SourceBaseURLs: map[string]string{tc.source: d.URL}})
			if _, err := direct.Clients(false, []string{tc.source}).ThirdParty.Do(context.Background(), tc.req); err != nil {
				t.Fatalf("direct request: %v", err)
			}
			want := routingOnly(t, "direct", d)

			routingSameRequest(t, b, got, want, tc.req)
			if !tc.key(got) {
				t.Errorf("the broker did not receive the request's key, query and body where its source takes them: %+v", got)
			}
		})
	}
}

// A remapped request keeps its timeout: the default applies when it sets none, and its own when
// it asks for longer.
func TestBrokerRequestKeepsItsTimeout(t *testing.T) {
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{Handler: func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done(): // the client gave up
		case <-time.After(500 * time.Millisecond):
		}
		_, _ = w.Write([]byte("slow"))
	}})
	e := routingEgress(t, egress.Options{HTTPTimeout: 200 * time.Millisecond},
		map[string]string{"api.shodan.io": b.BaseURL("localhost")}, b.CA.Cert)
	c := e.Clients(false, []string{"api.shodan.io"}).ThirdParty

	_, err := c.Do(context.Background(), sourceGet("api.shodan.io", "/default"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a remapped request with no timeout of its own: %v; want the default timeout to end it", err)
	}
	req := sourceGet("api.shodan.io", "/longer")
	req.Timeout = 5 * time.Second
	resp, err := c.Do(context.Background(), req)
	if err != nil || string(resp.Body) != "slow" {
		t.Errorf("a remapped request with a longer timeout: %+v, %v; want the broker's slow answer", resp, err)
	}
	if !slices.ContainsFunc(b.Requests(), func(r egresstest.BrokerRequest) bool { return r.Path == "/longer" }) {
		t.Errorf("the broker never received the request with a longer timeout; it received %+v", b.Requests())
	}
}

// A broker's error status comes back to the caller as a response, not as an error.
func TestBrokerErrorStatusIsAResponse(t *testing.T) {
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{Handler: func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream unavailable"))
	}})
	e := routingEgress(t, egress.Options{}, map[string]string{"api.shodan.io": b.BaseURL("localhost")}, b.CA.Cert)
	resp, err := e.Clients(false, []string{"api.shodan.io"}).ThirdParty.Do(context.Background(), sourceGet("api.shodan.io", "/q"))
	if err != nil || resp.Status != http.StatusBadGateway || string(resp.Body) != "upstream unavailable" {
		t.Errorf("a broker answering 502: %+v, %v; want the 502 and its body as a response", resp, err)
	}
	routingOnly(t, "502", b)
}

// Two sources sent to the same broker keep their own paces: neither waits for the other's
// requests.
func TestBrokerSourcesPaceSeparately(t *testing.T) {
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	hosts := []string{"api.shodan.io", "www.virustotal.com"}
	o := egress.Options{RatePerSource: 1000, SourceRates: map[string]float64{hosts[0]: 2, hosts[1]: 2}}
	e := routingEgress(t, o, map[string]string{hosts[0]: b.BaseURL("localhost"), hosts[1]: b.BaseURL("localhost")}, b.CA.Cert)
	c := e.Clients(false, hosts).ThirdParty
	start := time.Now()
	for range 2 {
		for _, h := range hosts {
			if _, err := c.Do(context.Background(), sourceGet(h, "/")); err != nil {
				t.Fatal(err)
			}
		}
	}
	// At 2/s each, each source's second request waits 500ms. One pace for both would hold the
	// four requests to 1.5s.
	switch el := time.Since(start); {
	case el < 400*time.Millisecond:
		t.Errorf("2 requests to each of two sources at 2/s took %v; want each source paced (>= 500ms)", el)
	case el > 1200*time.Millisecond:
		t.Errorf("2 requests to each of two sources at 2/s took %v; want them paced separately (about 500ms)", el)
	}
	if n := len(b.Requests()); n != 4 {
		t.Errorf("the broker received %d requests, want 4", n)
	}
}

// A remapped request is paced as its declared source pattern, sharing that pace with the
// pattern's hosts that are not remapped.
func TestBrokerRequestPacesAsItsSource(t *testing.T) {
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	d := routingDirect(t)
	const pattern = "s3.*.amazonaws.com"
	o := egress.Options{RatePerSource: 1000, SourceRates: map[string]float64{pattern: 4},
		SourceBaseURLs: map[string]string{pattern: d.URL}}
	e := routingEgress(t, o, map[string]string{"s3.eu-west-1.amazonaws.com": b.BaseURL("localhost")}, b.CA.Cert)
	c := e.Clients(false, []string{pattern}).ThirdParty
	start := time.Now()
	for _, h := range []string{"s3.eu-west-1.amazonaws.com", "s3.us-east-1.amazonaws.com", "s3.eu-west-1.amazonaws.com"} {
		if _, err := c.Do(context.Background(), sourceGet(h, "/bucket")); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(start); el < 450*time.Millisecond {
		t.Errorf("3 requests to one pattern at 4/s, two of them remapped, took %v; want >= 500ms", el)
	}
	if nb, nd := len(b.Requests()), len(d.Requests()); nb != 2 || nd != 1 {
		t.Errorf("the broker received %d requests and the unmapped host %d; want 2 and 1", nb, nd)
	}
}

// --- Keys are exact hostnames ---

// A broker keyed by one hostname a source pattern matches receives that hostname's requests,
// however the request writes it. A sibling hostname the same pattern matches goes direct.
func TestBrokerKeyedByAPatternedHostOnly(t *testing.T) {
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	d := routingDirect(t)
	const pattern = "s3.*.amazonaws.com"
	o := egress.Options{SourceBaseURLs: map[string]string{pattern: d.URL}}
	e := routingEgress(t, o, map[string]string{"s3.eu-west-1.amazonaws.com": b.BaseURL("localhost")}, b.CA.Cert)
	c := e.Clients(false, []string{pattern}).ThirdParty
	ctx := context.Background()

	if _, err := c.Do(ctx, sourceGet("s3.eu-west-1.amazonaws.com", "/bucket/a")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(ctx, sourceGet("S3.EU-WEST-1.amazonaws.com.", "/bucket/b")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(ctx, sourceGet("s3.us-east-1.amazonaws.com", "/bucket/c")); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, r := range b.Requests() {
		paths = append(paths, r.Path)
	}
	if !slices.Equal(paths, []string{"/bucket/a", "/bucket/b"}) {
		t.Errorf("the broker received %v; want the mapped hostname's two requests, /bucket/a and /bucket/b", paths)
	}
	if r := routingOnly(t, "the sibling hostname", d); r.Path != "/bucket/c" {
		t.Errorf("the sibling hostname's direct request was for %s, want /bucket/c", r.Path)
	}
}

// --- Refusal of broker hosts ---

// routingRefusal matches a refusal's message, capturing the refused host and its class.
var routingRefusal = regexp.MustCompile(`host (\S+) is (in-scope|excluded); third-party clients never contact it`)

// A remapped request is refused, and the broker receives nothing, when the broker's host is a
// hostname the scope classifies as in scope or excluded, or an address in an in-scope netblock
// or an excluded range. The refusal has the form of a source's and names the broker.
func TestBrokerHostInScopeOrExcludedIsRefused(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		host  string // the broker's host in its base URL
		scope func(*fixture.ScopeBuilder) *fixture.ScopeBuilder
		class string
		// refused are the forms the refusal may give the broker's host in.
		refused []string
	}{
		{"an in-scope hostname", "broker.example.com",
			func(s *fixture.ScopeBuilder) *fixture.ScopeBuilder { return s },
			"in-scope", []string{"broker.example.com"}},
		{"an excluded hostname", "broker.excluded.test",
			func(s *fixture.ScopeBuilder) *fixture.ScopeBuilder { return s.Exclude("broker.excluded.test") },
			"excluded", []string{"broker.excluded.test"}},
		{"an address in an in-scope netblock", "127.0.0.1",
			func(s *fixture.ScopeBuilder) *fixture.ScopeBuilder { return s.Netblocks("127.0.0.0/8") },
			"in-scope", []string{"127.0.0.1"}},
		{"an IPv4-mapped address in an in-scope netblock", "::ffff:127.0.0.1",
			func(s *fixture.ScopeBuilder) *fixture.ScopeBuilder { return s.Netblocks("127.0.0.0/8") },
			"in-scope", []string{"127.0.0.1", "::ffff:127.0.0.1", "[::ffff:127.0.0.1]"}},
		{"an address in an excluded range", "127.0.0.1",
			func(s *fixture.ScopeBuilder) *fixture.ScopeBuilder { return s.Exclude("127.0.0.0/8") },
			"excluded", []string{"127.0.0.1"}},
		{"an IPv4-mapped address in an excluded range", "::ffff:127.0.0.1",
			func(s *fixture.ScopeBuilder) *fixture.ScopeBuilder { return s.Exclude("127.0.0.0/8") },
			"excluded", []string{"127.0.0.1", "::ffff:127.0.0.1", "[::ffff:127.0.0.1]"}},
		{"localhost with loopback in scope", "localhost",
			func(s *fixture.ScopeBuilder) *fixture.ScopeBuilder { return s.Netblocks("127.0.0.0/8") },
			"in-scope", []string{"localhost", "127.0.0.1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := egresstest.NewBroker(t, egresstest.BrokerOptions{Names: []string{"localhost", "broker.example.com", "broker.excluded.test"}})
			// The broker's hostnames resolve to it, so a request that is not refused reaches it.
			d := egresstest.NewDNS(t)
			d.A("broker.example.com", "127.0.0.1")
			d.A("broker.excluded.test", "127.0.0.1")
			o := egress.Options{ResolverAddrs: []string{d.Addr}, ConfiguredResolvers: true, DNSTimeout: 300 * time.Millisecond, RateDNS: 1000}
			e := routingEgress(t, o, map[string]string{"api.shodan.io": b.BaseURL(tc.host)}, b.CA.Cert)
			e.SetPolicy(&egress.Policy{Scope: tc.scope(fixture.Scope(t, "example.com")).Build()})

			resp, err := e.Clients(false, []string{"api.shodan.io"}).ThirdParty.Do(context.Background(), sourceGet("api.shodan.io", "/q"))
			if err == nil {
				t.Fatalf("a broker at %s was not refused: %+v", tc.host, resp)
			}
			m := routingRefusal.FindStringSubmatch(err.Error())
			switch {
			case m == nil:
				t.Errorf("error %q; want a refusal of the form %q", err, "host <h> is "+tc.class+"; third-party clients never contact it")
			case m[2] != tc.class || !slices.Contains(tc.refused, m[1]):
				t.Errorf("error %q refuses host %s as %s; want the broker's host (%v) as %s", err, m[1], m[2], tc.refused, tc.class)
			}
			if n := len(b.Requests()); n != 0 {
				t.Errorf("the refused broker received %d requests", n)
			}
		})
	}
}

// A broker is not refused for what the scope knows of addresses alone: an address that belongs
// only to a host excluded by name, or the address a broker hostname resolves to when the request
// is made.
func TestBrokerIsNotRefusedByAddressAlone(t *testing.T) {
	t.Parallel()
	t.Run("the address of a host excluded by name", func(t *testing.T) {
		t.Parallel()
		b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
		sc := fixture.Scope(t, "example.com").Exclude("bad.example.net").Resolve("bad.example.net", "127.0.0.1").Build()
		if excluded, _ := sc.ExcludedFor(netip.MustParseAddr("127.0.0.1"), false); !excluded {
			t.Fatal("the fixture does not exclude 127.0.0.1 as the address of an excluded host")
		}
		e := routingEgress(t, egress.Options{}, map[string]string{"api.shodan.io": b.BaseURL("127.0.0.1")}, b.CA.Cert)
		e.SetPolicy(&egress.Policy{Scope: sc})
		resp, err := e.Clients(false, []string{"api.shodan.io"}).ThirdParty.Do(context.Background(), sourceGet("api.shodan.io", "/q"))
		if err != nil || resp.Status != http.StatusOK {
			t.Errorf("a broker at the address of a host excluded by name: %+v, %v; want the broker's answer", resp, err)
		}
		routingOnly(t, "the address of a host excluded by name", b)
	})
	t.Run("a hostname that resolves into an in-scope netblock", func(t *testing.T) {
		t.Parallel()
		b := egresstest.NewBroker(t, egresstest.BrokerOptions{Names: []string{"broker.test"}})
		d := egresstest.NewDNS(t)
		d.A("broker.test", "127.0.0.1")
		o := egress.Options{ResolverAddrs: []string{d.Addr}, ConfiguredResolvers: true, DNSTimeout: 300 * time.Millisecond, RateDNS: 1000}
		e := routingEgress(t, o, map[string]string{"api.shodan.io": b.BaseURL("broker.test")}, b.CA.Cert)
		e.SetPolicy(&egress.Policy{Scope: fixture.Scope(t, "example.com").Netblocks("127.0.0.0/8").Build()})
		resp, err := e.Clients(false, []string{"api.shodan.io"}).ThirdParty.Do(context.Background(), sourceGet("api.shodan.io", "/q"))
		if err != nil || resp.Status != http.StatusOK {
			t.Errorf("a broker hostname resolving into an in-scope netblock: %+v, %v; want the broker's answer", resp, err)
		}
		routingOnly(t, "a hostname resolving into an in-scope netblock", b)
	})
}

// A source host the scope refuses is still refused when it is remapped, the broker receives
// nothing, and the refusal names the broker.
func TestRefusedSourceIsRefusedWhenRemapped(t *testing.T) {
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	e := routingEgress(t, egress.Options{}, map[string]string{"bad.example.net": b.BaseURL("localhost")}, b.CA.Cert)
	e.SetPolicy(&egress.Policy{Scope: fixture.Scope(t, "example.com").Exclude("bad.example.net").Build()})
	resp, err := e.Clients(false, []string{"bad.example.net"}).ThirdParty.Do(context.Background(), sourceGet("bad.example.net", "/q"))
	if err == nil {
		t.Fatalf("an excluded source host with a broker was not refused: %+v", resp)
	}
	if want := "host bad.example.net is excluded; third-party clients never contact it"; !strings.Contains(err.Error(), want) {
		t.Errorf("error %q; want it to contain %q", err, want)
	}
	if !strings.Contains(err.Error(), "localhost") {
		t.Errorf("error %q does not name the broker, localhost", err)
	}
	if n := len(b.Requests()); n != 0 {
		t.Errorf("the broker received %d requests for a refused source", n)
	}
}

// With no policy installed, as outside nyx recon, no broker is refused.
func TestBrokerWithoutPolicyIsNotRefused(t *testing.T) {
	t.Parallel()
	for _, host := range []string{"localhost", "127.0.0.1"} {
		t.Run(host, func(t *testing.T) {
			t.Parallel()
			b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
			e := routingEgress(t, egress.Options{}, map[string]string{"api.shodan.io": b.BaseURL(host)}, b.CA.Cert)
			resp, err := e.Clients(false, []string{"api.shodan.io"}).ThirdParty.Do(context.Background(), sourceGet("api.shodan.io", "/q"))
			if err != nil || resp.Status != http.StatusOK {
				t.Errorf("a broker at %s with no policy: %+v, %v; want the broker's answer", host, resp, err)
			}
			routingOnly(t, host, b)
		})
	}
}

// --- Route: relay, resolvers and plain mode ---

// routingRelay is Options carrying a session with a new fake relay, and the relay.
func routingRelay(t *testing.T) (egress.Options, *egresstest.SOCKS5) {
	t.Helper()
	relay := egresstest.NewSOCKS5(t)
	sess := egress.NewRelay(config.Relay{Addr: relay.AddrPort()}, nil)
	t.Cleanup(sess.Close)
	return egress.Options{Relay: sess}, relay
}

// Under a relay, a remapped request sends the relay the broker's host and port, never the
// source's. A localhost broker is sent as 127.0.0.1, which the relay reaches on its own loopback.
func TestBrokerUnderRelaySendsTheBrokersHost(t *testing.T) {
	t.Parallel()
	t.Run("localhost", func(t *testing.T) {
		t.Parallel()
		b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
		o, relay := routingRelay(t)
		e := routingEgress(t, o, map[string]string{"api.shodan.io": b.BaseURL("localhost")}, b.CA.Cert)
		if _, err := e.Clients(false, []string{"api.shodan.io"}).ThirdParty.Do(context.Background(), sourceGet("api.shodan.io", "/q")); err != nil {
			t.Fatalf("remapped request under a relay: %v", err)
		}
		want := "127.0.0.1:" + b.Port
		if got := relay.Dests(); !slices.Equal(got, []string{want}) {
			t.Errorf("the relay was sent %v; want only the broker, %s", got, want)
		}
		for _, c := range relay.Connects() {
			if c.Atyp == egresstest.AtypDomain {
				t.Errorf("the relay was sent the domain %q", c.Host)
			}
		}
		r := routingOnly(t, "under a relay", b)
		if r.Host != "localhost:"+b.Port || r.ServerName != "localhost" {
			t.Errorf("Host %q and server name %q; want localhost:%s and localhost", r.Host, r.ServerName, b.Port)
		}
	})
	t.Run("hostname", func(t *testing.T) {
		t.Parallel()
		b := egresstest.NewBroker(t, egresstest.BrokerOptions{Names: []string{"broker.test"}})
		o, relay := routingRelay(t)
		dest := "broker.test:" + b.Port
		relay.Route(dest, "127.0.0.1:"+b.Port)
		e := routingEgress(t, o, map[string]string{"api.shodan.io": b.BaseURL("broker.test")}, b.CA.Cert)
		if _, err := e.Clients(false, []string{"api.shodan.io"}).ThirdParty.Do(context.Background(), sourceGet("api.shodan.io", "/q")); err != nil {
			t.Fatalf("remapped request under a relay: %v", err)
		}
		cs := relay.Connects()
		if len(cs) != 1 || cs[0].Dest() != dest || cs[0].Atyp != egresstest.AtypDomain {
			t.Errorf("the relay was sent %+v; want one CONNECT to the domain %s", cs, dest)
		}
		if r := routingOnly(t, "under a relay", b); r.ServerName != "broker.test" {
			t.Errorf("server name %q, want broker.test", r.ServerName)
		}
	})
}

// With nyx's resolvers set and no relay, a broker's hostname is resolved through them, and the
// source's hostname is not looked up.
func TestBrokerHostnameIsResolvedThroughNyxsResolver(t *testing.T) {
	t.Parallel()
	for name, set := range resolvingSettings {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := egresstest.NewBroker(t, egresstest.BrokerOptions{Names: []string{"broker.test"}})
			d := egresstest.NewDNS(t)
			d.A("broker.test", "127.0.0.1")
			o := egress.Options{ResolverAddrs: []string{d.Addr}, ConfiguredResolvers: set.ConfiguredResolvers, DNSTCPOnly: set.DNSTCPOnly,
				DNSTimeout: 300 * time.Millisecond, RateDNS: 1000}
			e := routingEgress(t, o, map[string]string{"api.shodan.io": b.BaseURL("broker.test")}, b.CA.Cert)
			if _, err := e.Clients(false, []string{"api.shodan.io"}).ThirdParty.Do(context.Background(), sourceGet("api.shodan.io", "/q")); err != nil {
				t.Fatalf("remapped request: %v", err)
			}
			if d.Count("broker.test", "A") == 0 || d.Count("broker.test", "AAAA") == 0 {
				t.Errorf("the resolver was asked for broker.test %d times for A and %d for AAAA; want both",
					d.Count("broker.test", "A"), d.Count("broker.test", "AAAA"))
			}
			if names := d.Names(); slices.Contains(names, "api.shodan.io") {
				t.Errorf("the resolver was asked for the source's hostname: %v", names)
			}
			if r := routingOnly(t, name, b); r.ServerName != "broker.test" || r.Host != "broker.test:"+b.Port {
				t.Errorf("Host %q and server name %q; want broker.test:%s and broker.test", r.Host, r.ServerName, b.Port)
			}
		})
	}
}

// A localhost broker is never looked up: with nyx's resolvers set the resolver is never asked
// for it, and in plain mode the broker is reached.
func TestLocalhostBrokerIsNotLookedUp(t *testing.T) {
	t.Parallel()
	for name, set := range resolvingSettings {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
			d := egresstest.NewDNS(t)
			o := egress.Options{ResolverAddrs: []string{d.Addr}, ConfiguredResolvers: set.ConfiguredResolvers, DNSTCPOnly: set.DNSTCPOnly,
				DNSTimeout: 300 * time.Millisecond, RateDNS: 1000}
			e := routingEgress(t, o, map[string]string{"api.shodan.io": b.BaseURL("localhost")}, b.CA.Cert)
			if _, err := e.Clients(false, []string{"api.shodan.io"}).ThirdParty.Do(context.Background(), sourceGet("api.shodan.io", "/q")); err != nil {
				t.Fatalf("remapped request to a localhost broker: %v", err)
			}
			if names := d.Names(); len(names) != 0 {
				t.Errorf("the resolver was asked for %v; want no lookup", names)
			}
			routingOnly(t, name, b)
		})
	}
	t.Run("plain", func(t *testing.T) {
		t.Parallel()
		b := egresstest.NewBroker(t, egresstest.BrokerOptions{Plain: true})
		e := routingEgress(t, egress.Options{}, map[string]string{"api.shodan.io": b.BaseURL("localhost")})
		if _, err := e.Clients(false, []string{"api.shodan.io"}).ThirdParty.Do(context.Background(), sourceGet("api.shodan.io", "/q")); err != nil {
			t.Fatalf("remapped request to a localhost broker in plain mode: %v", err)
		}
		if r := routingOnly(t, "plain", b); r.Host != "localhost:"+b.Port {
			t.Errorf("Host %q, want localhost:%s", r.Host, b.Port)
		}
	})
}

// --- No settings ---

// With no sources settings, the options carry no brokers and no extra roots, and the third-party
// transport is built as it is without them: no TLS config of its own, and a dial function only
// where a relay or nyx's resolvers already need one.
func TestNoSourcesSettingsLeaveTheTransportAsToday(t *testing.T) {
	t.Parallel()
	relayOpts, _ := routingRelay(t)
	cases := map[string]egress.Options{
		"plain":     {},
		"relay":     relayOpts,
		"resolvers": {ResolverAddrs: []string{"127.0.0.1:53"}, ConfiguredResolvers: true},
		"tcp only":  {ResolverAddrs: []string{"127.0.0.1:53"}, DNSTCPOnly: true},
	}
	for name, o := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := o.WithSources(config.Sources{})
			if w.Brokers != nil || w.SourceRoots != nil {
				t.Errorf("with no sources settings: Brokers %v, SourceRoots set %v; want neither", w.Brokers, w.SourceRoots != nil)
			}
			if !reflect.DeepEqual(w, o) {
				t.Errorf("WithSources with no settings changed the options: %+v, was %+v", w, o)
			}
			before, after := egress.ThirdPartyTransport(egress.New(o)), egress.ThirdPartyTransport(egress.New(w))
			if before == nil || after == nil {
				t.Fatal("the third-party client has no *http.Transport")
			}
			if after.TLSClientConfig != nil {
				t.Errorf("TLSClientConfig %+v, want nil", after.TLSClientConfig)
			}
			if (after.DialContext != nil) != (before.DialContext != nil) || after.ForceAttemptHTTP2 != before.ForceAttemptHTTP2 {
				t.Errorf("DialContext set %v and ForceAttemptHTTP2 %v; without the overlay %v and %v",
					after.DialContext != nil, after.ForceAttemptHTTP2, before.DialContext != nil, before.ForceAttemptHTTP2)
			}
			if name == "plain" && (after.DialContext == nil || !after.ForceAttemptHTTP2) {
				t.Errorf("plain mode: DialContext set %v, ForceAttemptHTTP2 %v; want the recording dialler with HTTP/2 kept", after.DialContext != nil, after.ForceAttemptHTTP2)
			}
		})
	}
}

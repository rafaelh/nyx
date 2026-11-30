package egress_test

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/scope"
)

// configuredResolvers starts n fake resolvers and returns them with Options whose resolvers are
// those fakes, set through WithDNS as dns.resolvers sets them. It stops the test if WithDNS did
// not point the resolvers at the fakes, so that nothing is sent to the public resolvers.
func configuredResolvers(t *testing.T, n int) ([]*egresstest.DNS, egress.Options) {
	t.Helper()
	fakes, want := configuredOptions(t, n, egress.Options{})
	var d config.DNS
	for _, f := range fakes {
		d.Resolvers = append(d.Resolvers, netip.MustParseAddrPort(f.Addr))
	}
	o := egress.Options{}.WithDNS(d)
	if !slices.Equal(o.ResolverAddrs, want.ResolverAddrs) || !o.ConfiguredResolvers {
		t.Fatalf("WithDNS(%v): ResolverAddrs %v, ConfiguredResolvers %v; want %v and true",
			d.Resolvers, o.ResolverAddrs, o.ConfiguredResolvers, want.ResolverAddrs)
	}
	o.DNSTimeout, o.RateDNS = want.DNSTimeout, want.RateDNS
	return fakes, o
}

// configuredOptions starts n fake resolvers and returns them with Options that name them as the
// configured resolvers (ConfiguredResolvers set), as WithDNS gives for dns.resolvers.
func configuredOptions(t *testing.T, n int, o egress.Options) ([]*egresstest.DNS, egress.Options) {
	t.Helper()
	var fakes []*egresstest.DNS
	o.ResolverAddrs = nil
	for range n {
		f := egresstest.NewDNS(t)
		fakes = append(fakes, f)
		o.ResolverAddrs = append(o.ResolverAddrs, f.Addr)
	}
	o.ConfiguredResolvers = true
	if o.DNSTimeout == 0 {
		o.DNSTimeout = 300 * time.Millisecond
	}
	if o.RateDNS == 0 {
		o.RateDNS = 1000
	}
	return fakes, o
}

// --- WithDNS ---

// The dns settings become the Options a command builds egress from: dns.resolvers replaces the
// resolvers (as "ip:port", IPv6 bracketed) and marks them configured, dns.tcp_only sets
// DNSTCPOnly, and dns.local_resolver sets the local resolver's address.
func TestWithDNSSetsTheOptions(t *testing.T) {
	t.Parallel()
	base := egress.Options{ResolverAddrs: []string{"127.0.0.1:5300"}, LocalResolverAddr: "127.0.0.1:5301", DNSTimeout: time.Second}
	o := base.WithDNS(config.DNS{
		Resolvers: []netip.AddrPort{netip.MustParseAddrPort("10.0.0.2:53"), netip.MustParseAddrPort("[2001:db8::53]:5353")},
		TCPOnly:   true,
		Local:     netip.MustParseAddrPort("192.168.1.1:53"),
	})
	if want := []string{"10.0.0.2:53", "[2001:db8::53]:5353"}; !slices.Equal(o.ResolverAddrs, want) {
		t.Errorf("ResolverAddrs = %v, want %v", o.ResolverAddrs, want)
	}
	if !o.ConfiguredResolvers {
		t.Error("ConfiguredResolvers is false with dns.resolvers set")
	}
	if !o.DNSTCPOnly {
		t.Error("DNSTCPOnly is false with dns.tcp_only true")
	}
	if o.LocalResolverAddr != "192.168.1.1:53" {
		t.Errorf("LocalResolverAddr = %q, want 192.168.1.1:53", o.LocalResolverAddr)
	}
	if o.DNSTimeout != time.Second {
		t.Errorf("DNSTimeout = %v; WithDNS changed a setting it doesn't own", o.DNSTimeout)
	}
}

// dns.tcp_only alone leaves the resolvers as they were, and not configured: the default resolvers
// over TCP.
func TestWithDNSTCPOnlyKeepsTheResolvers(t *testing.T) {
	t.Parallel()
	o := egress.Options{ResolverAddrs: []string{"127.0.0.1:5300"}}.WithDNS(config.DNS{TCPOnly: true})
	if !o.DNSTCPOnly {
		t.Error("DNSTCPOnly is false with dns.tcp_only true")
	}
	if o.ConfiguredResolvers || !slices.Equal(o.ResolverAddrs, []string{"127.0.0.1:5300"}) {
		t.Errorf("ResolverAddrs %v, ConfiguredResolvers %v; want them unchanged", o.ResolverAddrs, o.ConfiguredResolvers)
	}
}

// With the dns settings absent or empty, the Options are unchanged (B9).
func TestWithDNSEmptyChangesNothing(t *testing.T) {
	t.Parallel()
	for name, base := range map[string]egress.Options{
		"zero":       {},
		"test hooks": {ResolverAddrs: []string{"127.0.0.1:5300"}, LocalResolverAddr: "127.0.0.1:5301", DNSTimeout: time.Second, RateDNS: 7},
	} {
		for dname, d := range map[string]config.DNS{"zero": {}, "empty list": {Resolvers: []netip.AddrPort{}}} {
			if got := base.WithDNS(d); !reflect.DeepEqual(got, base) {
				t.Errorf("%s options, %s dns: WithDNS gave %+v, want %+v", name, dname, got, base)
			}
		}
	}
}

// --- B1: the configured resolvers ---

// Each query starts at the next configured resolver in turn, and fails over to the other when
// the first gives no answer. Nothing goes to the default resolvers: the fakes answer every query.
func TestConfiguredResolversRotateAndFailOver(t *testing.T) {
	t.Parallel()
	fakes, o := configuredResolvers(t, 2)
	for _, f := range fakes {
		f.A("www.example.com", "192.0.2.10")
	}
	dnsc := egress.New(o).Clients(false, nil).DNS
	for range 4 {
		queryOK(t, dnsc, "www.example.com", mdns.TypeA, "192.0.2.10")
	}
	for i, f := range fakes {
		if n := f.Count("www.example.com", "A"); n != 2 {
			t.Errorf("resolver %d was asked %d of 4 queries, want 2: the queries don't take the resolvers in turn", i, n)
		}
	}

	fakes[0].Drop("lost.example.com")
	fakes[1].A("lost.example.com", "192.0.2.11")
	for range 2 {
		queryOK(t, dnsc, "lost.example.com", mdns.TypeA, "192.0.2.11")
	}
	if n := fakes[0].Count("lost.example.com", "A"); n == 0 {
		t.Error("no query started at the resolver that gives no answer")
	}
}

// --- B13: a refusal from the configured resolvers ---

// When every configured resolver answers REFUSED, the lookup fails with an error naming the
// resolvers, not a SERVFAIL answer.
func TestConfiguredResolversAllRefusedIsAnError(t *testing.T) {
	t.Parallel()
	fakes, o := configuredOptions(t, 2, egress.Options{})
	for _, f := range fakes {
		f.Rcode("www.example.com", mdns.RcodeRefused)
	}
	res, err := egress.New(o).Clients(false, nil).DNS.Query(context.Background(), "www.example.com", egress.TypeA)
	if err == nil {
		t.Fatalf("every configured resolver refused: %+v, no error; want an error", res)
	}
	msg := err.Error()
	for _, want := range []string{"www.example.com", "every resolver refused or gave no answer", fakes[0].Addr, fakes[1].Addr} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not contain %q", msg, want)
		}
	}
	if res.RCode != 0 || len(res.Answers) != 0 {
		t.Errorf("a failed query gave an answer %+v", res)
	}
}

// A refusal and no answer at all is the same failure, and keeps the other resolver's error.
func TestConfiguredResolversRefusedAndNoAnswerIsAnError(t *testing.T) {
	t.Parallel()
	fakes, o := configuredOptions(t, 2, egress.Options{DNSTimeout: 150 * time.Millisecond})
	fakes[0].Rcode("www.example.com", mdns.RcodeRefused)
	fakes[1].Drop("www.example.com")
	dnsc := egress.New(o).Clients(false, nil).DNS
	for range 2 { // each resolver first
		_, err := dnsc.Query(context.Background(), "www.example.com", egress.TypeA)
		if err == nil || !strings.Contains(err.Error(), "every resolver refused or gave no answer") {
			t.Errorf("a refusal and a silent resolver: %v; want an error saying every resolver refused or gave no answer", err)
		}
	}
}

// A refusal and a SERVFAIL give the SERVFAIL, as today.
func TestConfiguredResolversRefusedAndServFailIsServFail(t *testing.T) {
	t.Parallel()
	fakes, o := configuredOptions(t, 2, egress.Options{})
	fakes[0].Rcode("www.example.com", mdns.RcodeRefused)
	fakes[1].Rcode("www.example.com", mdns.RcodeServerFailure)
	dnsc := egress.New(o).Clients(false, nil).DNS
	for range 2 { // each resolver first
		res, err := dnsc.Query(context.Background(), "www.example.com", egress.TypeA)
		if err != nil || res.RCode != egress.RCodeServFail {
			t.Errorf("a refusal and a SERVFAIL: %+v, %v; want SERVFAIL and no error", res, err)
		}
	}
}

// A refusal from one configured resolver and an answer from the other give the answer.
func TestConfiguredResolversRefusedAndAnswerIsTheAnswer(t *testing.T) {
	t.Parallel()
	fakes, o := configuredOptions(t, 2, egress.Options{})
	fakes[0].Rcode("www.example.com", mdns.RcodeRefused)
	fakes[1].A("www.example.com", "192.0.2.10")
	dnsc := egress.New(o).Clients(false, nil).DNS
	for range 2 { // each resolver first
		queryOK(t, dnsc, "www.example.com", mdns.TypeA, "192.0.2.10")
	}
}

// With the default resolvers, a REFUSED from all of them is a SERVFAIL answer, as today.
func TestDefaultResolversAllRefusedIsServFail(t *testing.T) {
	t.Parallel()
	a, b := egresstest.NewDNS(t), egresstest.NewDNS(t)
	for _, f := range []*egresstest.DNS{a, b} {
		f.Rcode("www.example.com", mdns.RcodeRefused)
	}
	dnsc := egress.New(egress.Options{ResolverAddrs: []string{a.Addr, b.Addr}, DNSTimeout: 300 * time.Millisecond, RateDNS: 1000}).Clients(false, nil).DNS
	res, err := dnsc.Query(context.Background(), "www.example.com", egress.TypeA)
	if err != nil || res.RCode != egress.RCodeServFail {
		t.Errorf("the default resolvers all refused: %+v, %v; want SERVFAIL and no error", res, err)
	}
}

// --- B7 and B13 under the relay ---

// configuredRelayWorld is a relay world whose resolvers are configured (dns.resolvers), with
// dns.tcp_only set.
func configuredRelayWorld(t *testing.T, resolvers int) *relayWorld {
	t.Helper()
	w := newRelayWorld(t, worldConfig{resolvers: resolvers})
	w.opts.ConfiguredResolvers, w.opts.DNSTCPOnly = true, true
	w.eg = egress.New(w.opts)
	w.eg.SetPolicy(w.pol)
	return w
}

// Under the relay, DNS goes through it to the configured resolvers only, over the relay's own
// pooled connections; dns.tcp_only changes nothing (the resolver addresses are canaries, so a
// direct query fails the test), and a third-party hostname is still sent to the relay to resolve.
func TestRelayConfiguredResolversGoThroughTheRelay(t *testing.T) {
	t.Parallel()
	w := configuredRelayWorld(t, 2)
	for _, d := range w.dns {
		d.A("www.example.com", "192.0.2.10")
	}
	newSourceServer(t, w, "api.source.test", false)
	for range 4 {
		queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")
	}
	if _, err := w.thirdParty("api.source.test").Do(context.Background(), sourceGet("api.source.test", "/q")); err != nil {
		t.Fatalf("third-party call: %v", err)
	}
	w.assertConnect("third party", egresstest.AtypDomain, "api.source.test", 443)
	resolvers := []string{w.resolvers[0].addr, w.resolvers[1].addr}
	for _, d := range w.relay.Dests() {
		if d != "api.source.test:443" && !slices.Contains(resolvers, d) {
			t.Errorf("the relay was asked to CONNECT to %s, which is not a configured resolver", d)
		}
	}
	for _, d := range w.dns {
		if n := d.Count("api.source.test", "A") + d.Count("api.source.test", "AAAA"); n != 0 {
			t.Errorf("the source hostname was asked of a resolver %d times; under the relay, the relay resolves it", n)
		}
		if n := d.UDPQueries(); n != 0 {
			t.Errorf("a resolver received %d queries over UDP", n)
		}
	}
	if n := w.relay.Accepts(); n != 3 {
		t.Errorf("%d relay connections, want 3 (one pooled per resolver, one for the source)", n)
	}
	w.eg.Close()
	w.assertUp("configured resolvers through the relay")
}

// When the relay refuses connections to every configured resolver, the relay is unusable and its
// error names them.
func TestRelayConfiguredResolversAllRefusedIsUnusable(t *testing.T) {
	t.Parallel()
	w := configuredRelayWorld(t, 2)
	var addrs []string
	for _, r := range w.resolvers {
		w.relay.Script(r.addr, egresstest.Action{Rep: egresstest.RepNotAllowed})
		addrs = append(addrs, r.addr)
	}
	_, err := w.dnsc().Query(context.Background(), "www.example.com", egress.TypeA)
	if !errors.Is(err, egress.ErrRelayUnusable) {
		t.Errorf("query: %v; want the relay unusable", err)
	}
	w.assertDown("every configured resolver refused", egress.ErrRelayUnusable)
	want := "refuses connections to the resolvers " + strings.Join(addrs, ", ")
	if down := w.sess.Down(); down == nil || !strings.Contains(down.Error(), want) {
		t.Errorf("Down() = %v, want it to say %q", down, want)
	}
}

// A relay refusal (0x02) for one configured resolver and a DNS REFUSED from the other is not the
// relay refusing every resolver: the relay stays usable, and the query fails with the relay's
// error kept.
func TestRelayConfiguredResolversRelayRefusalAndDNSRefusedKeepTheRelayOutcome(t *testing.T) {
	t.Parallel()
	w := configuredRelayWorld(t, 2)
	w.relay.Script(w.resolvers[0].addr, egresstest.Action{Rep: egresstest.RepNotAllowed})
	w.dns[1].Rcode("www.example.com", mdns.RcodeRefused)
	for range 2 { // each resolver first
		res, err := w.dnsc().Query(context.Background(), "www.example.com", egress.TypeA)
		switch {
		case err == nil:
			t.Errorf("a relay refusal and a DNS refusal: %+v and no error; want an error", res)
		case errors.Is(err, egress.ErrRelayUnusable):
			t.Errorf("a relay refusal and a DNS refusal: %v; the relay is not unusable", err)
		case !errors.Is(err, egress.ErrRelayRefused):
			t.Errorf("a relay refusal and a DNS refusal: %v; want the relay's refusal kept (%q)", err, egress.ErrRelayRefused)
		case !strings.Contains(err.Error(), "every resolver refused or gave no answer"):
			t.Errorf("a relay refusal and a DNS refusal: %q; want it to say every resolver refused or gave no answer", err)
		}
	}
	w.assertUp("a relay refusal and a DNS refusal")
}

// --- B14: recon's refusal of non-public addresses ---

// A target name's non-public address is refused whichever resolvers are configured, with the
// same reason.
func TestHTTPNonPublicRefusalUnchangedByConfiguredResolvers(t *testing.T) {
	t.Parallel()
	_, o := configuredOptions(t, 1, egress.Options{DNSTCPOnly: true, PublicRanges: egresstest.DocumentationRanges})
	f := newHTTPFixture(t, o, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	f.pol.Scope = scope.New(scope.Config{Roots: []string{"example.com"}, Resolutions: map[string][]netip.Addr{
		"private.example.com": {addr("10.1.0.1")},
	}})
	res, err := f.client().Get(context.Background(), egress.Root("private.example.com", "http", f.port))
	r, ok := res.(egress.Refused)
	if want := "non-public address (private) from public DNS"; err != nil || !ok || !strings.Contains(r.Reason, want) {
		t.Errorf("%#v, %v; want a refusal naming %q", res, err, want)
	}
	if n := f.hits.Load(); n != 0 {
		t.Errorf("%d requests reached the non-public address", n)
	}
}

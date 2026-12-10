package egress_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// tcpOnly is an Egress with DNSTCPOnly and no relay whose one resolver is a fake, and the fake.
func tcpOnly(t *testing.T) (*egress.Egress, *egresstest.DNS) {
	t.Helper()
	d := egresstest.NewDNS(t)
	return egress.New(egress.Options{
		ResolverAddrs: []string{d.Addr}, DNSTCPOnly: true, DNSTimeout: 300 * time.Millisecond, RateDNS: 1000,
	}), d
}

// assertNoUDP fails if any of the fakes received a query over UDP.
func assertNoUDP(t *testing.T, what string, fakes ...*egresstest.DNS) {
	t.Helper()
	for i, d := range fakes {
		if n := d.UDPQueries(); n != 0 {
			t.Errorf("%s: resolver %d received %d queries over UDP, want none", what, i, n)
		}
	}
}

// --- B2: no UDP under dns.tcp_only ---

// Under dns.tcp_only, every query goes over TCP, to the configured resolvers and to the default
// ones alike, whatever the answer.
func TestTCPOnlySendsNoUDP(t *testing.T) {
	t.Parallel()
	for name, configured := range map[string]bool{"configured resolvers": true, "default resolvers": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, b := egresstest.NewDNS(t), egresstest.NewDNS(t)
			for _, d := range []*egresstest.DNS{a, b} {
				d.A("www.example.com", "192.0.2.10")
				d.TXT("www.example.com", "hello")
				d.Rcode("nx.example.com", mdns.RcodeNameError)
			}
			dnsc := egress.New(egress.Options{
				ResolverAddrs: []string{a.Addr, b.Addr}, ConfiguredResolvers: configured, DNSTCPOnly: true,
				DNSTimeout: 300 * time.Millisecond, RateDNS: 1000,
			}).Clients(false, nil).DNS
			for range 2 { // each resolver first
				queryOK(t, dnsc, "www.example.com", mdns.TypeA, "192.0.2.10")
				queryOK(t, dnsc, "www.example.com", mdns.TypeTXT, "hello")
				if res, err := dnsc.Query(context.Background(), "nx.example.com", egress.TypeA); err != nil || res.RCode != egress.RCodeNXDomain {
					t.Errorf("NXDOMAIN: %+v, %v", res, err)
				}
			}
			assertNoUDP(t, name, a, b)
			if a.TCPConns() == 0 || b.TCPConns() == 0 {
				t.Errorf("TCP connections: %d and %d; want each resolver asked over TCP", a.TCPConns(), b.TCPConns())
			}
		})
	}
}

// Under dns.tcp_only, the local resolver is asked over TCP only.
func TestTCPOnlyLocalResolverSeesTCPOnly(t *testing.T) {
	t.Parallel()
	l, d := localFixture(t, egress.Options{DNSTCPOnly: true})
	d.A("nas.corp.example", "192.0.2.10")
	d.PTR("192.0.2.40", "nas.corp.example")
	if got, err := l.Addrs(context.Background(), "nas.corp.example"); err != nil || len(got) != 1 || got[0] != addr("192.0.2.10") {
		t.Errorf("Addrs: %v, %v; want 192.0.2.10", got, err)
	}
	if got, err := l.PTR(context.Background(), addr("192.0.2.40")); err != nil || len(got) != 1 || got[0] != "nas.corp.example" {
		t.Errorf("PTR: %v, %v; want nas.corp.example", got, err)
	}
	assertNoUDP(t, "the local resolver", d)
	if d.TCPConns() == 0 {
		t.Error("the local resolver accepted no TCP connection")
	}
}

// Without dns.tcp_only, the local resolver is asked over UDP, as today.
func TestLocalResolverUsesUDPWithoutTCPOnly(t *testing.T) {
	t.Parallel()
	l, d := localFixture(t, egress.Options{})
	d.A("nas.corp.example", "192.0.2.10")
	if got, err := l.Addrs(context.Background(), "nas.corp.example"); err != nil || len(got) != 1 {
		t.Errorf("Addrs: %v, %v", got, err)
	}
	if d.UDPQueries() == 0 || d.TCPConns() != 0 {
		t.Errorf("UDP queries %d, TCP connections %d; want UDP only", d.UDPQueries(), d.TCPConns())
	}
}

// Without dns.tcp_only, a query goes over UDP, and over TCP only after a truncated answer, as
// today.
func TestWithoutTCPOnlyTruncatedAnswerFallsBackToTCP(t *testing.T) {
	t.Parallel()
	d := egresstest.NewDNS(t)
	d.A("www.example.com", "192.0.2.10")
	d.A("big.example.com", "192.0.2.11")
	d.TruncateUDP("big.example.com")
	dnsc := resolver(d.Addr, 300*time.Millisecond)

	queryOK(t, dnsc, "www.example.com", mdns.TypeA, "192.0.2.10")
	if d.UDPQueries() != 1 || d.TCPConns() != 0 {
		t.Errorf("an ordinary answer: UDP queries %d, TCP connections %d; want 1 and 0", d.UDPQueries(), d.TCPConns())
	}
	queryOK(t, dnsc, "big.example.com", mdns.TypeA, "192.0.2.11")
	if d.UDPQueries() != 2 || d.TCPConns() != 1 {
		t.Errorf("a truncated answer: UDP queries %d, TCP connections %d; want 2 and 1", d.UDPQueries(), d.TCPConns())
	}
}

// --- B2: the direct TCP connection pool ---

// A connection that gave a clean answer is reused by the next query to that resolver.
func TestTCPOnlyPoolReusesAfterACleanAnswer(t *testing.T) {
	t.Parallel()
	e, d := tcpOnly(t)
	d.A("www.example.com", "192.0.2.10")
	d.TXT("txt.example.com", "hello")
	queryOK(t, e.Clients(false, nil).DNS, "www.example.com", mdns.TypeA, "192.0.2.10")
	queryOK(t, e.Clients(false, nil).DNS, "txt.example.com", mdns.TypeTXT, "hello")
	queryOK(t, e.DNSWithTimeout(time.Second), "www.example.com", mdns.TypeA, "192.0.2.10")
	if n := d.TCPConns(); n != 1 {
		t.Errorf("three queries opened %d connections to the resolver, want 1", n)
	}
	assertNoUDP(t, "the pool", d)
}

// When the resolver has closed a pooled connection, the query retries once on a new connection
// and succeeds.
func TestTCPOnlyPoolRetriesAClosedConnection(t *testing.T) {
	t.Parallel()
	e, d := tcpOnly(t)
	d.A("www.example.com", "192.0.2.10")
	dnsc := e.Clients(false, nil).DNS
	queryOK(t, dnsc, "www.example.com", mdns.TypeA, "192.0.2.10")
	d.CloseTCP()
	queryOK(t, dnsc, "www.example.com", mdns.TypeA, "192.0.2.10")
	if n := d.TCPConns(); n != 2 {
		t.Errorf("the resolver accepted %d connections, want 2 (the closed one and its replacement)", n)
	}
}

// A reused connection that times out is not retried on a new one, and is not reused.
func TestTCPOnlyPoolDoesNotRetryATimeout(t *testing.T) {
	t.Parallel()
	e, d := tcpOnly(t)
	d.A("www.example.com", "192.0.2.10")
	d.Drop("lost.example.com")
	dnsc := e.Clients(false, nil).DNS
	queryOK(t, dnsc, "www.example.com", mdns.TypeA, "192.0.2.10")
	if _, err := dnsc.Query(context.Background(), "lost.example.com", egress.TypeA); err == nil {
		t.Fatal("a query the resolver never answers succeeded")
	}
	if n := d.TCPConns(); n != 1 {
		t.Errorf("the resolver accepted %d connections, want 1: the timed-out reused connection was retried", n)
	}
	if n := d.Count("lost.example.com", "A"); n != 1 {
		t.Errorf("the unanswered query was asked %d times, want once", n)
	}
	queryOK(t, dnsc, "www.example.com", mdns.TypeA, "192.0.2.10")
	if n := d.TCPConns(); n != 2 {
		t.Errorf("after the timeout, the resolver accepted %d connections in all, want a new one (2)", n)
	}
}

// A pooled connection idle for more than 10 seconds is dropped; one idle for less is reused.
func TestTCPOnlyPoolDropsIdleConnections(t *testing.T) {
	t.Parallel()
	e, d := tcpOnly(t)
	var offset atomic.Int64
	egress.SetDNSClock(e, func() time.Time { return time.Now().Add(time.Duration(offset.Load())) })
	d.A("www.example.com", "192.0.2.10")
	dnsc := e.Clients(false, nil).DNS

	queryOK(t, dnsc, "www.example.com", mdns.TypeA, "192.0.2.10")
	offset.Store(int64(9 * time.Second))
	queryOK(t, dnsc, "www.example.com", mdns.TypeA, "192.0.2.10")
	if n := d.TCPConns(); n != 1 {
		t.Errorf("after 9 s idle: %d connections, want the pooled one reused (1)", n)
	}
	offset.Store(int64(20 * time.Second)) // 11 s after the last query
	queryOK(t, dnsc, "www.example.com", mdns.TypeA, "192.0.2.10")
	if n := d.TCPConns(); n != 2 {
		t.Errorf("after 11 s idle: %d connections, want a new one (2)", n)
	}
}

// Close closes the idle connections and keeps none after: each later query opens a new one.
func TestTCPOnlyCloseDropsIdleConnections(t *testing.T) {
	t.Parallel()
	e, d := tcpOnly(t)
	d.A("www.example.com", "192.0.2.10")
	queryOK(t, e.Clients(false, nil).DNS, "www.example.com", mdns.TypeA, "192.0.2.10")
	e.Close()
	queryOK(t, e.Clients(false, nil).DNS, "www.example.com", mdns.TypeA, "192.0.2.10")
	queryOK(t, e.Clients(false, nil).DNS, "www.example.com", mdns.TypeA, "192.0.2.10")
	if n := d.TCPConns(); n != 3 {
		t.Errorf("the resolver accepted %d connections, want 3", n)
	}
	assertNoUDP(t, "after Close", d)
}

// Closing an Egress without the pool does nothing to its queries.
func TestCloseWithoutTCPOnlyIsHarmless(t *testing.T) {
	t.Parallel()
	d := egresstest.NewDNS(t)
	d.A("www.example.com", "192.0.2.10")
	e := egress.New(egress.Options{ResolverAddrs: []string{d.Addr}, DNSTimeout: 300 * time.Millisecond, RateDNS: 1000})
	e.Close()
	queryOK(t, e.Clients(false, nil).DNS, "www.example.com", mdns.TypeA, "192.0.2.10")
	e.Close()
}

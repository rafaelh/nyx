package egress

import (
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// Expose the private classifier to external-package tests.
var (
	ClassifyDial  = classifyDial
	UDPRoute      = udpRoute
	CertTrustWith = certTrust
)

// ThirdPartyTransport is the transport every procedure's third-party client shares, or nil if it
// is not an *http.Transport.
func ThirdPartyTransport(e *Egress) *http.Transport {
	tr, _ := e.thirdParty.Transport.(*http.Transport)
	return tr
}

// SetRelayClock makes the relay session read the time from now, for the DNS pool's idle limit.
// Call it before the session is used.
func SetRelayClock(r *Relay, now func() time.Time) { r.pool.now = now }

// StubRoute makes the route lookup report err for a until the test ends, as if this machine had
// no route to it.
func StubRoute(tb testing.TB, a netip.Addr, err error) {
	tb.Helper()
	routeOverride.Store(a, err)
	tb.Cleanup(func() { routeOverride.Delete(a) })
}

// SetDNSClock makes the direct TCP-only DNS pool of e (DNSTCPOnly without a relay) read the time
// from now, for its idle limit. Call it before e is used.
func SetDNSClock(e *Egress, now func() time.Time) { e.dnsPool.now = now }

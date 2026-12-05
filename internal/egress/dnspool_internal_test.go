package egress

import (
	"net"
	"testing"
	"time"
)

// TestCheckinDropsStaleBeforeTheLimit checks that connections idle too long don't count toward
// dnsIdleMax, so a fresh one is kept in their place rather than closed.
func TestCheckinDropsStaleBeforeTheLimit(t *testing.T) {
	t.Parallel()
	at := time.Unix(1000, 0)
	p := newDNSPool()
	p.now = func() time.Time { return at }
	var stale []net.Conn
	for range dnsIdleMax {
		c, peer := net.Pipe()
		t.Cleanup(func() { _ = peer.Close() })
		stale = append(stale, c)
		p.checkin("r", c)
	}
	at = at.Add(dnsIdleLimit + time.Second)
	fresh, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	p.checkin("r", fresh)

	got, err := p.checkout("r")
	if err != nil || got != fresh {
		t.Fatalf("checkout = %v, %v; want the fresh connection", got, err)
	}
	for i, c := range stale {
		if err := c.SetDeadline(time.Time{}); err == nil {
			t.Errorf("stale connection %d is still open", i)
		}
	}
}

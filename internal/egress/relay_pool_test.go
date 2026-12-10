package egress_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/egress"
)

// concurrently asks n queries for name at once and waits for them all.
func concurrently(t *testing.T, r egress.Resolver, n int, name, want string) {
	t.Helper()
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() { queryOK(t, r, name, mdns.TypeA, want) })
	}
	wg.Wait()
}

// The pool keeps at most four idle connections for a resolver: of six that were in use at once,
// four are reused by the next six queries and two are new.
func TestRelayDNSPoolKeepsFourIdleConnections(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.dns[0].A("slow.example.com", "192.0.2.10")
	w.dns[0].Slow(150*time.Millisecond, "slow.example.com")

	concurrently(t, w.dnsc(), 6, "slow.example.com", "192.0.2.10")
	if n := w.relay.Accepts(); n != 6 {
		t.Fatalf("six simultaneous queries opened %d relay connections, want 6", n)
	}
	concurrently(t, w.dnsc(), 6, "slow.example.com", "192.0.2.10")
	if n := w.relay.Accepts(); n != 8 {
		t.Errorf("a second six queries brought the relay connections to %d, want 8 (four reused, two new)", n)
	}
}

// A reused connection that times out is not retried on a new one: waiting out another timeout
// would double the time a silent resolver costs.
func TestRelayDNSPoolDoesNotRetryATimeout(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.dns[0].A("www.example.com", "192.0.2.10")
	w.dns[0].Drop("lost.example.com")
	queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")
	if _, err := w.dnsc().Query(context.Background(), "lost.example.com", egress.TypeA); err == nil {
		t.Fatal("a query the resolver never answers succeeded")
	}
	if n := w.relay.Accepts(); n != 1 {
		t.Errorf("%d relay connections, want 1: the timed-out reused connection was retried", n)
	}
	w.assertUp("a reused connection timed out")
}

// Closing the session closes its idle connections and keeps none after: each later query opens a
// new one.
func TestRelayCloseDropsIdleConnections(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.dns[0].A("www.example.com", "192.0.2.10")
	queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")
	w.sess.Close()
	queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")
	queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")
	if n := w.relay.Accepts(); n != 3 {
		t.Errorf("%d relay connections, want 3", n)
	}
	w.assertUp("after Close")
}

// Cancelling a query that waits on the resolver gives the context's error, and the connection
// isn't pooled.
func TestRelayDNSCancellationIsTheContextsError(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{connect: 3 * time.Second})
	w.dns[0].A("www.example.com", "192.0.2.10")
	w.dns[0].Drop("lost.example.com")
	w.eg = egressWithTimeout(w, 3*time.Second)
	_, err := w.dnsc().Query(cancelSoon(t, 100*time.Millisecond), "lost.example.com", egress.TypeA)
	if !errors.Is(err, context.Canceled) || errorsAny(err, relaySentinels) {
		t.Errorf("%v; want the context's error and no relay error", err)
	}
	queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")
	if n := w.relay.Accepts(); n != 2 {
		t.Errorf("%d relay connections, want 2: the cancelled one was reused", n)
	}
	w.assertUp("after a cancel")
}

// egressWithTimeout is a new Egress over w's options with a longer DNS timeout, so that a
// query waits on the resolver long enough to be cancelled.
func egressWithTimeout(w *relayWorld, d time.Duration) *egress.Egress {
	o := w.opts
	o.DNSTimeout = d
	return egress.New(o)
}

// Under a relay, this machine's resolver is not asked: both lookups fail closed, whatever the
// local resolver would have said, and nothing is sent.
func TestRelayLocalResolverFailsClosed(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	addrs, err := w.eg.Local().Addrs(context.Background(), "www.example.com")
	if !errors.Is(err, egress.ErrLocalUnderRelay) || len(addrs) != 0 {
		t.Errorf("Addrs: %v, %v; want %v", addrs, err, egress.ErrLocalUnderRelay)
	}
	names, err := w.eg.Local().PTR(context.Background(), addr("192.0.2.10"))
	if !errors.Is(err, egress.ErrLocalUnderRelay) || len(names) != 0 {
		t.Errorf("PTR: %v, %v; want %v", names, err, egress.ErrLocalUnderRelay)
	}
	if n := w.relay.Accepts(); n != 0 {
		t.Errorf("the relay was contacted %d times", n)
	}
}

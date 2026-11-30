package egress_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// --- Resolvers through the relay: replies ---

// A relay refusal or failure for one resolver moves on to the next, as a transport error does,
// and the query is answered by the resolver the relay reaches. Every query start is covered: the
// resolvers are taken in turn.
func TestRelayDNSMovesOnPastAFailedResolver(t *testing.T) {
	t.Parallel()
	for name, fail := range map[string]func(w *relayWorld){
		"refusal and failure": func(w *relayWorld) {
			w.relay.Script(w.resolvers[0].addr, egresstest.Action{Rep: egresstest.RepNotAllowed})
			w.relay.Script(w.resolvers[1].addr, egresstest.Action{Rep: egresstest.RepGeneralFailure})
		},
		"no CONNECT reply and no DNS answer": func(w *relayWorld) {
			w.relay.Script(w.resolvers[0].addr, egresstest.Action{Stall: true})
			w.dns[1].Drop("www.example.com")
		},
		"closed after CONNECT and host unreachable": func(w *relayWorld) {
			w.relay.Script(w.resolvers[0].addr, egresstest.Action{Close: true})
			w.relay.Script(w.resolvers[1].addr, egresstest.Action{Rep: egresstest.RepHostUnreachable})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newRelayWorld(t, worldConfig{resolvers: 3})
			w.dns[2].A("www.example.com", "192.0.2.10")
			fail(w)
			for i := range 3 {
				res, err := w.dnsc().Query(context.Background(), "www.example.com", egress.TypeA)
				if err != nil || len(res.Answers) != 1 || res.Answers[0].Value != "192.0.2.10" {
					t.Errorf("query %d: %+v, %v; want the answer from the resolver the relay reaches", i, res, err)
				}
			}
			for _, r := range w.resolvers[:2] {
				if _, ok := w.connect(r.addr); !ok {
					t.Errorf("no query tried the failing resolver %s first", r.addr)
				}
			}
			w.assertUp(name)
		})
	}
}

// When every resolver fails at the relay, the query fails with an error (transient), never a
// DNS answer such as NXDOMAIN, and the relay isn't marked down.
func TestRelayDNSEveryResolverFailedIsAnError(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{resolvers: 3})
	for _, r := range w.resolvers {
		w.relay.Script(r.addr, egresstest.Action{Rep: egresstest.RepGeneralFailure})
	}
	for name, q := range map[string]egress.Resolver{"DNS": w.dnsc(), "DNSWithTimeout": w.eg.DNSWithTimeout(time.Second)} {
		res, err := q.Query(context.Background(), "www.example.com", egress.TypeA)
		if !errors.Is(err, egress.ErrRelayFailed) {
			t.Errorf("%s: %v; want an error wrapping %q", name, err, egress.ErrRelayFailed)
		}
		if res.RCode != 0 || len(res.Answers) != 0 || len(res.CNAMEs) != 0 {
			t.Errorf("%s: a failed query gave an answer %+v", name, res)
		}
	}
	w.assertUp("every resolver failed")

	// A mix of failures and refusals is not "every resolver refused".
	w.relay.Script(w.resolvers[1].addr, egresstest.Action{Rep: egresstest.RepNotAllowed})
	w.relay.Script(w.resolvers[2].addr, egresstest.Action{Rep: egresstest.RepNotAllowed})
	if _, err := w.dnsc().Query(context.Background(), "www.example.com", egress.TypeA); err == nil || errors.Is(err, egress.ErrRelayUnusable) {
		t.Errorf("two refusals and a failure: %v; want an error that isn't the relay unusable", err)
	}
	w.assertUp("two refusals and a failure")
}

// When the relay refuses connections to every resolver in one query, the session goes down
// with a message naming the resolvers and the relay, onDown is called once, and nothing more is
// sent.
func TestRelayDNSEveryResolverRefusedStopsSending(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{resolvers: 3})
	var addrs []string
	for _, r := range w.resolvers {
		w.relay.Script(r.addr, egresstest.Action{Rep: egresstest.RepNotAllowed})
		addrs = append(addrs, r.addr)
	}
	w.target("192.0.2.10:22", loopback(serveTCP(t, sshBanner)))
	ctx := context.Background()

	res, err := w.dnsc().Query(ctx, "www.example.com", egress.TypeA)
	if !errors.Is(err, egress.ErrRelayUnusable) || len(res.Answers) != 0 {
		t.Errorf("query: %+v, %v; want the relay unusable", res, err)
	}
	w.assertDown("every resolver refused", egress.ErrRelayUnusable)
	want := "the SOCKS5 relay " + w.relayAddr() + " refuses connections to the resolvers " + strings.Join(addrs, ", ")
	if down := w.sess.Down(); down == nil || !strings.Contains(down.Error(), want) {
		t.Errorf("Down() = %v, want it to say %q", down, want)
	}

	accepts := w.relay.Accepts()
	if _, err := w.dnsc().Query(ctx, "www.example.com", egress.TypeA); !errors.Is(err, egress.ErrRelayUnusable) {
		t.Errorf("a later query: %v; want the relay unusable", err)
	}
	tres, err := w.tcp().Connect(ctx, addr("192.0.2.10"), 22)
	w.relayErr("a later port check", tres, err, egress.ErrRelayUnusable)
	if n := w.relay.Accepts() - accepts; n != 0 {
		t.Errorf("the relay was contacted %d times after every resolver was refused", n)
	}
	if n := len(w.downCalls()); n != 1 {
		t.Errorf("onDown was called %d times, want once", n)
	}
}

// --- Resolvers through the relay: the idle connection pool ---

// A connection that gave a clean answer is reused by the next query to that resolver.
func TestRelayDNSPoolReusesAfterACleanAnswer(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.dns[0].A("www.example.com", "192.0.2.10")
	w.dns[0].TXT("txt.example.com", "hello")
	queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")
	queryOK(t, w.dnsc(), "txt.example.com", mdns.TypeTXT, "hello")
	queryOK(t, w.eg.DNSWithTimeout(time.Second), "www.example.com", mdns.TypeA, "192.0.2.10")
	if n := w.relay.Accepts(); n != 1 {
		t.Errorf("three queries opened %d relay connections, want 1", n)
	}
	if n := w.dns[0].TCPConns(); n != 1 {
		t.Errorf("the resolver accepted %d connections, want 1", n)
	}
}

// A connection whose query timed out is closed, not reused.
func TestRelayDNSPoolClosesAfterATimeout(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.dns[0].A("www.example.com", "192.0.2.10")
	w.dns[0].Drop("lost.example.com")
	if _, err := w.dnsc().Query(context.Background(), "lost.example.com", egress.TypeA); err == nil {
		t.Fatal("a query the resolver never answers succeeded")
	}
	queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")
	if n := w.relay.Accepts(); n != 2 {
		t.Errorf("the query after a timeout used %d relay connections in all, want a new one (2)", n)
	}
}

// When the resolver has closed a pooled connection, the query retries once on a new connection
// and succeeds.
func TestRelayDNSPoolRetriesAClosedConnection(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.dns[0].A("www.example.com", "192.0.2.10")
	queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")
	w.dns[0].CloseTCP()
	queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")
	if n := w.relay.Accepts(); n != 2 {
		t.Errorf("%d relay connections, want 2 (the closed one and its replacement)", n)
	}
	if n := w.dns[0].TCPConns(); n != 2 {
		t.Errorf("the resolver accepted %d connections, want 2", n)
	}
}

// A pooled connection idle for more than 10 seconds is dropped at checkout; one idle for less is
// reused.
func TestRelayDNSPoolDropsIdleConnections(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	var offset atomic.Int64
	egress.SetRelayClock(w.sess, func() time.Time { return time.Now().Add(time.Duration(offset.Load())) })
	w.dns[0].A("www.example.com", "192.0.2.10")

	queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")
	offset.Store(int64(9 * time.Second))
	queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")
	if n := w.relay.Accepts(); n != 1 {
		t.Errorf("after 9 s idle: %d relay connections, want the pooled one reused (1)", n)
	}
	offset.Store(int64(20 * time.Second)) // 11 s after the last query
	queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")
	if n := w.relay.Accepts(); n != 2 {
		t.Errorf("after 11 s idle: %d relay connections, want a new one (2)", n)
	}
}

// Once the relay is down, a query sends nothing, not even on a pooled connection.
func TestRelayDNSPoolSendsNothingAfterDown(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.dns[0].A("www.example.com", "192.0.2.10")
	w.target("192.0.2.10:22", loopback(serveTCP(t, sshBanner)))
	queryOK(t, w.dnsc(), "www.example.com", mdns.TypeA, "192.0.2.10")

	w.relay.SetHandshake(egresstest.HandshakeNoAcceptable)
	if _, err := w.tcp().Connect(context.Background(), addr("192.0.2.10"), 22); !errors.Is(err, egress.ErrRelayUnusable) {
		t.Fatalf("port check: %v; want the relay unusable", err)
	}
	queries, accepts := w.dns[0].Total(), w.relay.Accepts()
	if _, err := w.dnsc().Query(context.Background(), "www.example.com", egress.TypeA); !errors.Is(err, egress.ErrRelayUnusable) {
		t.Errorf("query after down: %v; want the relay unusable", err)
	}
	if n := w.dns[0].Total() - queries; n != 0 {
		t.Errorf("%d queries reached the resolver after the relay went down", n)
	}
	if n := w.relay.Accepts() - accepts; n != 0 {
		t.Errorf("the relay was contacted %d times after it went down", n)
	}
}

// queryOK fails the test unless a query for name gets exactly the answer want.
func queryOK(t *testing.T, r egress.Resolver, name string, qtype uint16, want string) {
	t.Helper()
	res, err := r.Query(context.Background(), name, qtype)
	if err != nil || len(res.Answers) != 1 || res.Answers[0].Value != want {
		t.Errorf("query %s %s: %+v, %v; want %s", name, mdns.TypeToString[qtype], res, err, want)
	}
}

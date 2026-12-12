package egress_test

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
)

// A connect the HTTP timeout cuts short is recorded before the fetch returns. The transport keeps
// dialling after the request ends, so the job's requests, read as soon as it returns, would
// otherwise miss the address it was trying.
func TestRequestLogTargetDialCutShortIsRecordedBeforeReturn(t *testing.T) {
	t.Parallel()
	// A relay that accepts connections and never answers, so the dial waits until cancelled.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	rl := egress.NewRelay(config.Relay{Addr: netip.MustParseAddrPort(ln.Addr().String())}, nil)

	clk := &refClock{}
	eg := refTarget(t, clk, egress.Options{Relay: rl, HTTPTimeout: 100 * time.Millisecond, ConnectTimeout: time.Minute}, 80)
	ctx, rec := egress.WithRelayRecorder(context.Background())
	res, err := eg.Clients(true, nil).HTTP.Get(ctx, egress.Root("www.example.com", "http", 80))
	if ns, ok := res.(egress.NoService); err != nil || !ok || ns.Reason != egress.NoServiceTimeout {
		t.Fatalf("GET = %#v, %v; want no service by timeout", res, err)
	}
	got := rec.Requests()
	if len(got) != 1 {
		t.Fatalf("records when the fetch returned = %+v, want one", got)
	}
	wantShape(t, "cut short", got[0], egress.RequestRecord{Type: "http", Address: "127.0.0.1", Port: 80,
		URL: "http://www.example.com/", Route: "relay", Outcome: "timeout"})
}

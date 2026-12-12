package egress_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// A source whose connection opens but whose TLS handshake fails is recorded as the failed
// request it was, with the time and socket of the connection it opened.
func TestRequestLogSourceHandshakeFailure(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	eg := routingEgress(t, egress.Options{Now: clk.now}, map[string]string{"api.shodan.io": b.BaseURL("localhost")}) // no CA: the certificate is untrusted
	ctx, rec := egress.WithRelayRecorder(context.Background())

	if _, err := eg.Clients(false, []string{"api.shodan.io"}).ThirdParty.Do(ctx, sourceGet("api.shodan.io", "/q")); err == nil {
		t.Fatal("a request to a broker with an untrusted certificate succeeded")
	}
	r := recorded(t, "an untrusted certificate", rec, 1)[0]
	if r.Type != "source" || r.Route != "broker" || r.Outcome != "failed" || !isLoopbackHostPort(r.Local) {
		t.Errorf("recorded %+v, want a failed source request through the broker from a loopback socket", r)
	}
	clk.checkTimes(t, "an untrusted certificate", r, yes)
}

// The DNS queries made to reach a source that then refused every connection are recorded with
// the refused attempt, though no connection opened to carry them.
func TestRequestLogSourceLookupsOfARefusedConnection(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	d := egresstest.NewDNS(t)
	d.A("closed.source.test", "127.0.0.1")
	eg := resolvingEgress(t, d, egress.Options{ConfiguredResolvers: true, Now: clk.now},
		"http://closed.source.test:"+strconv.Itoa(portOf(t, closedAddr(t))))
	ctx, rec := egress.WithRelayRecorder(context.Background())

	if _, err := eg.Clients(false, []string{sourceHost}).ThirdParty.Do(ctx, sourceGet(sourceHost, "/q")); err == nil {
		t.Fatal("a request to a closed port succeeded")
	}
	got := rec.Requests()
	if n := len(ofType(got, "dns")); n != 2 {
		t.Errorf("%d DNS queries recorded, want the A and AAAA queries: %+v", n, got)
	}
	srcs := ofType(got, "source")
	if len(srcs) != 1 || srcs[0].Outcome != "refused" {
		t.Errorf("source requests %+v, want the one refused attempt", srcs)
	}
	distinctIDs(t, "lookups and the attempt", got...)
}

// A request whose connection the target closes after reading it, without a reply, has no answer;
// one the target resets has failed.
func TestRequestLogTargetClosedAfterRequest(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	closes := serveTCP(t, func(c net.Conn) { _, _ = c.Read(make([]byte, 1024)) })
	resets := serveTCP(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 1024))
		_ = c.(*net.TCPConn).SetLinger(0)
	})
	eg := refTarget(t, clk, egress.Options{}, closes, resets)
	for _, c := range []struct {
		what    string
		port    int
		outcome string
	}{{"closed", closes, "no-answer"}, {"reset", resets, "failed"}} {
		ctx, rec := egress.WithRelayRecorder(context.Background())
		if res, err := eg.Clients(true, nil).HTTP.Get(ctx, egress.Root("www.example.com", "http", c.port)); err != nil || !isNoService(res) {
			t.Fatalf("%s: %#v, %v; want no service", c.what, res, err)
		}
		r := recorded(t, c.what, rec, 1)[0]
		if r.Outcome != c.outcome {
			t.Errorf("%s: outcome %q, want %q", c.what, r.Outcome, c.outcome)
		}
		clk.checkTimes(t, c.what, r, yes)
	}
}

func isNoService(res egress.HTTPResult) bool {
	_, ok := res.(egress.NoService)
	return ok
}

// A connection the run's cancellation ends is not a request to record.
func TestRequestLogCancelledConnectRecordsNothing(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	w, _ := refRelayWorld(t, clk, worldConfig{connect: 5 * time.Second}, nil)
	w.script("192.0.2.30:22", egresstest.Action{Stall: true})
	ctx, rec := egress.WithRelayRecorder(context.Background())
	ctx, cancel := context.WithCancel(ctx)
	time.AfterFunc(50*time.Millisecond, cancel)

	if _, err := w.tcp().Connect(ctx, addr("192.0.2.30"), 22); err == nil {
		t.Fatal("a cancelled port check returned no error")
	}
	recorded(t, "a cancelled connect", rec, 0)
}

// A HEAD request, whose answer has no body, is recorded as any other.
func TestRequestLogTargetHeadersOnlyAnswer(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	srv := newSeenServer(t, false, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(1<<20))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "short")
	})
	eg := refTarget(t, clk, egress.Options{}, srv.port)
	ctx, rec := egress.WithRelayRecorder(context.Background())
	if _, err := eg.Clients(true, nil).HTTP.Head(ctx, egress.Root("www.example.com", "http", srv.port)); err != nil {
		t.Fatal(err)
	}
	if r := recorded(t, "HEAD", rec, 1)[0]; r.Outcome != "" {
		t.Errorf("outcome %q, want none for a request that was answered", r.Outcome)
	}
}

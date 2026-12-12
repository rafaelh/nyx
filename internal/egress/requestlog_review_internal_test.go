package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A query its context's deadline ended is recorded as unanswered, although closing the
// connection makes the read fail as closed rather than as timed out. A cancelled one is not
// recorded.
func TestRecordDNSContextEnded(t *testing.T) {
	t.Parallel()
	closed := &net.OpError{Op: "read", Net: "udp", Err: net.ErrClosed}

	ctx, rec := WithRelayRecorder(context.Background())
	expired, cancel := context.WithDeadline(ctx, time.Unix(1, 0))
	defer cancel()
	recordDNS(expired, RequestRecord{Type: requestDNS}, closed)
	got := rec.Requests()
	if len(got) != 1 || got[0].Outcome != reqNoAnswer {
		t.Fatalf("after the deadline: records = %+v, want one with outcome %q", got, reqNoAnswer)
	}

	ctx, rec = WithRelayRecorder(context.Background())
	stopped, stop := context.WithCancel(ctx)
	stop()
	recordDNS(stopped, RequestRecord{Type: requestDNS}, closed)
	if got := rec.Requests(); len(got) != 0 {
		t.Fatalf("after cancelling: records = %+v, want none", got)
	}
}

// A query's name is recorded without its trailing dot, except the root's, which stays ".".
func TestDNSQueryName(t *testing.T) {
	t.Parallel()
	e := &Egress{}
	for name, want := range map[string]string{"www.example.com.": "www.example.com", ".": "."} {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeNS)
		if got := e.dnsQuery(m, "192.0.2.53:53", "udp").Name; got != want {
			t.Errorf("dnsQuery(%q).Name = %q, want %q", name, got, want)
		}
	}
}

// The recorded server name is the one crypto/tls sends: without a trailing dot.
func TestHTTPLogServerName(t *testing.T) {
	t.Parallel()
	ctx, _ := WithRelayRecorder(context.Background())
	e := &Egress{}
	tg := target{scheme: "https", port: 443}
	if l := e.newHTTPLog(ctx, ctx, tg, "www.example.com.", "https://www.example.com./", ""); l.serverName != "www.example.com" {
		t.Errorf("serverName = %q, want %q", l.serverName, "www.example.com")
	}
	if l := e.newHTTPLog(ctx, ctx, tg, "192.0.2.1", "https://192.0.2.1/", ""); l.serverName != "" {
		t.Errorf("serverName for an address = %q, want none", l.serverName)
	}
}

// A connect the HTTP timeout cuts short, by cancelling the transport's dial once the fetch has
// returned, timed out; one cancelled for another reason failed.
func TestHTTPLogDialCutShort(t *testing.T) {
	t.Parallel()
	a := netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		cause error
		want  string
	}{
		{ErrHTTPTimeout, reqTimeout},
		{errors.New("other"), reqFailed},
	} {
		ctx, rec := WithRelayRecorder(context.Background())
		fetch, cancel := context.WithCancelCause(ctx)
		cancel(tc.cause)
		l := (&Egress{}).newHTTPLog(ctx, fetch, target{scheme: "http", port: 80}, "www.example.com", "http://www.example.com/", "")
		l.dialFailed(a, time.Unix(1, 0), context.Canceled, &connNote{tried: true})
		got := rec.Requests()
		if len(got) != 1 || got[0].Outcome != tc.want {
			t.Errorf("cause %v: records = %+v, want one with outcome %q", tc.cause, got, tc.want)
		}
	}
}

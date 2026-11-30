package cli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/setup"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// A key test's reason never shows the relay's password, even from a source that echoes it. The
// relay here is a password without an address, which sets no relay, so the source is reached
// directly and the redaction alone is under test.
func TestTestKey_TheRelayPasswordIsMaskedInTheReason(t *testing.T) {
	t.Parallel()
	const pass = "Pw-9f3kLq2Zx-relay"
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusInternalServerError)
		_, _ = rw.Write([]byte(`{"error":"upstream said ` + pass + `"}`))
	}))
	t.Cleanup(srv.Close)
	opts := egress.Options{SourceBaseURLs: map[string]string{"api.shodan.io": srv.URL}, HTTPTimeout: 5 * time.Second}
	relay := config.Relay{Username: "u", Password: config.Secret(pass)}
	res := testKey(context.Background(), opts, "shodan", config.Secret("shodan-key-0123456789"), config.Network{Relay: relay})
	if res.Status != setup.TestUnknown || !strings.Contains(res.Reason, "upstream said") {
		t.Fatalf("result %+v, want could not check with the source's words", res)
	}
	if strings.Contains(res.Reason, pass) {
		t.Errorf("the reason shows the relay password: %q", res.Reason)
	}
}

// A relay setting that can't be used is worded with the path, and quotes no credential.
func TestRelayProblem(t *testing.T) {
	t.Parallel()
	var probs clierr.Problems
	probs.Add("egress.socks5_password", "", "egress.socks5_password: not set; it must be set with egress.socks5_username", "")
	got := relayProblem("/home/u/nyx.yaml", probs.Err())
	want := "the relay setting in /home/u/nyx.yaml is invalid: egress.socks5_password: not set; it must be set with egress.socks5_username"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The network settings' reason names the dns section when every problem is in it, the relay when
// none is, and neither when both have problems, so a DNS problem is never called a relay one.
func TestNetworkProblem(t *testing.T) {
	t.Parallel()
	const path = "/home/u/nyx.yaml"
	relayProb := clierr.Problem{Name: "egress.socks5", Message: "egress.socks5: invalid value"}
	dnsProb := clierr.Problem{Name: "dns.resolvers", Message: "dns.resolvers: invalid value"}
	for _, c := range []struct {
		name  string
		probs clierr.Problems
		want  string
	}{
		{"relay only", clierr.Problems{relayProb}, "the relay setting in " + path + " is invalid: "},
		{"dns only", clierr.Problems{dnsProb}, "the DNS setting in " + path + " is invalid: "},
		{"both", clierr.Problems{relayProb, dnsProb}, "the network settings in " + path + " are invalid: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := networkProblem(path, c.probs.Err())
			if !strings.HasPrefix(got, c.want) {
				t.Errorf("got %q, want it to start %q", got, c.want)
			}
			for _, p := range c.probs {
				if !strings.Contains(got, p.Message) {
					t.Errorf("got %q, want it to hold %q", got, p.Message)
				}
			}
		})
	}
}

// Both sources failing for the same relay error is one message, the relay's; any other failure is
// not.
func TestSharedRelayReason(t *testing.T) {
	t.Parallel()
	const msg = "the SOCKS5 relay 127.0.0.1:1080 is unusable: it failed"
	src := func(name string, code clierr.Code, reason string) threatdata.SourceResult {
		return threatdata.SourceResult{Source: name, Outcome: threatdata.Failed, Code: code, Reason: reason, Relay: true}
	}
	other := func(name, reason string) threatdata.SourceResult {
		return threatdata.SourceResult{Source: name, Outcome: threatdata.Failed, Code: clierr.NetworkError, Reason: reason}
	}
	for _, c := range []struct {
		name   string
		failed []threatdata.SourceResult
		want   string
		ok     bool
	}{
		{"the same relay error", []threatdata.SourceResult{src("a", clierr.NetworkError, msg), src("b", clierr.NetworkError, msg)}, msg, true},
		{"one source", []threatdata.SourceResult{src("a", clierr.AuthFailed, "the SOCKS5 relay x rejected the credentials")},
			"the SOCKS5 relay x rejected the credentials", true},
		{"different reasons", []threatdata.SourceResult{src("a", clierr.NetworkError, msg), src("b", clierr.NetworkError, msg+"!")}, "", false},
		{"not a relay's", []threatdata.SourceResult{other("a", "drop_v4: EOF"), other("b", "drop_v4: EOF")}, "", false},
		{"one a relay's", []threatdata.SourceResult{src("a", clierr.NetworkError, msg), other("b", msg)}, "", false},
	} {
		if got, ok := sharedRelayReason(c.failed); got != c.want || ok != c.ok {
			t.Errorf("%s: %q, %v; want %q, %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

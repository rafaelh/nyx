package egress

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// A dial host of localhost, in any case and with a trailing dot, is dialled as 127.0.0.1 with its
// port; any other host is dialled as given.
func TestLocalhostAsIP(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"localhost:8443":       "127.0.0.1:8443",
		"LOCALHOST.:443":       "127.0.0.1:443",
		"broker.example:443":   "broker.example:443",
		"localhost.example:80": "localhost.example:80",
		"127.0.0.5:80":         "127.0.0.5:80",
		"[::1]:8080":           "[::1]:8080",
		"localhost":            "localhost", // no port: left for the dialler to reject
	} {
		if got := localhostAsIP(in); got != want {
			t.Errorf("localhostAsIP(%q) = %q, want %q", in, got, want)
		}
	}
}

// In plain mode every broker gets the dial function that records the connection, with HTTP/2 kept;
// for a localhost broker it takes localhost as 127.0.0.1 without a lookup (see
// TestMapLocalhostDialsTheLoopbackAddress).
func TestPlainModeDialsLocalhostBrokersWithoutALookup(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		broker string
		dial   bool
	}{
		"localhost broker": {"https://localhost:8443", true},
		"named broker":     {"https://broker.example", true},
		"address broker":   {"https://127.0.0.1:8443", true},
	} {
		u, _ := url.Parse(c.broker)
		e := New(Options{Brokers: map[string]*url.URL{"api.shodan.io": u}})
		tr := e.thirdParty.Transport.(*http.Transport)
		if got := tr.DialContext != nil; got != c.dial {
			t.Errorf("%s: dial function installed = %v, want %v", name, got, c.dial)
		}
		if c.dial && !tr.ForceAttemptHTTP2 {
			t.Errorf("%s: HTTP/2 is not attempted with the dial function installed", name)
		}
	}
}

// The dial function every mode installs hands the dialler beneath it 127.0.0.1 for a localhost
// broker, so neither this machine's resolver nor nyx's is asked for localhost.
func TestMapLocalhostDialsTheLoopbackAddress(t *testing.T) {
	t.Parallel()
	var got []string
	dial := mapLocalhost(func(_ context.Context, _, hostport string, _ *connNote) (net.Conn, error) {
		got = append(got, hostport)
		return nil, errors.New("not dialled")
	})
	for _, hp := range []string{"localhost:8443", "Localhost.:443", "broker.example:443"} {
		_, _ = dial(context.Background(), "tcp", hp, nil)
	}
	want := []string{"127.0.0.1:8443", "127.0.0.1:443", "broker.example:443"}
	if !slices.Equal(got, want) {
		t.Errorf("dialled %v, want %v", got, want)
	}
}

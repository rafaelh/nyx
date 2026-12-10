package cli

import (
	"net/netip"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
)

// A session gives its options the dns and sources settings and its relay, keeps the base's own
// options, and builds one Egress however often it is asked.
func TestOpenNetwork_AppliesTheNetworkSettingsAndRelay(t *testing.T) {
	t.Parallel()
	relay := config.Relay{Addr: netip.MustParseAddrPort("127.0.0.1:1080")}
	n := config.Network{Relay: relay, DNS: config.DNS{TCPOnly: true},
		Sources: config.Sources{BaseURLs: map[string]string{"api.shodan.io": "http://127.0.0.1:8080"}}}
	s := openNetwork(egress.Options{UserAgent: "test"}, n, nil)
	defer s.Close()
	o := s.Options()
	if s.Relay() == nil || o.Relay != s.Relay() || s.Relay().String() != relay.String() {
		t.Errorf("relay %v in options %v, want the session's relay %v", s.Relay(), o.Relay, relay)
	}
	if !o.DNSTCPOnly || o.Brokers["api.shodan.io"] == nil || o.UserAgent != "test" {
		t.Errorf("options %+v, want dns.tcp_only, the broker and the base's User-Agent", o)
	}
	if first := s.Egress(); s.Egress() != first {
		t.Error("Egress built a second Egress")
	}
}

// Without a relay the session has none, and it closes whether or not its Egress was built.
func TestOpenNetwork_WithoutARelayOrEgress(t *testing.T) {
	t.Parallel()
	s := openNetwork(egress.Options{}, config.Network{DNS: config.DNS{TCPOnly: true}}, nil)
	if s.Relay() != nil || s.Options().Relay != nil {
		t.Errorf("relay %v, want none", s.Relay())
	}
	s.Close()

	built := openNetwork(egress.Options{}, config.Network{DNS: config.DNS{TCPOnly: true}}, nil)
	built.Egress()
	built.Close()
}

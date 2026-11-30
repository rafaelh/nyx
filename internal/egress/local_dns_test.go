package egress_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// A lookup dns.local_resolver doesn't answer in time is still ErrLocalTimeout, and its error
// names that resolver instead of this machine's.
func TestLocalTimeoutNamesTheConfiguredResolver(t *testing.T) {
	t.Parallel()
	for name, tcpOnly := range map[string]bool{"udp": false, "tcp only": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := egresstest.NewDNS(t)
			d.A("slow.corp.example", "192.0.2.30")
			d.Drop("slow.corp.example")
			o := egress.Options{
				LocalResolverAddr: d.Addr, LocalResolverName: "dns.local_resolver (" + d.Addr + ")",
				DNSTCPOnly: tcpOnly, DNSTimeout: 150 * time.Millisecond,
			}
			l := egress.New(o).Local()

			_, err := l.Addrs(context.Background(), "slow.corp.example")
			if !errors.Is(err, egress.ErrLocalTimeout) {
				t.Fatalf("err = %v, want ErrLocalTimeout", err)
			}
			if msg := err.Error(); !strings.Contains(msg, o.LocalResolverName) || strings.Contains(msg, "this machine's resolver") {
				t.Errorf("err = %q; want it to name %q and not this machine's resolver", msg, o.LocalResolverName)
			}
		})
	}
}

// Without a name, the timeout error says this machine's resolver, as today.
func TestLocalTimeoutWithoutANameIsThisMachinesResolver(t *testing.T) {
	t.Parallel()
	l, d := localFixture(t, egress.Options{DNSTimeout: 150 * time.Millisecond})
	d.Drop("slow.corp.example")
	_, err := l.Addrs(context.Background(), "slow.corp.example")
	if !errors.Is(err, egress.ErrLocalTimeout) || !strings.Contains(err.Error(), "this machine's resolver did not answer in time") {
		t.Errorf("err = %v, want ErrLocalTimeout saying this machine's resolver did not answer in time", err)
	}
}

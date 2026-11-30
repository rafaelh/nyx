package cli_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// A relay that can't be used fails both sources, and the error says so once, as the relay's own
// message, not as a summary of every source failing. The human output still lists each source.
func TestRelayThreat_AnUnusableRelayIsOneMessage(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range modes {
		t.Run(fmt.Sprintf("json=%v", jsonMode), func(t *testing.T) {
			t.Parallel()
			w, rig := threatRelayWorld(t)
			rig.SetHandshake(egresstest.HandshakeNoAcceptable)
			w.h.relay(rig.Addr)
			code := w.update(jsonArgs(jsonMode)...)
			if code != 1 {
				t.Fatalf("exit %d, want 1\nstderr %q", code, w.h.stderr.String())
			}
			want := "the SOCKS5 relay " + rig.Addr + " is unusable"
			if jsonMode {
				f := w.h.theError(true)
				if f.code != "NETWORK_ERROR" || !f.transient || !strings.HasPrefix(f.msg, want) || strings.Contains(f.msg, "every source failed") ||
					strings.Count(f.msg, rig.Addr) != 1 {
					t.Errorf("error %+v, want a transient NETWORK_ERROR with the relay's message once", f)
				}
			} else if first, _, _ := strings.Cut(w.h.stderr.String(), "\n"); !strings.HasPrefix(first, "error: "+want) ||
				strings.Contains(w.h.stderr.String(), "every source failed") {
				t.Errorf("stderr's error is not the relay's message:\n%s", w.h.stderr.String())
			}
			if got := w.requests(); len(got) != 0 {
				t.Errorf("the hosts saw %v", got)
			}
			rig.silent(w.h)
		})
	}
}

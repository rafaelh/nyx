package setup_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// A relay that can't be used fails both sources, and the error says so once, as the relay's own
// message, not as a summary of every source failing, nor again on a line for each source. The
// hint still names each source.
func TestRelayThreat_AnUnusableRelayIsOneMessage(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		t.Run(fmt.Sprintf("json=%v", jsonMode), func(t *testing.T) {
			t.Parallel()
			w, rig := threatRelayWorld(t)
			rig.SetHandshake(egresstest.HandshakeNoAcceptable)
			w.h.Relay(rig.Addr)
			code := w.update(clitest.JSONArgs(jsonMode)...)
			if code != 1 {
				t.Fatalf("exit %d, want 1\nstderr %q", code, w.h.Stderr.String())
			}
			want := "the SOCKS5 relay " + rig.Addr + " is unusable"
			if jsonMode {
				f := w.h.TheError(true)
				if f.Code != "NETWORK_ERROR" || !f.Transient || !strings.HasPrefix(f.Message, want) || strings.Contains(f.Message, "every source failed") ||
					strings.Count(f.Message, rig.Addr) != 1 {
					t.Errorf("error %+v, want a transient NETWORK_ERROR with the relay's message once", f)
				}
			} else if stderr := w.h.Stderr.String(); !strings.HasPrefix(stderr, "error: "+want) ||
				strings.Contains(stderr, "every source failed") || strings.Count(stderr, rig.Addr) != 1 ||
				!strings.Contains(stderr, "hint: spamhaus can be updated now; ipapi.is can be updated now") {
				t.Errorf("stderr is not the relay's message once, with a hint for each source:\n%s", stderr)
			}
			if got := w.requests(); len(got) != 0 {
				t.Errorf("the hosts saw %v", got)
			}
			rig.Silent(w.h)
		})
	}
}

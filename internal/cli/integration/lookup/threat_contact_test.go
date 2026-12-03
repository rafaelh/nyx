package lookup_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress/egresstest/threatfeed"
)

// nyx ip with every key, --active included, sends neither host anything, for an address the
// built-in lists hold or not.
func TestThreatHosts_IPSendsThemNothing(t *testing.T) { // mutation target
	t.Parallel()
	w := newIPWorld(t)
	w.h.Abusive, w.h.Drop = nil, nil // the embedded copies
	w.seed("8.8.4.4")
	w.dns.A("host.example.org", "8.8.4.4")
	w.sealProbes([]string{"8.8.4.4"})
	c := threatfeed.NewCanaries(t, &w.h.Egress)
	for _, args := range [][]string{{"8.8.4.4", "host.example.org", "--fields", "all"}, {"8.8.4.4", "--active", "--fields", "all"}} {
		if code := w.runJSON(args...); code != 0 && code != 7 {
			t.Fatalf("%v: exit %d: %s", args, code, w.h.Stderr.String())
		}
	}
	c.Untouched(t, "nyx ip")
}

// nyx cve sends neither host anything.
func TestThreatHosts_CVESendsThemNothing(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	nvd.entry("CVE-2021-44228")
	c := threatfeed.NewCanaries(t, &h.Egress) // after newNVD, which replaces SourceBaseURLs
	if code := cveRun(h, true, "CVE-2021-44228"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	c.Untouched(t, "nyx cve")
}

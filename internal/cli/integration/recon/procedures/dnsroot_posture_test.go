package procedures_test

import (
	"slices"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// dnsTypes are the sorted types of the current risk-dns.csv rows of root.
func dnsTypes(w *world, root string) []string {
	var out []string
	for _, r := range current(w.table(clitest.Engagement, "risk-dns.csv")) {
		if r["root"] == root {
			out = append(out, r["type"])
		}
	}
	slices.Sort(out)
	return out
}

// A root's zone, applicable CAA records and DS record decide its DNS findings. A root whose
// registrable domain has no SOA record does not exist, so it has none.
func TestDNSRoot_Posture(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		dns  func(w *world)
		want []string
	}{
		{"signed, with CAA", func(w *world) {
			w.dns.SOA("example.com", "ns1.dns-host.test", "hostmaster.example.com")
			w.dns.CAA("example.com", 0, "issue", "letsencrypt.org")
			w.dns.DS("example.com", "ABCDEF0123456789")
		}, nil},
		{"unsigned, with no CAA", func(w *world) {
			w.dns.SOA("example.com", "ns1.dns-host.test", "hostmaster.example.com")
		}, []string{"caa-missing", "dnssec-unsigned"}},
		{"CAA that sets only iodef", func(w *world) {
			w.dns.SOA("example.com", "ns1.dns-host.test", "hostmaster.example.com")
			w.dns.CAA("example.com", 0, "iodef", "mailto:security@example.com")
			w.dns.DS("example.com", "ABCDEF0123456789")
		}, []string{"caa-missing"}},
		{"no zone", func(*world) {}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			c.dns(w)
			runRoot(t, w)
			if got := dnsTypes(w, "example.com"); !slices.Equal(got, c.want) {
				t.Errorf("risk-dns.csv types = %v, want %v\n%s", got, c.want, w.file(clitest.Engagement, "risk-dns.csv"))
			}
		})
	}
}

// A root below its zone's apex takes the zone's DS record and the nearest CAA records above it,
// as a certificate authority would; the climb stops at the registrable domain.
func TestDNSRoot_PostureClimbsToTheZone(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.A("app.example.com", "203.0.113.7")
	w.dns.SOA("example.com", "ns1.dns-host.test", "hostmaster.example.com")
	w.dns.CAA("example.com", 0, "issue", "letsencrypt.org")
	if code := w.run("--passive", "-e", clitest.Engagement, "app.example.com"); code != 0 {
		t.Fatalf("exit %d\n%s", code, w.h.Stdout.String())
	}
	if got := dnsTypes(w, "app.example.com"); !slices.Equal(got, []string{"dnssec-unsigned"}) {
		t.Fatalf("risk-dns.csv types = %v, want only dnssec-unsigned\n%s", got, w.file(clitest.Engagement, "risk-dns.csv"))
	}
	r := current(w.table(clitest.Engagement, "risk-dns.csv"))[0]
	if want := "the zone example.com, which holds app.example.com, is not signed"; !strings.Contains(r["detail"], want) {
		t.Errorf("detail = %q, want it to contain %q", r["detail"], want)
	}
	if n := w.dns.Count("app.example.com", "DS"); n != 0 {
		t.Errorf("DS was asked of app.example.com, which is no zone apex, %d times", n)
	}
	if w.dns.Count("example.com", "DS") == 0 {
		t.Error("DS was not asked of the zone example.com")
	}
	if n := w.dns.Count("com", "SOA") + w.dns.Count("com", "CAA"); n != 0 {
		t.Errorf("the climb went past the registrable domain to com: %d queries", n)
	}
}

// A resolver failure fails the posture job rather than reading as a missing record: nothing is
// flagged until a run gets an answer.
func TestDNSRoot_PostureServFail(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.SOA("example.com", "ns1.dns-host.test", "hostmaster.example.com")
	w.dns.RcodeType("example.com", "DS", mdns.RcodeServerFailure)
	runRootPartial(t, w, "dnsroot", 1)
	if got := dnsTypes(w, "example.com"); got != nil {
		t.Errorf("risk-dns.csv types = %v after a SERVFAIL, want none", got)
	}

	w.dns.ClearRcodeType("example.com", "DS")
	runRoot(t, w, "--resume", "-e", clitest.Engagement)
	if got := dnsTypes(w, "example.com"); !slices.Equal(got, []string{"caa-missing", "dnssec-unsigned"}) {
		t.Errorf("risk-dns.csv types after resuming = %v", got)
	}
}

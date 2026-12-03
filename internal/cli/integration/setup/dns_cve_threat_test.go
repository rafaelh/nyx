package setup_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// ---- the threat-data update ----

// dnsThreatWorld is a threat world whose two hosts are reached by the hostnames spamhaus.test and
// ipapi.test, with a fake DNS that answers nothing until the test says so.
func dnsThreatWorld(t *testing.T) (*threatWorld, *egresstest.DNS) {
	t.Helper()
	w := newThreatWorld(t)
	w.h.Egress.SourceBaseURLs = map[string]string{
		threatdata.SpamhausHost: egresstest.HostURL(t, w.sh.URL, "spamhaus.test"),
		threatdata.IpapiHost:    egresstest.HostURL(t, w.ip.URL, "ipapi.test"),
	}
	return w, egresstest.NewDNS(t)
}

// dnsThreatAnswer makes d answer both hostnames with loopback.
func dnsThreatAnswer(d *egresstest.DNS) {
	d.A("spamhaus.test", "127.0.0.1")
	d.A("ipapi.test", "127.0.0.1")
}

// dnsThreatAsked fails the test unless d was asked for both hostnames.
func dnsThreatAsked(t *testing.T, d *egresstest.DNS) {
	t.Helper()
	for _, host := range []string{"spamhaus.test", "ipapi.test"} {
		if d.Count(host, "A") == 0 {
			t.Errorf("the resolver was never asked for %s", host)
		}
	}
}

// The update resolves both hosts through the configured resolvers when dns.resolvers is set,
// and through the default resolvers over TCP alone when only dns.tcp_only is set.
func TestDNSThreat_HostnamesAreResolvedThroughNyx(t *testing.T) { // mutation target
	t.Parallel()
	t.Run("dns.resolvers", func(t *testing.T) {
		t.Parallel()
		w, d := dnsThreatWorld(t)
		dnsThreatAnswer(d)
		w.h.Set("dns.resolvers", []string{d.Addr})
		if code := w.update("--json"); code != 0 {
			t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
		}
		if got := w.requests(); len(got) != len(tdFiveRequests) {
			t.Errorf("the hosts saw %v, want one request per list", got)
		}
		dnsThreatAsked(t, d)
		clitest.DNSReconCanarySilent(t, w.h)
	})
	t.Run("dns.tcp_only", func(t *testing.T) {
		t.Parallel()
		w, d := dnsThreatWorld(t)
		dnsThreatAnswer(d)
		tcpOnly := egresstest.NewCountingResolver(t, d.Addr)
		w.h.Egress.ResolverAddrs = []string{tcpOnly.Addr}
		w.h.Set("dns.tcp_only", true)
		if code := w.update("--json"); code != 0 {
			t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
		}
		if got := w.requests(); len(got) != len(tdFiveRequests) {
			t.Errorf("the hosts saw %v, want one request per list", got)
		}
		dnsThreatAsked(t, d)
		if n := tcpOnly.UDP.Load(); n != 0 || tcpOnly.TCP.Load() == 0 {
			t.Errorf("the default resolver received %d datagrams and %d TCP connections, want TCP only", n, tcpOnly.TCP.Load())
		}
	})
}

// Hostnames the configured resolvers don't resolve fail the update as unreachable hosts do: a
// transient NETWORK_ERROR, and the hosts are sent nothing.
func TestDNSThreat_AFailedLookupIsANetworkFailure(t *testing.T) {
	t.Parallel()
	w, d := dnsThreatWorld(t) // d answers NXDOMAIN for both
	w.h.Set("dns.resolvers", []string{d.Addr})
	code := w.update("--json")
	if code != 1 {
		t.Fatalf("exit %d, want 1\nstdout %s\nstderr %s", code, w.h.Stdout.String(), w.h.Stderr.String())
	}
	if f := threatFailure(w.h, true); f.Code != "NETWORK_ERROR" || !f.Transient {
		t.Errorf("error %+v, want a transient NETWORK_ERROR", f)
	}
	if got := w.requests(); len(got) != 0 {
		t.Errorf("the hosts saw %v", got)
	}
	dnsThreatAsked(t, d)
	clitest.DNSReconCanarySilent(t, w.h)
}

// An invalid dns.* value or an unknown key under dns stops the update with INVALID_INPUT naming
// the key, before anything is sent.
func TestDNSThreat_InvalidSettingExits2BeforeSending(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range clitest.DNSReconInvalid {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			w, d := dnsThreatWorld(t)
			dnsThreatAnswer(d)
			w.h.Egress.ResolverAddrs = []string{d.Addr}
			w.h.Set(c.Key, c.Val)
			f := w.h.Failed(w.update("--json"), 2, true)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, c.Want) {
				t.Errorf("error %+v: want INVALID_INPUT naming %s", f, c.Want)
			}
			if got := w.requests(); len(got) != 0 {
				t.Errorf("the hosts saw %v", got)
			}
			if d.Total() != 0 {
				t.Error("the resolver was asked after a validation error")
			}
			w.h.Untouched()
		})
	}
}

// Other problems in the file don't stop the update, which still uses its valid dns settings.
func TestDNSThreat_OtherProblemsInTheFileDontStopIt(t *testing.T) {
	t.Parallel()
	w, d := dnsThreatWorld(t)
	dnsThreatAnswer(d)
	clitest.WriteFile(t, filepath.Dir(w.h.ConfigPath()), "config.yaml",
		"bogus: 1\nconcurrency: abc\nrate:\n  dns: fast\ndns:\n  resolvers:\n    - "+d.Addr+"\n")
	if code := w.update("--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
	}
	if got := w.requests(); len(got) != len(tdFiveRequests) {
		t.Errorf("the hosts saw %v, want one request per list", got)
	}
	dnsThreatAsked(t, d)
	clitest.DNSReconCanarySilent(t, w.h)
}

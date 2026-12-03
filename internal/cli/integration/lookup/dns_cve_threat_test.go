package lookup_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/relayfixture"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/lookup/cve"
)

// The dns.* settings as nyx cve and the threat-data update see them: their sources are loopback
// fakes named by hostnames (nvd.test, spamhaus.test, ipapi.test) that only a fake DNS answers,
// so a lookup through the system resolver fails.

const dnsCVEID = "CVE-2021-44228"

// dnsCVEWorld is a harness whose NVD is a fake reached by the hostname nvd.test, with a fake DNS
// that answers nothing until the test says so.
func dnsCVEWorld(t *testing.T) (*clitest.Harness, *nvdFake, *egresstest.DNS) {
	t.Helper()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	nvd.entry(dnsCVEID)
	nvd.entry("CVE-2023-4863")
	h.Egress.SourceBaseURLs[cve.Host] = egresstest.HostURL(t, nvd.srv.URL, "nvd.test")
	return h, nvd, egresstest.NewDNS(t)
}

// ---- nyx cve ----

// nyx cve resolves the NVD's hostname through the configured resolvers when dns.resolvers is
// set, and through the default resolvers over TCP alone when only dns.tcp_only is set.
func TestDNSCVE_NVDHostnameIsResolvedThroughNyx(t *testing.T) { // mutation target
	t.Parallel()
	t.Run("dns.resolvers", func(t *testing.T) {
		t.Parallel()
		h, nvd, d := dnsCVEWorld(t)
		d.A("nvd.test", "127.0.0.1")
		h.Set("dns.resolvers", []string{d.Addr})
		if code := cveRun(h, true, dnsCVEID); code != 0 {
			t.Fatalf("exit %d: %s", code, h.Stderr.String())
		}
		if got := idsOf(relayfixture.Loose(h).Data()); !slices.Equal(got, []string{dnsCVEID}) {
			t.Errorf("records %v", got)
		}
		if got := nvd.requests(); !slices.Equal(got, []string{dnsCVEID}) {
			t.Errorf("the NVD saw %v", got)
		}
		if d.Count("nvd.test", "A") == 0 {
			t.Error("the configured resolver was never asked for nvd.test")
		}
		clitest.DNSReconCanarySilent(t, h)
	})
	t.Run("dns.tcp_only", func(t *testing.T) {
		t.Parallel()
		h, nvd, d := dnsCVEWorld(t)
		d.A("nvd.test", "127.0.0.1")
		tcpOnly := egresstest.NewCountingResolver(t, d.Addr)
		h.Egress.ResolverAddrs = []string{tcpOnly.Addr}
		h.Set("dns.tcp_only", true)
		if code := cveRun(h, true, dnsCVEID); code != 0 {
			t.Fatalf("exit %d: %s", code, h.Stderr.String())
		}
		if got := nvd.requests(); !slices.Equal(got, []string{dnsCVEID}) {
			t.Errorf("the NVD saw %v", got)
		}
		if d.Count("nvd.test", "A") == 0 || tcpOnly.TCP.Load() == 0 {
			t.Error("nvd.test was never asked of the default resolver over TCP")
		}
		if n := tcpOnly.UDP.Load(); n != 0 {
			t.Errorf("the default resolver received %d datagrams under dns.tcp_only", n)
		}
	})
}

// When the NVD's hostname stops resolving after one call, the other ID fails as a transient
// NETWORK_ERROR, the first is returned, and the call exits 7.
func TestDNSCVE_AFailedLookupIsANetworkError(t *testing.T) {
	t.Parallel()
	ids := []string{dnsCVEID, "CVE-2023-4863"}
	h, nvd, _ := dnsCVEWorld(t)
	once := newDNSReconOnce(t, "nvd.test") // answers one A query, then SERVFAIL
	srv := httptest.NewUnstartedServer(http.HandlerFunc(nvd.serve))
	srv.Config.SetKeepAlivesEnabled(false) // every call dials, so every call looks the name up
	srv.Start()
	t.Cleanup(srv.Close)
	h.Egress.SourceBaseURLs[cve.Host] = egresstest.HostURL(t, srv.URL, "nvd.test")
	h.Set("dns.resolvers", []string{once.Addr})
	code := cveRun(h, true, ids...)
	if code != 7 {
		t.Fatalf("exit %d, want 7\nstdout %q\nstderr %q", code, h.Stdout.String(), h.Stderr.String())
	}
	if f := h.TheError(true); f.Code != "PARTIAL" {
		t.Errorf("error %+v, want PARTIAL", f)
	}
	env := relayfixture.Loose(h)
	got := idsOf(env.Data())
	if len(got) != 1 || !slices.Contains(ids, got[0]) {
		t.Fatalf("records %v, want one of %v", got, ids)
	}
	failed := ids[0]
	if got[0] == failed {
		failed = ids[1]
	}
	errs := relayErrors(t, env)
	if len(errs) != 1 {
		t.Fatalf("meta.errors %+v, want one", errs)
	}
	if e := errs[0]; e.Code != "NETWORK_ERROR" || !e.Transient || !strings.Contains(fmt.Sprint(e.Input), failed) {
		t.Errorf("the error of %s is %+v, want a transient NETWORK_ERROR", failed, e)
	}
	if once.aQueries() < 2 {
		t.Errorf("the configured resolver was asked for nvd.test %d times, want the failing lookups too", once.aQueries())
	}
	clitest.DNSReconCanarySilent(t, h)
}

// Without the settings, the NVD's hostname is not resolved through nyx's resolver. The NVD is
// named localhost, which this machine resolves without sending a query, so the call succeeds.
func TestDNSCVE_NVDHostnameWithoutTheSettings(t *testing.T) { // mutation target
	t.Parallel()
	h, nvd, d := dnsCVEWorld(t)
	h.Egress.SourceBaseURLs[cve.Host] = egresstest.HostURL(t, nvd.srv.URL, "localhost")
	d.A("localhost", "127.0.0.1")
	h.Egress.ResolverAddrs = []string{d.Addr}
	if code := cveRun(h, true, dnsCVEID); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if n := d.Count("localhost", "A") + d.Count("localhost", "AAAA"); n != 0 {
		t.Errorf("nyx's resolver was asked %d times for localhost with no dns settings", n)
	}
}

// An invalid dns.* value or an unknown key under dns stops nyx cve with INVALID_INPUT naming the
// key, before the NVD is sent anything.
func TestDNSCVE_InvalidSettingExits2(t *testing.T) {
	t.Parallel()
	for _, c := range clitest.DNSReconInvalid {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			h, nvd, d := dnsCVEWorld(t)
			d.A("nvd.test", "127.0.0.1")
			h.Egress.ResolverAddrs = []string{d.Addr}
			h.Set(c.Key, c.Val)
			f := h.Failed(cveRun(h, true, dnsCVEID), 2, true)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, c.Want) || !f.HasInput(c.Want) {
				t.Errorf("error = %s %q (input %v), want INVALID_INPUT naming %s", f.Code, f.Message, f.Input, c.Want)
			}
			if got := nvd.requests(); len(got) != 0 {
				t.Errorf("the NVD saw %v", got)
			}
			if d.Total() != 0 {
				t.Error("the resolver was asked after a validation error")
			}
			h.Untouched()
		})
	}
}

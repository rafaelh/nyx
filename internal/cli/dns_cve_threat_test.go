package cli_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/lookup/cve"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// The dns.* settings as nyx cve and the threat-data update see them: their sources are loopback
// fakes named by hostnames (nvd.test, spamhaus.test, ipapi.test) that only a fake DNS answers,
// so a lookup through the system resolver fails.

const dnsCVEID = "CVE-2021-44228"

// dnsCVEWorld is a harness whose NVD is a fake reached by the hostname nvd.test, with a fake DNS
// that answers nothing until the test says so.
func dnsCVEWorld(t *testing.T) (*harness, *nvdFake, *egresstest.DNS) {
	t.Helper()
	h := newHarness(t)
	nvd := newNVD(t, h)
	nvd.entry(dnsCVEID)
	nvd.entry("CVE-2023-4863")
	h.eopts.SourceBaseURLs[cve.Host] = dnsReconHostURL(t, nvd.srv.URL, "nvd.test")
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
		h.set("dns.resolvers", []string{d.Addr})
		if code := h.cveRun(true, dnsCVEID); code != 0 {
			t.Fatalf("exit %d: %s", code, h.stderr.String())
		}
		if got := idsOf(h.loose().data()); !slices.Equal(got, []string{dnsCVEID}) {
			t.Errorf("records %v", got)
		}
		if got := nvd.requests(); !slices.Equal(got, []string{dnsCVEID}) {
			t.Errorf("the NVD saw %v", got)
		}
		if d.Count("nvd.test", "A") == 0 {
			t.Error("the configured resolver was never asked for nvd.test")
		}
		dnsReconCanarySilent(t, h)
	})
	t.Run("dns.tcp_only", func(t *testing.T) {
		t.Parallel()
		h, nvd, d := dnsCVEWorld(t)
		d.A("nvd.test", "127.0.0.1")
		tcpOnly := newDNSReconResolver(t, d.Addr)
		h.eopts.ResolverAddrs = []string{tcpOnly.Addr}
		h.set("dns.tcp_only", true)
		if code := h.cveRun(true, dnsCVEID); code != 0 {
			t.Fatalf("exit %d: %s", code, h.stderr.String())
		}
		if got := nvd.requests(); !slices.Equal(got, []string{dnsCVEID}) {
			t.Errorf("the NVD saw %v", got)
		}
		if d.Count("nvd.test", "A") == 0 || tcpOnly.tcp.Load() == 0 {
			t.Error("nvd.test was never asked of the default resolver over TCP")
		}
		if n := tcpOnly.udp.Load(); n != 0 {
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
	h.eopts.SourceBaseURLs[cve.Host] = dnsReconHostURL(t, srv.URL, "nvd.test")
	h.set("dns.resolvers", []string{once.Addr})
	code := h.cveRun(true, ids...)
	if code != 7 {
		t.Fatalf("exit %d, want 7\nstdout %q\nstderr %q", code, h.stdout.String(), h.stderr.String())
	}
	if f := h.theError(true); f.code != "PARTIAL" {
		t.Errorf("error %+v, want PARTIAL", f)
	}
	env := h.loose()
	got := idsOf(env.data())
	if len(got) != 1 || !slices.Contains(ids, got[0]) {
		t.Fatalf("records %v, want one of %v", got, ids)
	}
	failed := ids[0]
	if got[0] == failed {
		failed = ids[1]
	}
	errs := env.errors(t)
	if len(errs) != 1 {
		t.Fatalf("meta.errors %+v, want one", errs)
	}
	if e := errs[0]; e.Code != "NETWORK_ERROR" || !e.Transient || !strings.Contains(fmt.Sprint(e.Input), failed) {
		t.Errorf("the error of %s is %+v, want a transient NETWORK_ERROR", failed, e)
	}
	if once.aQueries() < 2 {
		t.Errorf("the configured resolver was asked for nvd.test %d times, want the failing lookups too", once.aQueries())
	}
	dnsReconCanarySilent(t, h)
}

// Without the settings, the NVD's hostname is not resolved through nyx's resolver. The NVD is
// named localhost, which this machine resolves without sending a query, so the call succeeds.
func TestDNSCVE_NVDHostnameWithoutTheSettings(t *testing.T) { // mutation target
	t.Parallel()
	h, nvd, d := dnsCVEWorld(t)
	h.eopts.SourceBaseURLs[cve.Host] = dnsReconHostURL(t, nvd.srv.URL, "localhost")
	d.A("localhost", "127.0.0.1")
	h.eopts.ResolverAddrs = []string{d.Addr}
	if code := h.cveRun(true, dnsCVEID); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if n := d.Count("localhost", "A") + d.Count("localhost", "AAAA"); n != 0 {
		t.Errorf("nyx's resolver was asked %d times for localhost with no dns settings", n)
	}
}

// An invalid dns.* value or an unknown key under dns stops nyx cve with INVALID_INPUT naming the
// key, before the NVD is sent anything.
func TestDNSCVE_InvalidSettingExits2(t *testing.T) {
	t.Parallel()
	for _, c := range dnsReconInvalid {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h, nvd, d := dnsCVEWorld(t)
			d.A("nvd.test", "127.0.0.1")
			h.eopts.ResolverAddrs = []string{d.Addr}
			h.set(c.key, c.val)
			f := h.failed(h.cveRun(true, dnsCVEID), 2, true)
			if f.code != "INVALID_INPUT" || !strings.Contains(f.msg, c.want) || !f.hasInput(c.want) {
				t.Errorf("error = %s %q (input %v), want INVALID_INPUT naming %s", f.code, f.msg, f.input, c.want)
			}
			if got := nvd.requests(); len(got) != 0 {
				t.Errorf("the NVD saw %v", got)
			}
			if d.Total() != 0 {
				t.Error("the resolver was asked after a validation error")
			}
			h.untouched()
		})
	}
}

// ---- the threat-data update ----

// dnsThreatWorld is a threat world whose two hosts are reached by the hostnames spamhaus.test and
// ipapi.test, with a fake DNS that answers nothing until the test says so.
func dnsThreatWorld(t *testing.T) (*threatWorld, *egresstest.DNS) {
	t.Helper()
	w := newThreatWorld(t)
	w.h.eopts.SourceBaseURLs = map[string]string{
		threatdata.SpamhausHost: dnsReconHostURL(t, w.sh.srv.URL, "spamhaus.test"),
		threatdata.IpapiHost:    dnsReconHostURL(t, w.ip.srv.URL, "ipapi.test"),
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
		w.h.set("dns.resolvers", []string{d.Addr})
		if code := w.update("--json"); code != 0 {
			t.Fatalf("exit %d: %s", code, w.h.stderr.String())
		}
		if got := w.requests(); len(got) != len(tdFiveRequests) {
			t.Errorf("the hosts saw %v, want one request per list", got)
		}
		dnsThreatAsked(t, d)
		dnsReconCanarySilent(t, w.h)
	})
	t.Run("dns.tcp_only", func(t *testing.T) {
		t.Parallel()
		w, d := dnsThreatWorld(t)
		dnsThreatAnswer(d)
		tcpOnly := newDNSReconResolver(t, d.Addr)
		w.h.eopts.ResolverAddrs = []string{tcpOnly.Addr}
		w.h.set("dns.tcp_only", true)
		if code := w.update("--json"); code != 0 {
			t.Fatalf("exit %d: %s", code, w.h.stderr.String())
		}
		if got := w.requests(); len(got) != len(tdFiveRequests) {
			t.Errorf("the hosts saw %v, want one request per list", got)
		}
		dnsThreatAsked(t, d)
		if n := tcpOnly.udp.Load(); n != 0 || tcpOnly.tcp.Load() == 0 {
			t.Errorf("the default resolver received %d datagrams and %d TCP connections, want TCP only", n, tcpOnly.tcp.Load())
		}
	})
}

// Hostnames the configured resolvers don't resolve fail the update as unreachable hosts do: a
// transient NETWORK_ERROR, and the hosts are sent nothing.
func TestDNSThreat_AFailedLookupIsANetworkFailure(t *testing.T) {
	t.Parallel()
	w, d := dnsThreatWorld(t) // d answers NXDOMAIN for both
	w.h.set("dns.resolvers", []string{d.Addr})
	code := w.update("--json")
	if code != 1 {
		t.Fatalf("exit %d, want 1\nstdout %s\nstderr %s", code, w.h.stdout.String(), w.h.stderr.String())
	}
	if f := w.h.threatFailure(true); f.code != "NETWORK_ERROR" || !f.transient {
		t.Errorf("error %+v, want a transient NETWORK_ERROR", f)
	}
	if got := w.requests(); len(got) != 0 {
		t.Errorf("the hosts saw %v", got)
	}
	dnsThreatAsked(t, d)
	dnsReconCanarySilent(t, w.h)
}

// An invalid dns.* value or an unknown key under dns stops the update with INVALID_INPUT naming
// the key, before anything is sent.
func TestDNSThreat_InvalidSettingExits2BeforeSending(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range dnsReconInvalid {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w, d := dnsThreatWorld(t)
			dnsThreatAnswer(d)
			w.h.eopts.ResolverAddrs = []string{d.Addr}
			w.h.set(c.key, c.val)
			f := w.h.failed(w.update("--json"), 2, true)
			if f.code != "INVALID_INPUT" || !strings.Contains(f.msg, c.want) {
				t.Errorf("error %+v: want INVALID_INPUT naming %s", f, c.want)
			}
			if got := w.requests(); len(got) != 0 {
				t.Errorf("the hosts saw %v", got)
			}
			if d.Total() != 0 {
				t.Error("the resolver was asked after a validation error")
			}
			w.h.untouched()
		})
	}
}

// Other problems in the file don't stop the update, which still uses its valid dns settings.
func TestDNSThreat_OtherProblemsInTheFileDontStopIt(t *testing.T) {
	t.Parallel()
	w, d := dnsThreatWorld(t)
	dnsThreatAnswer(d)
	writeFile(t, filepath.Dir(w.h.configFile()), "config.yaml",
		"bogus: 1\nconcurrency: abc\nrate:\n  dns: fast\ndns:\n  resolvers:\n    - "+d.Addr+"\n")
	if code := w.update("--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, w.h.stderr.String())
	}
	if got := w.requests(); len(got) != len(tdFiveRequests) {
		t.Errorf("the hosts saw %v, want one request per list", got)
	}
	dnsThreatAsked(t, d)
	dnsReconCanarySilent(t, w.h)
}

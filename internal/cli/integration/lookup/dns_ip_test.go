package lookup_test

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	mdns "github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/relayfixture"
	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// nyx ip with the dns settings: dns.resolvers, dns.tcp_only and dns.local_resolver, set in the
// harness's config file. The ip world's fakes stay as they are: w.dns answers what the world
// seeds and w.local is the machine-local test hook (Options.LocalResolverAddr).

// dnsIPConfigured makes the world's resolver fake the one dns.resolvers names (or the addrs given
// instead), and gives the run a fresh fake as its default resolvers. It returns that default,
// which a run with dns.resolvers set must never ask (see dnsIPSilent).
func dnsIPConfigured(w *ipWorld, addrs ...string) *egresstest.DNS {
	w.t.Helper()
	def := egresstest.NewDNS(w.t)
	w.h.Egress.ResolverAddrs = []string{def.Addr}
	if len(addrs) == 0 {
		addrs = []string{w.dns.Addr}
	}
	w.h.Set("dns.resolvers", addrs)
	return def
}

// dnsIPSilent fails the test if the fake was sent any query, over UDP or TCP.
func dnsIPSilent(t *testing.T, d *egresstest.DNS, what string) {
	t.Helper()
	if n := d.Total(); n != 0 {
		t.Errorf("%s were asked %d times: %v", what, n, clitest.DNSNames(d))
	}
	if n := d.TCPConns(); n != 0 {
		t.Errorf("%s were sent %d TCP connections", what, n)
	}
}

// dnsIPTCPFront is a resolver address in front of d: its TCP connections are passed through to
// d, and its UDP datagrams are counted and never answered. A run that asks it over UDP gets no
// answer, and the count shows it.
func dnsIPTCPFront(t *testing.T, d *egresstest.DNS) (string, *atomic.Int32) {
	t.Helper()
	r := egresstest.NewCountingResolver(t, d.Addr)
	return r.Addr, &r.UDP
}

// dnsIPLocalName is how nyx ip names dns.local_resolver at addr in place of "this machine's
// resolver".
func dnsIPLocalName(addr string) string { return "dns.local_resolver (" + addr + ")" }

// The tcp_only hint of a single-label name, and the relay's, which wins when both apply.
const (
	dnsIPTCPOnlyHint = "dns.tcp_only is set without dns.local_resolver, so nyx ip doesn't use this machine's resolver; give a fully qualified name"
	dnsIPRelayHint   = "a SOCKS5 relay is set, so nyx ip doesn't use this machine's resolver; give a fully qualified name"
)

// ---- B1: dns.resolvers ----

// With dns.resolvers set, nyx ip's lookups (the A/AAAA of a name, Team Cymru's TXT, the PTR) go
// to the configured resolver, which answers them, and the default resolvers are asked nothing.
func TestDNSIP_TheConfiguredResolversAnswerEveryLookup(t *testing.T) {
	t.Parallel()
	const addr = "8.8.4.4"
	w := newIPWorld(t)
	def := dnsIPConfigured(w)
	facts := w.seed(addr)
	w.dns.A("www.example.com", addr)
	rec := w.record("www.example.com")
	facts.check(t, rec)
	if got := rec.strs("hostnames"); !slices.Equal(got, []string{"www.example.com"}) {
		t.Errorf("hostnames %v", got)
	}
	if len(rec.failures()) != 0 {
		t.Errorf("failures in %s", rec.raw)
	}
	for _, q := range []struct{ name, qtype string }{
		{"www.example.com", "A"}, {cymruOriginName(addr), "TXT"}, {"as64500.asn.cymru.com", "TXT"}, {reverseName(addr), "PTR"},
	} {
		if w.dns.Count(q.name, q.qtype) == 0 {
			t.Errorf("the configured resolver was not asked %s %s", q.qtype, q.name)
		}
	}
	dnsIPSilent(t, def, "the default resolvers")
	if w.h.Network() != 0 {
		t.Error("a network canary was hit")
	}
}

// ---- B2: dns.tcp_only ----

// With dns.tcp_only, every query goes over TCP: to the configured resolvers, to the default ones,
// and to dns.local_resolver. Each front below answers only over TCP and counts what it gets over
// UDP.
func TestDNSIP_TCPOnlySendsNoUDP(t *testing.T) { // mutation target
	t.Parallel()
	const addr = "8.8.4.4"
	t.Run("to the configured resolvers", func(t *testing.T) {
		t.Parallel()
		w := newIPWorld(t)
		facts := w.seed(addr)
		front, udp := dnsIPTCPFront(t, w.dns)
		def := dnsIPConfigured(w, front)
		w.h.Set("dns.tcp_only", true)
		rec := w.record(addr, "--fields", "asn,as_name,as_prefix,ptr")
		facts.check(t, rec, "rdap_netblock", "rdap_org", "rdap_registry", "geo_country", "geo_city", "internetdb_ports",
			"internetdb_hostnames", "internetdb_tags", "internetdb_cpes", "internetdb_vulns", "reverse_ip", "reverse_ip_count",
			"provider", "provider_class")
		if n := udp.Load(); n != 0 {
			t.Errorf("the configured resolver was sent %d UDP datagrams", n)
		}
		if w.dns.TCPConns() == 0 {
			t.Error("the configured resolver was sent no TCP connection")
		}
		dnsIPSilent(t, def, "the default resolvers")
	})
	t.Run("to the default resolvers", func(t *testing.T) {
		t.Parallel()
		w := newIPWorld(t)
		w.dns.A("www.example.com", addr)
		front, udp := dnsIPTCPFront(t, w.dns)
		w.h.Egress.ResolverAddrs = []string{front}
		w.h.Set("dns.tcp_only", true)
		rec := w.record("www.example.com", "--fields", "")
		if rec.address() != addr {
			t.Errorf("record %s", rec.raw)
		}
		if n := udp.Load(); n != 0 {
			t.Errorf("the default resolvers were sent %d UDP datagrams", n)
		}
		if w.dns.Count("www.example.com", "A") == 0 {
			t.Error("the default resolvers were not asked over TCP")
		}
	})
	t.Run("to dns.local_resolver", func(t *testing.T) {
		t.Parallel()
		w := newIPWorld(t)
		loc := egresstest.NewDNS(t)
		loc.A("intranet", addr)
		front, udp := dnsIPTCPFront(t, loc)
		w.h.Set("dns.local_resolver", front)
		w.h.Set("dns.tcp_only", true)
		w.sealProbes([]string{addr})
		rec := w.record("intranet", "--active", "--fields", "")
		if rec.address() != addr || !slices.Equal(rec.strs("hostnames"), []string{"intranet"}) {
			t.Errorf("record %s", rec.raw)
		}
		if n := udp.Load(); n != 0 {
			t.Errorf("dns.local_resolver was sent %d UDP datagrams", n)
		}
		if loc.Count("intranet", "A") == 0 {
			t.Error("dns.local_resolver was not asked for intranet over TCP")
		}
		dnsIPSilent(t, w.local, "this machine's resolver")
	})
}

// With dns.tcp_only and no dns.local_resolver, a single-label name is an INVALID_INPUT with the
// tcp_only hint, with or without --active, and nothing is sent.
func TestDNSIP_TCPOnlyWithoutALocalResolverRefusesASingleLabelName(t *testing.T) { // mutation target
	t.Parallel()
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprintf("active=%v", active), func(t *testing.T) {
			t.Parallel()
			w := newIPWorld(t)
			w.local.A("intranet", "8.8.4.4")
			w.h.Set("dns.tcp_only", true)
			args := []string{"intranet"}
			if active {
				args = append(args, "--active")
			}
			f := w.h.Failed(w.runJSON(args...), 2, true)
			if f.Code != "INVALID_INPUT" || f.Hint != dnsIPTCPOnlyHint || !slices.Equal(f.InputOf("input"), []string{"intranet"}) {
				t.Errorf("error %+v, want INVALID_INPUT with the hint %q", f, dnsIPTCPOnlyHint)
			}
			w.untouched()
		})
	}
}

// When both a relay and dns.tcp_only apply, a single-label name gets the relay's hint.
func TestDNSIP_TheRelayHintWinsOverTheTCPOnlyHint(t *testing.T) {
	t.Parallel()
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprintf("active=%v", active), func(t *testing.T) {
			t.Parallel()
			w := newIPWorld(t)
			rig := relayfixture.New(t)
			rig.Behind(w.h, w.dns)
			w.h.Relay(rig.Addr)
			w.h.Set("dns.tcp_only", true)
			args := []string{"intranet"}
			if active {
				args = append(args, "--active")
			}
			f := w.h.Failed(w.runJSON(args...), 2, true)
			if f.Code != "INVALID_INPUT" || f.Hint != dnsIPRelayHint {
				t.Errorf("error %+v, want INVALID_INPUT with the hint %q", f, dnsIPRelayHint)
			}
			if n := rig.Accepts(); n != 0 {
				t.Errorf("the relay was sent %d connections", n)
			}
			w.untouched()
			rig.Silent(w.h)
		})
	}
}

// With dns.tcp_only and no dns.local_resolver, a name the resolvers don't find is not retried
// under --active, so this machine's resolver is not asked; and without --active the not-found
// hint no longer suggests --active.
func TestDNSIP_TCPOnlyWithoutALocalResolverDoesNotRetryAnUnknownName(t *testing.T) { // mutation target
	t.Parallel()
	t.Run("with --active", func(t *testing.T) {
		t.Parallel()
		w := newIPWorld(t)
		w.local.A("corp.example.com", "8.8.4.4")
		w.sealProbes([]string{"8.8.4.4"})
		w.h.Set("dns.tcp_only", true)
		f := w.h.Failed(w.runJSON("corp.example.com", "--active", "--fields", ""), 3, true)
		if f.Code != "NOT_FOUND" {
			t.Errorf("error %+v, want NOT_FOUND", f)
		}
		if w.dns.Count("corp.example.com", "A") == 0 {
			t.Error("the resolvers were not asked")
		}
		dnsIPSilent(t, w.local, "this machine's resolver")
		if c := w.contacted(); len(c) != 0 {
			t.Errorf("connections were made to %v", c)
		}
	})
	t.Run("without --active", func(t *testing.T) {
		t.Parallel()
		w := newIPWorld(t)
		w.h.Set("dns.tcp_only", true)
		f := w.h.Failed(w.runJSON("nx.example.com"), 3, true)
		if f.Code != "NOT_FOUND" || f.Hint != "check the spelling of the name" {
			t.Errorf("error %+v, want NOT_FOUND with the hint %q", f, "check the spelling of the name")
		}
		if strings.Contains(f.Hint, "--active") || strings.Contains(f.Hint, "this machine's resolver") {
			t.Errorf("the hint suggests --active: %q", f.Hint)
		}
		dnsIPSilent(t, w.local, "this machine's resolver")
	})
}

// With dns.tcp_only and no dns.local_resolver, a private address's PTR under --active is what it
// is without --active: this machine's resolver is not asked.
func TestDNSIP_TCPOnlyWithoutALocalResolverGivesAPrivatePTRAsWithoutActive(t *testing.T) {
	t.Parallel()
	const addr = "10.0.0.5"
	w := newIPWorld(t)
	w.local.PTR(addr, "gw.corp.example")
	w.sealProbes([]string{addr})
	want := relayIPRecordAt(t, relayIP(w, false, addr, "--fields", "ptr"), addr)
	if w.local.Total() != 0 {
		t.Fatalf("without --active this machine's resolver was asked: %v", clitest.DNSNames(w.local))
	}
	w.h.Set("dns.tcp_only", true)
	got := relayIPRecordAt(t, relayIP(w, false, addr, "--active", "--fields", "ptr"), addr)
	if g, wnt := got.m["ptr"], want.m["ptr"]; fmt.Sprint(g) != fmt.Sprint(wnt) || (g == nil) != (wnt == nil) {
		t.Errorf("ptr with dns.tcp_only and --active = %v, want %v as without --active", g, wnt)
	}
	if g, wnt := ipoFailuresOf(got, "ptr"), ipoFailuresOf(want, "ptr"); fmt.Sprint(g) != fmt.Sprint(wnt) {
		t.Errorf("ptr failures with dns.tcp_only and --active = %+v, want %+v", g, wnt)
	}
	dnsIPSilent(t, w.local, "this machine's resolver")
}

// ---- B3: third-party hostnames ----

// With dns.resolvers set, or dns.tcp_only, a source's hostname is resolved through nyx's resolver,
// not the system's: InternetDB's base URL names a host only the fake resolver knows.
func TestDNSIP_ASourceHostnameResolvesThroughNyxsResolver(t *testing.T) { // mutation target
	t.Parallel()
	const addr, host = "8.8.4.4", "internetdb.test"
	for _, setting := range []string{"dns.resolvers", "dns.tcp_only"} {
		t.Run(setting, func(t *testing.T) {
			t.Parallel()
			w := newIPWorld(t)
			facts := w.seed(addr)
			u, err := url.Parse(w.h.Egress.SourceBaseURLs[ipHostInternetDB])
			if err != nil {
				t.Fatal(err)
			}
			u.Host = net.JoinHostPort(host, u.Port())
			w.h.Egress.SourceBaseURLs[ipHostInternetDB] = u.String()
			w.dns.A(host, "127.0.0.1")
			if setting == "dns.resolvers" {
				dnsIPConfigured(w)
			} else {
				w.h.Set("dns.tcp_only", true)
			}
			rec := w.record(addr, "--fields", "internetdb_ports")
			if got, want := fmt.Sprint(rec.m["internetdb_ports"]), fmt.Sprint(ipAnyList(facts.Ports)); got != want {
				t.Errorf("internetdb_ports = %s, want %s: %s", got, want, rec.raw)
			}
			if f := ipoFailuresOf(rec, "internetdb"); len(f) != 0 {
				t.Errorf("internetdb failed: %+v", f)
			}
			if w.dns.Count(host, "A") == 0 {
				t.Errorf("nyx's resolver was not asked for %s", host)
			}
			if w.idb.count() == 0 {
				t.Error("InternetDB was not reached")
			}
		})
	}
}

// ---- B4: dns.local_resolver ----

// With dns.local_resolver set, nyx ip --active's three machine-local lookups (a single-label name,
// the retry of a name the resolvers didn't find, a private address's PTR) go to it, and the
// machine-local test hook is asked nothing.
func TestDNSIP_LocalLookupsGoToTheLocalResolver(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*ipWorld, *egresstest.DNS) {
		t.Helper()
		w := newIPWorld(t)
		loc := egresstest.NewDNS(t)
		w.h.Set("dns.local_resolver", loc.Addr)
		return w, loc
	}
	t.Run("a single-label name", func(t *testing.T) {
		t.Parallel()
		w, loc := setup(t)
		loc.A("intranet", "8.8.4.4")
		w.local.A("intranet", "9.9.9.9")
		w.sealProbes([]string{"8.8.4.4", "9.9.9.9"})
		rec := w.record("intranet", "--active", "--fields", "")
		if rec.address() != "8.8.4.4" || !slices.Equal(rec.strs("hostnames"), []string{"intranet"}) {
			t.Errorf("record %s", rec.raw)
		}
		if loc.Count("intranet", "A") == 0 {
			t.Error("dns.local_resolver was not asked for intranet")
		}
		dnsIPSilent(t, w.local, "this machine's resolver")
		for _, n := range clitest.DNSNames(w.dns) {
			if strings.Contains(n, "intranet") {
				t.Errorf("the resolvers were asked for %s", n)
			}
		}
	})
	t.Run("the retry of an unknown name", func(t *testing.T) {
		t.Parallel()
		w, loc := setup(t)
		loc.A("corp.example.com", "8.8.4.4")
		w.local.A("corp.example.com", "9.9.9.9")
		w.sealProbes([]string{"8.8.4.4", "9.9.9.9"})
		rec := w.record("corp.example.com", "--active", "--fields", "")
		if rec.address() != "8.8.4.4" {
			t.Errorf("record %s", rec.raw)
		}
		if w.dns.Count("corp.example.com", "A") == 0 || loc.Count("corp.example.com", "A") == 0 {
			t.Errorf("resolvers A %d, dns.local_resolver A %d", w.dns.Count("corp.example.com", "A"), loc.Count("corp.example.com", "A"))
		}
		dnsIPSilent(t, w.local, "this machine's resolver")
	})
	t.Run("a private address's PTR", func(t *testing.T) {
		t.Parallel()
		w, loc := setup(t)
		const addr = "10.0.0.1"
		loc.PTR(addr, "gw.corp.example")
		w.local.PTR(addr, "other.corp.example")
		w.seed(addr) // the resolvers hold a PTR too
		w.sealProbes([]string{addr})
		rec := w.record(addr, "--active", "--fields", "ptr")
		if !slices.Equal(rec.strs("ptr"), []string{"gw.corp.example"}) || len(rec.failures()) != 0 {
			t.Errorf("record %s, want ptr [gw.corp.example]", rec.raw)
		}
		if n := loc.Count(reverseName(addr), "PTR"); n != 1 {
			t.Errorf("dns.local_resolver was asked for the PTR %d times", n)
		}
		dnsIPSilent(t, w.local, "this machine's resolver")
		if q := w.dns.Queried("PTR"); len(q) != 0 {
			t.Errorf("the resolvers were asked PTR %v", q)
		}
	})
}

// Under the relay, dns.local_resolver is not used: a single-label name is refused with the relay's
// hint, an unknown name is not retried, and a private address's PTR is what it is without
// --active.
func TestDNSIP_UnderTheRelayTheLocalResolverIsNotUsed(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*ipWorld, *egresstest.DNS, *relayfixture.RelayRig) {
		t.Helper()
		w := newIPWorld(t)
		loc := egresstest.NewDNS(t)
		w.h.Set("dns.local_resolver", loc.Addr)
		return w, loc, relayfixture.New(t)
	}
	t.Run("a single-label name", func(t *testing.T) {
		t.Parallel()
		w, loc, rig := setup(t)
		loc.A("intranet", "8.8.4.4")
		rig.Behind(w.h, w.dns)
		w.h.Relay(rig.Addr)
		f := w.h.Failed(w.runJSON("intranet", "--active"), 2, true)
		if f.Code != "INVALID_INPUT" || f.Hint != dnsIPRelayHint {
			t.Errorf("error %+v, want INVALID_INPUT with the hint %q", f, dnsIPRelayHint)
		}
		dnsIPSilent(t, loc, "dns.local_resolver")
		w.untouched()
		rig.Silent(w.h)
	})
	t.Run("the retry of an unknown name", func(t *testing.T) {
		t.Parallel()
		w, loc, rig := setup(t)
		loc.A("corp.example.com", "8.8.4.4")
		w.sealProbes([]string{"8.8.4.4"})
		rig.Behind(w.h, w.dns)
		w.h.Relay(rig.Addr)
		f := w.h.Failed(w.runJSON("corp.example.com", "--active", "--fields", ""), 3, true)
		if f.Code != "NOT_FOUND" {
			t.Errorf("error %+v, want NOT_FOUND", f)
		}
		dnsIPSilent(t, loc, "dns.local_resolver")
		dnsIPSilent(t, w.local, "this machine's resolver")
		rig.Silent(w.h)
	})
	t.Run("a private address's PTR", func(t *testing.T) {
		t.Parallel()
		const addr = "10.0.0.5"
		w, loc, rig := setup(t)
		loc.PTR(addr, "gw.corp.example")
		w.sealProbes([]string{addr})
		want := relayIPRecordAt(t, relayIP(w, false, addr, "--fields", "ptr"), addr)
		rig.Behind(w.h, w.dns)
		w.h.Relay(rig.Addr)
		got := relayIPRecordAt(t, relayIP(w, false, addr, "--active", "--fields", "ptr"), addr)
		if g, wnt := got.m["ptr"], want.m["ptr"]; fmt.Sprint(g) != fmt.Sprint(wnt) || (g == nil) != (wnt == nil) {
			t.Errorf("ptr under the relay with --active = %v, want %v as without --active", g, wnt)
		}
		dnsIPSilent(t, loc, "dns.local_resolver")
		dnsIPSilent(t, w.local, "this machine's resolver")
		rig.Silent(w.h)
	})
}

// ---- B6: an invalid dns setting ----

// An invalid dns.* value, an unknown key under dns, or a dns that is not a mapping is exit 2
// naming the key, before anything is sent, whether the file is the default one or named by
// --config.
func TestDNSIP_AnInvalidDNSSettingExitsTwoBeforeSending(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range []struct{ name, body, key string }{
		{"a hostname resolver", "dns:\n  resolvers: resolver.example.com\n", "dns.resolvers"},
		{"several addresses in one string", "dns:\n  resolvers: \"10.0.0.2 10.0.0.3\"\n", "dns.resolvers"},
		{"a bad port", "dns:\n  resolvers:\n    - 10.0.0.2:65536\n", "dns.resolvers"},
		{"an unspecified local resolver", "dns:\n  local_resolver: 0.0.0.0\n", "dns.local_resolver"},
		{"a list for the local resolver", "dns:\n  local_resolver:\n    - 10.0.0.2\n", "dns.local_resolver"},
		{"tcp_only that isn't a boolean", "dns:\n  tcp_only: maybe\n", "dns.tcp_only"},
		{"an unknown key", "dns:\n  resolver: 10.0.0.2\n", "dns.resolver"},
		{"dns that isn't a mapping", "dns: 10.0.0.2\n", "dns"},
	} {
		for _, explicit := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s explicit=%v", c.name, explicit), func(t *testing.T) {
				t.Parallel()
				w := newIPWorld(t)
				w.seed("8.8.4.4")
				args := []string{"8.8.4.4"}
				if explicit {
					args = append(args, "--config", clitest.WriteFile(t, t.TempDir(), "nyx.yaml", c.body))
				} else {
					clitest.WriteFile(t, filepath.Dir(w.h.ConfigPath()), filepath.Base(w.h.ConfigPath()), c.body)
				}
				f := w.h.Failed(w.runJSON(args...), 2, true)
				if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, c.key) {
					t.Errorf("error %+v: want INVALID_INPUT naming %s", f, c.key)
				}
				w.untouched()
			})
		}
	}
}

// Other invalid settings and unknown keys in the file don't stop nyx ip, which still uses the
// dns settings.
func TestDNSIP_OtherProblemsInTheFileDontStopIt(t *testing.T) {
	t.Parallel()
	w := newIPWorld(t)
	facts := w.seed("8.8.4.4")
	def := egresstest.NewDNS(t)
	w.h.Egress.ResolverAddrs = []string{def.Addr}
	clitest.WriteFile(t, filepath.Dir(w.h.ConfigPath()), filepath.Base(w.h.ConfigPath()),
		"bogus: 1\nconcurrency: abc\nrate:\n  dns: fast\ndns:\n  resolvers:\n    - "+w.dns.Addr+"\n")
	rec := w.record("8.8.4.4", "--fields", "asn,as_name,as_prefix")
	if rec.m["asn"] != float64(facts.ASN) || rec.str("as_name") != facts.ASName {
		t.Errorf("record %s", rec.raw)
	}
	dnsIPSilent(t, def, "the default resolvers")
}

// ---- B10: wording ----

// With dns.local_resolver set, the messages that name this machine's resolver name it instead:
// the hint of a single-label name without --active, the not-found hint without --active, and a
// local lookup that timed out. Without it they are unchanged.
func TestDNSIP_MessagesNameTheLocalResolver(t *testing.T) {
	t.Parallel()
	for _, set := range []bool{true, false} {
		t.Run(fmt.Sprintf("local_resolver=%v", set), func(t *testing.T) {
			t.Parallel()
			newWorld := func(t *testing.T) (*ipWorld, *egresstest.DNS, string) {
				t.Helper()
				w := newIPWorld(t)
				loc, name := w.local, "this machine's resolver"
				if set {
					loc = egresstest.NewDNS(t)
					w.h.Set("dns.local_resolver", loc.Addr)
					name = dnsIPLocalName(loc.Addr)
				}
				return w, loc, name
			}
			t.Run("a single-label name without --active", func(t *testing.T) {
				t.Parallel()
				w, _, name := newWorld(t)
				f := w.h.Failed(w.runJSON("intranet"), 2, true)
				if want := "add --active to resolve single-label names through " + name; f.Code != "INVALID_INPUT" || f.Hint != want {
					t.Errorf("error %+v, want INVALID_INPUT with the hint %q", f, want)
				}
			})
			t.Run("a name not found without --active", func(t *testing.T) {
				t.Parallel()
				w, _, name := newWorld(t)
				f := w.h.Failed(w.runJSON("nx.example.com"), 3, true)
				if want := "check the spelling of the name, or add --active to also ask " + name; f.Code != "NOT_FOUND" || f.Hint != want {
					t.Errorf("error %+v, want NOT_FOUND with the hint %q", f, want)
				}
			})
			t.Run("a local lookup that timed out", func(t *testing.T) {
				t.Parallel()
				const addr = "10.0.0.1"
				w, loc, name := newWorld(t)
				loc.Drop(reverseName(addr))
				w.sealProbes([]string{addr})
				rec := w.record(addr, "--active", "--fields", "ptr")
				f := rec.failureOf("ptr")
				if f.Code != "TIMEOUT" || !strings.Contains(f.Message, name+" did not answer in time") {
					t.Errorf("ptr failure %+v, want a TIMEOUT saying %q did not answer in time", f, name)
				}
				if set && strings.Contains(f.Message, "this machine's resolver") {
					t.Errorf("the failure names this machine's resolver: %q", f.Message)
				}
			})
		})
	}
}

// ---- B13: every configured resolver refuses ----

// When every configured resolver answers REFUSED, the input fails as a transient NETWORK_ERROR.
func TestDNSIP_EveryConfiguredResolverRefusingIsANetworkError(t *testing.T) {
	t.Parallel()
	const name = "refused.example.com"
	w := newIPWorld(t)
	other := egresstest.NewDNS(t)
	for _, d := range []*egresstest.DNS{w.dns, other} {
		d.A(name, "8.8.4.4") // what each would say if it didn't refuse
		d.Rcode(name, mdns.RcodeRefused)
	}
	def := dnsIPConfigured(w, w.dns.Addr, other.Addr)
	def.A(name, "8.8.4.4")
	f := w.h.Failed(w.runJSON(name), clierr.ExitCode(clierr.NetworkError), true)
	if f.Code != "NETWORK_ERROR" || !f.Transient || !strings.Contains(f.Message, name) {
		t.Errorf("error %+v, want a transient NETWORK_ERROR naming %s", f, name)
	}
	for i, d := range []*egresstest.DNS{w.dns, other} {
		if d.Count(name, "A")+d.Count(name, "AAAA") == 0 {
			t.Errorf("configured resolver %d was not asked", i+1)
		}
	}
	dnsIPSilent(t, def, "the default resolvers")
	if w.httpRequests() != 0 {
		t.Errorf("%d HTTP requests", w.httpRequests())
	}
}

// ---- B14: what --active contacts ----

// Under --active, a non-public address only dns.resolvers gave is not contacted, and
// not_contacted says it came from the configured resolvers. Without dns.resolvers the wording is
// unchanged.
func TestDNSIP_ANonPublicAddressFromTheConfiguredResolversIsNotContacted(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range []struct {
		name, want string
		set        func(w *ipWorld)
	}{
		{"dns.resolvers", "non-public address from the configured resolvers", func(w *ipWorld) { dnsIPConfigured(w) }},
		{"dns.tcp_only alone", "non-public address from public DNS", func(w *ipWorld) { w.h.Set("dns.tcp_only", true) }},
		{"dns.local_resolver alone", "non-public address from public DNS", func(w *ipWorld) {
			w.h.Set("dns.local_resolver", egresstest.NewDNS(w.t).Addr)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			const addr = "10.0.0.5"
			w := activeWorld(t)
			w.dns.A("internal.example.com", addr)
			w.sealProbes([]string{addr})
			c.set(w)
			rec := w.record("internal.example.com", "--active")
			if got := rec.str("not_contacted"); got != c.want {
				t.Errorf("not_contacted = %q, want %q", got, c.want)
			}
			if rec.address() != addr || rec.str("kind") != "private" {
				t.Errorf("record %s", rec.raw)
			}
			for _, k := range []string{"ports", "tls", "web"} {
				if !rec.emptyValue(k) {
					t.Errorf("%s = %v, want none", k, rec.m[k])
				}
			}
			if got := w.contacted(); len(got) != 0 {
				t.Errorf("connections to %v", got)
			}
			w.activeNoThirdParty(addr)
		})
	}
}

// Under --active, a non-public address dns.local_resolver gave is contacted, as one from this
// machine's resolver is.
func TestDNSIP_ANonPublicAddressFromTheLocalResolverIsContacted(t *testing.T) {
	t.Parallel()
	const addr, banner = "10.1.2.5", "SSH-2.0-OpenSSH_9.6\r\n"
	w := activeWorld(t)
	def := dnsIPConfigured(w)
	loc := egresstest.NewDNS(t)
	w.h.Set("dns.local_resolver", loc.Addr)
	loc.A("corp.example.com", addr)
	w.listen(addr, 22, banner)
	w.closeAllBut(addr, 22)
	rec := w.record("corp.example.com", "--active")
	if rec.address() != addr || !rec.isNull("not_contacted") || activePorts(t, rec)[22].str("banner") != banner {
		t.Errorf("record %s", rec.raw)
	}
	if n := w.targetAt(addr, 22).connections(); n != 1 {
		t.Errorf("port 22 was connected to %d times", n)
	}
	if w.dns.Count("corp.example.com", "A") == 0 || loc.Count("corp.example.com", "A") == 0 {
		t.Errorf("configured A %d, dns.local_resolver A %d", w.dns.Count("corp.example.com", "A"), loc.Count("corp.example.com", "A"))
	}
	dnsIPSilent(t, def, "the default resolvers")
	dnsIPSilent(t, w.local, "this machine's resolver")
	w.activeNoThirdParty(addr)
}

// Under --active, a private input address's PTR is never asked of dns.resolvers, only of
// dns.local_resolver; when both name the same server, that server gets the PTR query.
func TestDNSIP_APrivatePTRIsNeverAskedOfTheConfiguredResolvers(t *testing.T) { // mutation target
	t.Parallel()
	const addr = "10.0.0.1"
	t.Run("a separate local resolver", func(t *testing.T) {
		t.Parallel()
		w := newIPWorld(t)
		def := dnsIPConfigured(w)
		loc := egresstest.NewDNS(t)
		w.h.Set("dns.local_resolver", loc.Addr)
		w.dns.PTR(addr, "public.example.net")
		loc.PTR(addr, "gw.corp.example")
		w.sealProbes([]string{addr})
		rec := w.record(addr, "--active", "--fields", "ptr")
		if !slices.Equal(rec.strs("ptr"), []string{"gw.corp.example"}) {
			t.Errorf("record %s, want ptr [gw.corp.example]", rec.raw)
		}
		if q := w.dns.Queried("PTR"); len(q) != 0 {
			t.Errorf("the configured resolvers were asked PTR %v", q)
		}
		sawOnly(t, loc, "PTR", reverseName(addr))
		dnsIPSilent(t, def, "the default resolvers")
		dnsIPSilent(t, w.local, "this machine's resolver")
	})
	t.Run("the local resolver is a configured one", func(t *testing.T) {
		t.Parallel()
		w := newIPWorld(t)
		def := dnsIPConfigured(w)
		w.h.Set("dns.local_resolver", w.dns.Addr)
		w.dns.PTR(addr, "gw.corp.example")
		w.sealProbes([]string{addr})
		rec := w.record(addr, "--active", "--fields", "ptr")
		if !slices.Equal(rec.strs("ptr"), []string{"gw.corp.example"}) {
			t.Errorf("record %s, want ptr [gw.corp.example]", rec.raw)
		}
		if n := w.dns.Count(reverseName(addr), "PTR"); n != 1 {
			t.Errorf("the shared server was asked the PTR %d times, want once", n)
		}
		dnsIPSilent(t, def, "the default resolvers")
		dnsIPSilent(t, w.local, "this machine's resolver")
	})
	t.Run("no local resolver", func(t *testing.T) {
		t.Parallel()
		w := newIPWorld(t)
		def := dnsIPConfigured(w)
		w.dns.PTR(addr, "public.example.net")
		w.local.PTR(addr, "gw.corp.example")
		w.sealProbes([]string{addr})
		rec := w.record(addr, "--active", "--fields", "ptr")
		if !slices.Equal(rec.strs("ptr"), []string{"gw.corp.example"}) {
			t.Errorf("record %s, want ptr [gw.corp.example]", rec.raw)
		}
		if q := w.dns.Queried("PTR"); len(q) != 0 {
			t.Errorf("the configured resolvers were asked PTR %v", q)
		}
		dnsIPSilent(t, def, "the default resolvers")
	})
}

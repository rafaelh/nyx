package lookup_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/relayfixture"
	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// errors are meta.errors.
func relayErrors(t *testing.T, e relayfixture.LooseEnvelope) []metaError {
	t.Helper()
	var out []metaError
	if err := json.Unmarshal(e.Meta["errors"], &out); err != nil {
		t.Fatalf("meta.errors: %v: %s", err, e.Meta["errors"])
	}
	return out
}

// ipRecords are the data of nyx ip's envelope as records.
func relayIPRecords(t *testing.T, e relayfixture.LooseEnvelope) []ipRecord {
	t.Helper()
	var out []ipRecord
	for _, raw := range e.Data() {
		r := ipRecord{t: t, raw: raw, keys: clitest.KeysOf(t, raw)}
		if err := json.Unmarshal(raw, &r.m); err != nil {
			t.Fatalf("record is not an object: %s", raw)
		}
		out = append(out, r)
	}
	return out
}

// ipRecordAt is the record of the address, failing the test when there is none.
func relayIPRecordAt(t *testing.T, e relayfixture.LooseEnvelope, addr string) ipRecord {
	t.Helper()
	for _, r := range relayIPRecords(t, e) {
		if r.address() == addr {
			return r
		}
	}
	t.Fatalf("no record of %s in %s", addr, e.Raw)
	return ipRecord{}
}

// relayIP runs nyx ip --json with args, requires exit 0 or, when partial is set, exit 0 or 7,
// and returns the envelope.
func relayIP(w *ipWorld, partial bool, args ...string) relayfixture.LooseEnvelope {
	w.t.Helper()
	code := w.runJSON(args...)
	if code != 0 && (!partial || code != 7) {
		w.t.Fatalf("nyx ip %v: exit %d\nstdout %q\nstderr %q", args, code, w.h.Stdout.String(), w.h.Stderr.String())
	}
	return relayfixture.Loose(w.h)
}

// ---- nyx ip ----

// With a relay, nyx ip --active sends every connection through it: DNS to the resolver's
// address, third-party calls to the sources' addresses, and every port check, TLS handshake and
// GET to the target's IP address, never its hostname. The handshake still carries the hostname.
func TestRelayIP_ActiveSendsEveryConnectionThroughTheRelay(t *testing.T) { // mutation target
	t.Parallel()
	const addr, name = "93.184.216.34", "a.example.org"
	w := activeWorld(t)
	w.dns.A(name, addr)
	w.seed(addr)
	w.listen(addr, 22, "SSH-2.0-OpenSSH_9.6\r\n")
	cert := activeCert(t, "nyx test issuer", time.Date(2031, 3, 4, 0, 0, 0, 0, time.UTC), name)
	srv := w.activeServe(addr, 443, &cert, nil)
	w.closeAllBut(addr, 22, 443)
	rig := relayfixture.New(t)
	rig.Behind(w.h, w.dns)
	w.h.Relay(rig.Addr)

	rec := relayIPRecordAt(t, relayIP(w, false, name, "--active"), addr)
	ports := activePorts(t, rec)
	if p := ports[22]; p.str("state") != "open" || p.str("banner") != "SSH-2.0-OpenSSH_9.6\r\n" {
		t.Errorf("port 22 through the relay: %v", p.m)
	}
	if ports[443].str("state") != "open" || ports[21].str("state") != "closed" {
		t.Errorf("ports 443 and 21 through the relay: %v, %v", ports[443].m, ports[21].m)
	}
	if es := activeAt(activeEntries(t, rec, "tls", activeTLSKeys), 443); len(es) != 1 || es[0].str("outcome") != "ok" {
		t.Errorf("the TLS handshake on 443: %v", rec.m["tls"])
	}
	if es := activeAt(activeEntries(t, rec, "web", activeWebKeys), 443); len(es) != 1 || es[0].str("outcome") != "ok" {
		t.Errorf("the GET on 443: %v", rec.m["web"])
	}
	if got := srv.sni(); len(got) == 0 || slices.ContainsFunc(got, func(s string) bool { return s != name }) {
		t.Errorf("the handshakes offered %q, want %s", got, name)
	}
	if got := srv.hosts(); len(got) == 0 || slices.ContainsFunc(got, func(s string) bool { return s != name }) {
		t.Errorf("the GETs carried the Host %q, want %s", got, name)
	}

	probed := map[int]bool{}
	for _, c := range rig.Connects() {
		if c.Host == name {
			t.Errorf("the relay was sent the hostname for %s", c.Dest())
		}
		if c.Host != addr {
			continue
		}
		if c.Atyp != egresstest.AtypIPv4 {
			t.Errorf("the target %s was sent with atyp %d, want %d", c.Dest(), c.Atyp, egresstest.AtypIPv4)
		}
		probed[c.Port] = true
	}
	for _, p := range ipProbePorts {
		if !probed[p] {
			t.Errorf("the relay was not asked for %s", ipKey(addr, p))
		}
	}
	var allowed []string
	for _, p := range ipProbePorts {
		allowed = append(allowed, ipKey(addr, p))
	}
	rig.OnlyTo(append(append(allowed, rig.DnsAddr), rig.SourceAddrs()...)...)
	if !slices.Contains(rig.Dests(), rig.DnsAddr) || !slices.Contains(rig.Dests(), rig.Sources[ipHostInternetDB]) {
		t.Errorf("the relay did not carry DNS and the third-party calls: %v", rig.Dests())
	}
	if w.httpRequests() == 0 || w.dns.Total() == 0 {
		t.Error("the sources and the resolver were not reached through the relay")
	}
	if n := w.local.Total(); n != 0 {
		t.Errorf("this machine's resolver was asked %d times", n)
	}
	rig.Silent(w.h)
}

// Without --active, the relay carries only DNS and the third-party calls: no connection is made
// to the address.
func TestRelayIP_WithoutActiveTheRelayCarriesOnlyDNSAndSources(t *testing.T) {
	t.Parallel()
	const addr = "93.184.216.34"
	w := newIPWorld(t)
	w.seed(addr)
	w.sealProbes([]string{addr})
	rig := relayfixture.New(t)
	rig.Behind(w.h, w.dns)
	w.h.Relay(rig.Addr)
	relayIP(w, false, addr)
	if len(rig.Connects()) == 0 {
		t.Fatal("the relay saw no CONNECT")
	}
	rig.OnlyTo(append(rig.SourceAddrs(), rig.DnsAddr)...)
	if c := w.contacted(); len(c) != 0 {
		t.Errorf("connections were made to %v", c)
	}
	rig.Silent(w.h)
}

// A relay value in the config file that isn't valid is an INVALID_INPUT, exit 2, before anything
// is sent.
func TestRelayIP_AnInvalidRelayInTheFileExitsTwo(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, value, hint string }{
		{"hostname", "relay.example.com:1080", ""},
		{"scheme prefix", "socks5://127.0.0.1:1080", "drop"},
		{"no port", "127.0.0.1", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newIPWorld(t)
			w.seed("8.8.4.4")
			w.h.Relay(c.value)
			f := w.h.Failed(w.runJSON("8.8.4.4"), 2, true)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "egress.socks5") {
				t.Errorf("error %+v: want INVALID_INPUT naming egress.socks5", f)
			}
			if c.hint != "" && !strings.Contains(f.Hint, c.hint) {
				t.Errorf("hint %q does not say to %s the prefix", f.Hint, c.hint)
			}
			w.untouched()
		})
	}
}

// --socks5 overrides the file's relay: the file's relay is sent nothing.
func TestRelayIP_TheFlagOverridesTheFile(t *testing.T) {
	t.Parallel()
	w := newIPWorld(t)
	w.seed("8.8.4.4")
	file, flag := relayfixture.New(t), relayfixture.New(t)
	flag.Behind(w.h, w.dns)
	w.h.Relay(file.Addr)
	env := relayIP(w, false, "8.8.4.4", "--socks5", flag.Addr)
	if n := file.Accepts(); n != 0 {
		t.Errorf("the file's relay was sent %d connections", n)
	}
	if len(flag.Connects()) == 0 {
		t.Error("the flag's relay saw no CONNECT")
	}
	if got := env.Relay(); got != relayfixture.Quoted(flag.Addr) {
		t.Errorf("meta.relay = %s, want %s", got, relayfixture.Quoted(flag.Addr))
	}
	flag.Silent(w.h)
}

// --config names the file nyx ip reads the relay from. A file that is missing, unreadable or
// unparseable, or whose relay value is invalid, is exit 2 before anything is sent, whether the
// default file names a relay or not.
func TestRelayIP_ConfigFileProblemsExitTwoBeforeSending(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range []struct {
		name string
		make func(t *testing.T, rig *relayfixture.RelayRig) string // writes the file and returns its path
		want string                                                // what the message names; "" for the path
	}{
		{"missing", func(t *testing.T, _ *relayfixture.RelayRig) string { return filepath.Join(t.TempDir(), "nyx.yaml") }, ""},
		{"unreadable", func(t *testing.T, _ *relayfixture.RelayRig) string {
			p := filepath.Join(t.TempDir(), "nyx.yaml")
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
			return p
		}, ""},
		{"unparseable", func(t *testing.T, rig *relayfixture.RelayRig) string {
			return clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "egress:\n  socks5: "+rig.Addr+"\nkeys: [\n")
		}, ""},
		{"invalid relay", func(t *testing.T, rig *relayfixture.RelayRig) string {
			return clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "egress:\n  socks5: socks5://"+rig.Addr+"\n")
		}, "egress.socks5"},
	} {
		for _, defaultRelay := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s default relay=%v", c.name, defaultRelay), func(t *testing.T) {
				t.Parallel()
				w := newIPWorld(t)
				w.seed("8.8.4.4")
				rig := relayfixture.New(t)
				if defaultRelay {
					rig.Behind(w.h, w.dns)
					w.h.Relay(rig.Addr)
				}
				path := c.make(t, rig)
				f := w.h.Failed(w.runJSON("8.8.4.4", "--config", path), 2, true)
				want := c.want
				if want == "" {
					want = path
				}
				if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, want) || strings.Contains(f.Message, "unknown flag") {
					t.Errorf("error %+v: want INVALID_INPUT naming %s", f, want)
				}
				if n := rig.Accepts(); n != 0 {
					t.Errorf("the relay was sent %d connections", n)
				}
				w.untouched()
				rig.Silent(w.h)
			})
		}
	}
}

// nyx ip reads only the relay from the file: unknown keys and invalid values of other settings
// don't stop it, and it still goes through the relay.
func TestRelayIP_OtherProblemsInTheFileDontStopIt(t *testing.T) {
	t.Parallel()
	w := newIPWorld(t)
	w.seed("8.8.4.4")
	rig := relayfixture.New(t)
	rig.Behind(w.h, w.dns)
	clitest.WriteFile(t, filepath.Dir(w.h.ConfigPath()), "config.yaml",
		"bogus: 1\nconcurrency: abc\nrate:\n  dns: fast\negress:\n  socks5: "+rig.Addr+"\n")
	relayIP(w, false, "8.8.4.4")
	if len(rig.Connects()) == 0 {
		t.Error("the relay in the file was not used")
	}
	rig.Silent(w.h)
}

// A default file that can't be parsed or read is exit 2 before anything is sent, as an explicit
// one is.
func TestRelayIP_ABrokenDefaultFileExitsTwo(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, body string }{{"unparseable", "rate: [this is not a valid setting\n"}, {"unreadable", ""}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newIPWorld(t)
			w.seed("8.8.4.4")
			path := w.h.ConfigPath()
			if c.body == "" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			} else {
				clitest.WriteFile(t, filepath.Dir(path), filepath.Base(path), c.body)
			}
			f := w.h.Failed(w.runJSON("8.8.4.4"), 2, true)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, path) {
				t.Errorf("error %+v: want INVALID_INPUT naming %s", f, path)
			}
			w.untouched()
		})
	}
}

// With no file at the default path, nyx ip runs as it does with an empty one.
func TestRelayIP_NoDefaultFileRunsAsToday(t *testing.T) {
	t.Parallel()
	w := newIPWorld(t)
	w.seed("8.8.4.4")
	relayIP(w, false, "8.8.4.4")
	want := w.h.Stdout.String()
	if err := os.Remove(w.h.ConfigPath()); err != nil {
		t.Fatal(err)
	}
	relayIP(w, false, "8.8.4.4")
	if got := w.h.Stdout.String(); got != want {
		t.Errorf("without a default file:\n got %s\nwant %s", got, want)
	}
}

// With a relay, a single-label name is an INVALID_INPUT whose hint says a relay is set, with or
// without --active, and this machine's resolver is not asked.
func TestRelayIP_ASingleLabelNameIsRefusedWithTheRelayHint(t *testing.T) { // mutation target
	t.Parallel()
	const hint = "a SOCKS5 relay is set, so nyx ip doesn't use this machine's resolver; give a fully qualified name"
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprintf("active=%v", active), func(t *testing.T) {
			t.Parallel()
			w := newIPWorld(t)
			w.local.A("intranet", "8.8.4.4")
			rig := relayfixture.New(t)
			rig.Behind(w.h, w.dns)
			w.h.Relay(rig.Addr)
			args := []string{"intranet"}
			if active {
				args = append(args, "--active")
			}
			f := w.h.Failed(w.runJSON(args...), 2, true)
			if f.Code != "INVALID_INPUT" || f.Hint != hint || !slices.Equal(f.InputOf("input"), []string{"intranet"}) {
				t.Errorf("error %+v, want INVALID_INPUT with the hint %q", f, hint)
			}
			if strings.Contains(f.Hint, "--active") {
				t.Errorf("the hint suggests --active: %q", f.Hint)
			}
			if n := rig.Accepts(); n != 0 {
				t.Errorf("the relay was sent %d connections", n)
			}
			w.untouched()
			rig.Silent(w.h)
		})
	}
}

// With a relay, --active doesn't fall back to this machine's resolver for a name public DNS
// doesn't know: the name is not found.
func TestRelayIP_ActiveHasNoLocalFallback(t *testing.T) {
	t.Parallel()
	w := newIPWorld(t)
	w.local.A("corp.example.com", "8.8.4.4")
	w.sealProbes([]string{"8.8.4.4"})
	rig := relayfixture.New(t)
	rig.Behind(w.h, w.dns)
	w.h.Relay(rig.Addr)
	f := w.h.Failed(w.runJSON("corp.example.com", "--active", "--fields", ""), 3, true)
	if f.Code != "NOT_FOUND" {
		t.Errorf("error %+v, want NOT_FOUND", f)
	}
	if w.dns.Count("corp.example.com", "A") == 0 {
		t.Error("the public resolvers were not asked through the relay")
	}
	if n := w.local.Total(); n != 0 {
		t.Errorf("this machine's resolver was asked: %v", clitest.DNSNames(w.local))
	}
	if c := w.contacted(); len(c) != 0 {
		t.Errorf("connections were made to %v", c)
	}
	rig.Silent(w.h)
}

// With a relay, a name public DNS doesn't know is not found, and the hint doesn't suggest
// --active: under the relay it never asks this machine's resolver.
func TestRelayIP_NotFoundHintDoesNotSuggestActive(t *testing.T) {
	t.Parallel()
	w := newIPWorld(t)
	rig := relayfixture.New(t)
	rig.Behind(w.h, w.dns)
	w.h.Relay(rig.Addr)
	f := w.h.Failed(w.runJSON("nx.example.com"), 3, true)
	if f.Code != "NOT_FOUND" || f.Hint != "check the spelling of the name" {
		t.Errorf("error %+v, want NOT_FOUND with the hint %q", f, "check the spelling of the name")
	}
	if n := w.local.Total(); n != 0 {
		t.Errorf("this machine's resolver was asked: %v", clitest.DNSNames(w.local))
	}
	rig.Silent(w.h)
}

// With a relay, a private address's PTR under --active is what it is without --active: this
// machine's resolver is not asked.
func TestRelayIP_APrivatePTRIsTheResultWithoutActive(t *testing.T) {
	t.Parallel()
	const addr = "10.0.0.5"
	w := newIPWorld(t)
	w.local.PTR(addr, "gw.corp.example")
	w.sealProbes([]string{addr})
	want := relayIPRecordAt(t, relayIP(w, false, addr, "--fields", "ptr"), addr)
	if w.local.Total() != 0 {
		t.Fatalf("without --active this machine's resolver was asked: %v", clitest.DNSNames(w.local))
	}
	rig := relayfixture.New(t)
	rig.Behind(w.h, w.dns)
	w.h.Relay(rig.Addr)
	got := relayIPRecordAt(t, relayIP(w, false, addr, "--active", "--fields", "ptr"), addr)
	if g, wnt := got.m["ptr"], want.m["ptr"]; fmt.Sprint(g) != fmt.Sprint(wnt) || (g == nil) != (wnt == nil) {
		t.Errorf("ptr with the relay and --active = %v, want %v as without --active", g, wnt)
	}
	if g, wnt := ipoFailuresOf(got, "ptr"), ipoFailuresOf(want, "ptr"); fmt.Sprint(g) != fmt.Sprint(wnt) {
		t.Errorf("ptr failures with the relay and --active = %+v, want %+v", g, wnt)
	}
	if n := w.local.Total(); n != 0 {
		t.Errorf("this machine's resolver was asked: %v", clitest.DNSNames(w.local))
	}
	rig.Silent(w.h)
}

// A relay that replies 08 to IPv6 targets leaves every IPv6 port, TLS and web entry not-probed,
// with one failure for the address saying the relay doesn't support IPv6 and one warning. IPv4
// work is unaffected.
func TestRelayIP_ARelayWithoutIPv6LeavesIPv6EntriesNotProbed(t *testing.T) {
	t.Parallel()
	const v4, v6 = "93.184.216.34", "2001:4860:4860::8888"
	w := activeWorld(t)
	w.seed(v4)
	w.seed(v6)
	for _, a := range []string{v4, v6} {
		w.listen(a, 22, "SSH-2.0-OpenSSH_9.6\r\n")
		w.closeAllBut(a, 22)
	}
	rig := relayfixture.New(t)
	rig.Behind(w.h, w.dns)
	rig.Decide(func(c egresstest.Connect) (egresstest.Action, bool) {
		if c.Atyp == egresstest.AtypIPv6 {
			return egresstest.Action{Rep: egresstest.RepAddrNotSupported}, true
		}
		return egresstest.Action{}, false
	})
	w.h.Relay(rig.Addr)
	env := relayIP(w, true, v4, v6, "--active", "--fields", "ports,tls,web")

	r6 := relayIPRecordAt(t, env, v6)
	ports := activePorts(t, r6)
	if len(ports) == 0 {
		t.Errorf("%s has no port entries: %s", v6, r6.raw)
	}
	for p, e := range ports {
		if e.str("state") != "not-probed" {
			t.Errorf("%s port %d is %q, want not-probed", v6, p, e.str("state"))
		}
	}
	for _, key := range []string{"tls", "web"} {
		wantKeys := activeTLSKeys
		if key == "web" {
			wantKeys = activeWebKeys
		}
		for _, e := range activeEntries(t, r6, key, wantKeys) {
			if e.str("outcome") != "not-probed" {
				t.Errorf("%s %s entry on %d is %q, want not-probed", v6, key, e.port(), e.str("outcome"))
			}
		}
	}
	fs := ipoFailuresOf(r6, "probe")
	if len(fs) != 1 || !fs[0].Transient || !strings.Contains(fs[0].Message, "IPv6") {
		t.Errorf("%s probe failures %+v, want one transient failure saying the relay doesn't support IPv6", v6, fs)
	}
	if n := w.targetAt(v6, 22).connections(); n != 0 {
		t.Errorf("%s port 22 was reached %d times", v6, n)
	}
	if ws := w.h.Messages("warning", "IPv6"); len(ws) != 1 {
		t.Errorf("warnings about IPv6: %q, want one", ws)
	}

	r4 := relayIPRecordAt(t, env, v4)
	if p := activePorts(t, r4)[22]; p.str("state") != "open" {
		t.Errorf("%s port 22 = %v, want open: IPv4 work is unaffected", v4, p.m)
	}
	if fs := ipoFailuresOf(r4, "probe"); len(fs) != 0 {
		t.Errorf("%s probe failures %+v, want none", v4, fs)
	}
	rig.Silent(w.h)
}

// A relay that can't be used fails the remaining inputs as transient NETWORK_ERRORs, with one
// warning naming the relay, and sends nothing past it.
func TestRelayIP_AnUnusableRelayFailsTheInputsAsNetworkErrors(t *testing.T) { // mutation target
	t.Parallel()
	w := newIPWorld(t)
	w.seed("8.8.4.4")
	w.seed("93.184.216.34")
	rig := relayfixture.New(t)
	rig.Behind(w.h, w.dns)
	rig.SetHandshake(egresstest.HandshakeNoAcceptable)
	w.h.Relay(rig.Addr)
	f := w.h.Failed(w.runJSON("8.8.4.4", "93.184.216.34"), clierr.ExitCode(clierr.NetworkError), true)
	if f.Code != "NETWORK_ERROR" || !f.Transient {
		t.Errorf("error %+v, want a transient NETWORK_ERROR", f)
	}
	if ws := w.h.Messages("warning", rig.Addr); len(ws) != 1 {
		t.Errorf("warnings naming the relay: %q, want one", ws)
	}
	if len(rig.Connects()) != 0 || w.httpRequests() != 0 || w.dns.Total() != 0 {
		t.Errorf("something was sent past the relay: CONNECTs %v, HTTP %d, DNS %d", rig.Dests(), w.httpRequests(), w.dns.Total())
	}
	rig.Silent(w.h)
}

// A relay that rejects the credentials marks the remaining inputs AUTH_FAILED, which is not
// transient, and no output or event holds the credentials.
func TestRelayIP_RejectedCredentialsAreAuthFailed(t *testing.T) { // mutation target
	t.Parallel()
	w := newIPWorld(t)
	w.seed("8.8.4.4")
	w.seed("93.184.216.34")
	rig := relayfixture.New(t)
	rig.Behind(w.h, w.dns)
	rig.RequireAuth(relayfixture.RelayUser, "another-password")
	w.h.Relay(rig.Addr, relayfixture.RelayUser, relayfixture.RelayPass)
	f := w.h.Failed(w.runJSON("8.8.4.4", "93.184.216.34", "--debug"), clierr.ExitCode(clierr.AuthFailed), true)
	if f.Code != "AUTH_FAILED" || f.Transient {
		t.Errorf("error %+v, want an AUTH_FAILED that is not transient", f)
	}
	if len(rig.Connects()) != 0 || w.httpRequests() != 0 {
		t.Errorf("something was sent past the relay: CONNECTs %v, HTTP %d", rig.Dests(), w.httpRequests())
	}
	relayfixture.NoCredential(t, w.h)
	rig.Silent(w.h)
}

// nyx ip says once on stderr that it went through the relay, naming it, unless --quiet or --json
// is given; --json names it in meta.relay. No output holds the credentials.
func TestRelayIP_TheRelayIsNamedOnce(t *testing.T) {
	t.Parallel()
	w := newIPWorld(t)
	w.seed("8.8.4.4")
	rig := relayfixture.New(t)
	rig.Behind(w.h, w.dns)
	rig.RequireAuth(relayfixture.RelayUser, relayfixture.RelayPass)
	w.h.Relay(rig.Addr, relayfixture.RelayUser, relayfixture.RelayPass)
	if code := w.run("8.8.4.4"); code != 0 {
		t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
	}
	relayfixture.CheckRelayNote(t, w.h, rig.Addr)
	relayfixture.NoCredential(t, w.h)
	if code := w.run("8.8.4.4", "--quiet"); code != 0 {
		t.Fatalf("--quiet: exit %d: %s", code, w.h.Stderr.String())
	}
	relayfixture.NoRelayNote(t, w.h, "--quiet")
	env := relayIP(w, false, "8.8.4.4")
	relayfixture.NoRelayNote(t, w.h, "--json")
	if got := env.Relay(); got != relayfixture.Quoted(rig.Addr) {
		t.Errorf("meta.relay = %s, want %s", got, relayfixture.Quoted(rig.Addr))
	}
	relayfixture.NoCredential(t, w.h)
	rig.Silent(w.h)
}

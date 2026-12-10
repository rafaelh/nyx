package setup_test

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/setup"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// The dns settings as nyx setup sees them (B3, B6, B8, B12 and D10 of the configurable DNS
// resolvers spec): key tests and the gh key test resolve a source's hostname through the
// configured resolvers, a file with dns settings, valid or not, opens and keeps them unchanged
// when saved, and while the saved dns settings are invalid, key tests and the Threat data tab's
// update send nothing and say so. Through the harness with scripted keys, a fake resolver and
// loopback fakes of the source hosts.

// dnsSetupShodan is relaySetupHarness. With host set, api.shodan.io's base URL names host instead
// of the loopback address, so only a resolver that answers host reaches it.
func dnsSetupShodan(t *testing.T, host string) (*clitest.Harness, *keySource) {
	t.Helper()
	h, src := relaySetupHarness(t)
	h.Egress.SourceBaseURLs["api.shodan.io"] = dnsSetupNamed(t, h.Egress.SourceBaseURLs["api.shodan.io"], host)
	return h, src
}

// dnsSetupNamed is the loopback base URL u with its address replaced by host ("" keeps it).
func dnsSetupNamed(t *testing.T, u, host string) string {
	t.Helper()
	if host == "" {
		return u
	}
	return egresstest.HostURL(t, u, host)
}

// dnsSetupGH is ghSetupHarness, wide enough for a whole reason, with api.github.com's base URL
// naming host instead of the loopback address when host is set.
func dnsSetupGH(t *testing.T, host string) (*clitest.Harness, *clitest.FakeGH, *rateLimitFake) {
	t.Helper()
	h, gh, f := ghSetupHarness(t, signedIn())
	h.Width = 300
	h.Egress.SourceBaseURLs["api.github.com"] = dnsSetupNamed(t, h.Egress.SourceBaseURLs["api.github.com"], host)
	return h, gh, f
}

// dnsSetupFile is a config file holding the shodan key, then block (YAML, "" for none).
func dnsSetupFile(t *testing.T, block string) string {
	t.Helper()
	return clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "keys:\n  shodan: "+relayShodanKey+"\n"+block)
}

// dnsSetupProblem is the start of the reason a key test or an update gives while the dns settings
// saved in the file at path are invalid.
func dnsSetupProblem(path string) string { return "the DNS setting in " + path + " is invalid: " }

// dnsSetupInvalid is the invalid dns blocks a test is run with: each names resolver, so a test can
// tell whether anything reached it.
func dnsSetupInvalid(resolver string) []struct{ name, block string } {
	return []struct{ name, block string }{
		{"a hostname among the resolvers", "dns:\n  resolvers:\n    - " + resolver + "\n    - dns.example\n"},
		{"a tcp_only that is not a boolean", "dns:\n  resolvers: " + resolver + "\n  tcp_only: maybe\n"},
		{"an unknown key under dns", "dns:\n  resolvers: " + resolver + "\n  bogus: 1\n"},
	}
}

// dnsSetupSilent fails when anything reached the fake resolver or the harness's canaries.
func dnsSetupSilent(t *testing.T, h *clitest.Harness, resolver *egresstest.DNS) {
	t.Helper()
	if n := resolver.Total(); n != 0 {
		t.Errorf("the configured resolver was sent %d queries", n)
	}
	if n := h.Network(); n != 0 {
		t.Errorf("the canaries saw %d requests (udp %d, dns tcp %d)", n, h.Canaries.UDP.Load(), h.Canaries.DNSTCP.Load())
	}
}

// With dns.resolvers set, a key test resolves the source's hostname through the configured
// resolver and reaches the source; the default resolvers are not asked.
func TestDNSSetup_AKeyTestResolvesTheSourceThroughTheConfiguredResolvers(t *testing.T) { // mutation target
	t.Parallel()
	h, src := dnsSetupShodan(t, "shodan.test")
	dns := egresstest.NewDNS(t)
	dns.A("shodan.test", "127.0.0.1")
	path := dnsSetupFile(t, "dns:\n  resolvers:\n    - "+dns.Addr+"\n")
	keys := append(toKeyRow("shodan"), "t", "q", "d")
	runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 2: settle(func() bool { return src.count() >= 1 })})
	if n := dns.Count("shodan.test", "A"); n == 0 {
		t.Error("the configured resolver was not asked for shodan.test")
	}
	if n := src.count(); n != 1 {
		t.Errorf("the source saw %d requests, want the one test", n)
	}
	if !strings.Contains(h.Stdout.String(), "accepted") {
		t.Errorf("the screen does not show the test's result:\n%q", h.Stdout.String())
	}
	if n := h.Network(); n != 0 {
		t.Errorf("the canaries, the default resolver among them, saw %d requests", n)
	}
}

// With dns.resolvers set, a key test whose source hostname the configured resolver doesn't find
// could not check, as when the source can't be reached; the source is never contacted.
func TestDNSSetup_AKeyTestWhoseSourceLookupFailsCouldNotCheck(t *testing.T) {
	t.Parallel()
	h, src := dnsSetupShodan(t, "shodan.test")
	dns := egresstest.NewDNS(t) // answers NXDOMAIN for shodan.test
	path := dnsSetupFile(t, "dns:\n  resolvers: "+dns.Addr+"\n")
	keys := append(toKeyRow("shodan"), "t", "q", "d")
	runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 2: settle(func() bool { return dns.Count("shodan.test", "A") >= 1 })})
	if n := dns.Count("shodan.test", "A"); n == 0 {
		t.Error("the configured resolver was not asked for shodan.test")
	}
	out := h.Stdout.String()
	if !strings.Contains(out, "could not check") {
		t.Errorf("the screen does not say the test could not check:\n%q", out)
	}
	if strings.Contains(out, "DNS setting") {
		t.Errorf("the screen blames the DNS setting, which is valid:\n%q", out)
	}
	if n := src.count(); n != 0 {
		t.Errorf("the source saw %d requests", n)
	}
	if n := h.Network(); n != 0 {
		t.Errorf("the canaries saw %d requests", n)
	}
}

// With dns.resolvers set, t on the blank github row resolves api.github.com's hostname through the
// configured resolver and sends its one request with gh's token.
func TestDNSSetup_TheGHKeyTestResolvesTheSourceThroughTheConfiguredResolvers(t *testing.T) { // mutation target
	t.Parallel()
	h, gh, f := dnsSetupGH(t, "github.test")
	dns := egresstest.NewDNS(t)
	dns.A("github.test", "127.0.0.1")
	path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "dns:\n  resolvers:\n    - "+dns.Addr+"\n")
	keys := append(toGithub(), "t", "q")
	runSetupKeys(t, h, path, keys, map[int]func(){
		0:             settle(func() bool { return gh.Count() >= 1 }),
		len(keys) - 1: settle(func() bool { return len(f.log()) >= 1 }),
	})
	if n := dns.Count("github.test", "A"); n == 0 {
		t.Error("the configured resolver was not asked for github.test")
	}
	if want := []string{"/rate_limit Bearer " + ghSetupToken}; !slices.Equal(f.log(), want) {
		t.Errorf("api.github.com saw %q, want %q", f.log(), want)
	}
	if !strings.Contains(h.Stdout.String(), "token accepted") {
		t.Errorf("the screen does not show the test's result:\n%q", h.Stdout.String())
	}
	if n := h.Network(); n != 0 {
		t.Errorf("the canaries saw %d requests", n)
	}
	noGHToken(t, h)
}

// With dns.resolvers set, a gh key test whose api.github.com hostname the configured resolver
// doesn't find could not check, and api.github.com is never contacted.
func TestDNSSetup_TheGHKeyTestWhoseSourceLookupFailsCouldNotCheck(t *testing.T) {
	t.Parallel()
	h, gh, f := dnsSetupGH(t, "github.test")
	dns := egresstest.NewDNS(t) // answers NXDOMAIN for github.test
	path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "dns:\n  resolvers: "+dns.Addr+"\n")
	keys := append(toGithub(), "t", "q")
	runSetupKeys(t, h, path, keys, map[int]func(){
		0:             settle(func() bool { return gh.Count() >= 1 }),
		len(keys) - 1: settle(func() bool { return dns.Count("github.test", "A") >= 1 }),
	})
	if n := dns.Count("github.test", "A"); n == 0 {
		t.Error("the configured resolver was not asked for github.test")
	}
	if out := h.Stdout.String(); !strings.Contains(out, "could not check") {
		t.Errorf("the screen does not say the test could not check:\n%q", out)
	}
	if reqs := f.log(); len(reqs) != 0 {
		t.Errorf("api.github.com saw %q", reqs)
	}
	if n := h.Network(); n != 0 {
		t.Errorf("the canaries saw %d requests", n)
	}
	noGHToken(t, h)
}

// Setup opens a file whose dns section is valid, not a block of settings or holds an unknown key,
// and saves another edit with the dns block byte for byte as it was.
func TestDNSSetup_DNSSettingsOpenAndAreKeptUnchangedOnSave(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, block string }{
		{"valid", "dns:\n  # the sandbox's resolvers\n  resolvers:\n    - 10.0.0.53\n    - '[fd00::53]:5353'\n  tcp_only: true\n  local_resolver: 192.168.77.1:5353\n"},
		{"dns not a mapping", "dns: 10.0.0.53\n"},
		{"an unknown key under dns", "dns:\n  resolvers: 10.0.0.53\n  bogus: 1\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.SetupHarness(t)
			h.Width = 300
			path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "concurrency: 7\n"+c.block)
			keys := append(clitest.TypedKey("shodan", relayShodanKey), clitest.KeyCtrlS, "q", "d")
			runSetupKeys(t, h, path, keys, nil)
			got := clitest.ReadFileOrEmpty(t, path)
			if !strings.Contains(got, relayShodanKey) {
				t.Errorf("the edit was not saved:\n%s", got)
			}
			if !strings.Contains(got, c.block) {
				t.Errorf("the dns block was not kept byte for byte:\n%s\nwant within it:\n%s", got, c.block)
			}
			if out := h.Stdout.String(); strings.Contains(out, "Cannot save") {
				t.Errorf("the dns settings blocked saving:\n%q", out)
			}
			if n := h.Network(); n != 0 {
				t.Errorf("the canaries saw %d requests", n)
			}
		})
	}
}

// An invalid dns setting shows on its row with recon's message and blocks saving, as an invalid
// value of any other setting does; the file is left as it was.
func TestDNSSetup_AnInvalidDNSSettingBlocksSaving(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, block, key string }{
		{"a hostname among the resolvers", "dns:\n  resolvers:\n    - 10.0.0.53\n    - dns.example\n", "dns.resolvers"},
		{"several addresses in one string", "dns:\n  resolvers: 10.0.0.53 10.0.0.54\n", "dns.resolvers"},
		{"a non-boolean for TCP only", "dns:\n  tcp_only: maybe\n", "dns.tcp_only"},
		{"a list for the local resolver", "dns:\n  local_resolver:\n    - 192.168.77.1\n", "dns.local_resolver"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.SetupHarness(t)
			h.Width = 300
			body := "concurrency: 7\n" + c.block
			path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", body)
			keys := append(clitest.TypedKey("shodan", relayShodanKey), clitest.KeyCtrlS, "q", "d")
			runSetupKeys(t, h, path, keys, nil)
			if got := clitest.ReadFileOrEmpty(t, path); got != body {
				t.Errorf("the file changed:\n%s", got)
			}
			if out := h.Stdout.String(); !strings.Contains(out, "Cannot save while a value is invalid") || !strings.Contains(out, c.key) {
				t.Errorf("the screen does not say %s blocks saving:\n%q", c.key, out)
			}
			if n := h.Network(); n != 0 {
				t.Errorf("the canaries saw %d requests", n)
			}
		})
	}
}

// The Settings tab shows the dns settings, and no command has a --dns flag.
func TestDNSSetup_TheSettingsTabShowsTheDNSSettingsAndNoFlagSetsThem(t *testing.T) {
	t.Parallel()
	h := clitest.SetupHarness(t)
	h.Width = 300
	path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "dns:\n  resolvers:\n    - 10.0.0.53\n  tcp_only: true\n  local_resolver: 192.168.77.1\n")
	runSetupKeys(t, h, path, []string{clitest.KeyTab, "q"}, nil)
	out := h.Stdout.String()
	for _, v := range []string{"dns.resolvers", "10.0.0.53", "dns.tcp_only", "dns.local_resolver", "192.168.77.1"} {
		if !strings.Contains(out, v) {
			t.Errorf("the Settings tab does not show %q", v)
		}
	}
	for _, args := range [][]string{{"--help"}, {"recon", "--help"}, {"recon", "export", "--help"}, {"cve", "--help"}, {"ip", "--help"}, {"setup", "--help"}} {
		if code := h.Run(args...); code != 0 {
			t.Errorf("nyx %v: exit %d, stderr %q", args, code, h.Stderr.String())
			continue
		}
		if dnsSetupFlag.MatchString(h.Stdout.String()) {
			t.Errorf("nyx %v lists a --dns flag:\n%s", args, h.Stdout.String())
		}
	}
}

// Resolvers entered on the Settings tab are saved as the list nyx recon reads, and a key test
// after the save resolves the source's hostname through them.
func TestDNSSetup_ResolversEnteredInSetupAreSavedAndUsed(t *testing.T) {
	t.Parallel()
	h, src := dnsSetupShodan(t, "shodan.test")
	dns := egresstest.NewDNS(t)
	dns.A("shodan.test", "127.0.0.1")
	path := filepath.Join(t.TempDir(), "nyx.yaml")
	toResolvers := slices.Repeat([]string{clitest.KeyDown}, slices.Index(setup.SettingKeys, setup.ResolversKey))
	keys := slices.Concat(clitest.TypedKey("shodan", relayShodanKey), []string{clitest.KeyTab}, toResolvers,
		[]string{clitest.KeyEnter, dns.Addr + ",", clitest.KeyEnter, clitest.KeyCtrlS,
			clitest.KeyTab, clitest.KeyTab, clitest.KeyTab, "t", "q", "d"})
	runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 2: settle(func() bool { return src.count() >= 1 })})
	got := clitest.ReadFileOrEmpty(t, path)
	if want := "dns:\n  resolvers:\n    - " + dns.Addr + "\n"; !strings.Contains(got, want) {
		t.Errorf("the resolvers were not saved as a list:\n%s\nwant within it:\n%s", got, want)
	}
	if n := dns.Count("shodan.test", "A"); n == 0 {
		t.Error("the key test did not ask the resolver entered in setup")
	}
	if n := src.count(); n != 1 {
		t.Errorf("the source saw %d requests, want the one test", n)
	}
	if n := h.Network(); n != 0 {
		t.Errorf("the canaries, the default resolver among them, saw %d requests", n)
	}
}

// dnsSetupFlag finds a --dns flag (--dns, --dns-…), but not --dnshistory-max-hosts.
var dnsSetupFlag = regexp.MustCompile(`--dns\b`)

// While the dns settings saved in the file are invalid, or hold an unknown key, a key test sends
// nothing, to the source or to any resolver, and could not check because the DNS setting is
// invalid.
func TestDNSSetup_AKeyTestWithInvalidDNSSettingsSendsNothing(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range dnsSetupInvalid("RESOLVER") {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h, src := dnsSetupShodan(t, "")
			dns := egresstest.NewDNS(t)
			path := dnsSetupFile(t, strings.ReplaceAll(c.block, "RESOLVER", dns.Addr))
			keys := append(toKeyRow("shodan"), "t", "q", "d")
			runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 2: pause})
			out := h.Stdout.String()
			if !strings.Contains(out, "could not check: "+dnsSetupProblem(path)) {
				t.Errorf("the screen does not say the test could not check because %q:\n%q", dnsSetupProblem(path), out)
			}
			if n := src.count(); n != 0 {
				t.Errorf("the source saw %d requests", n)
			}
			dnsSetupSilent(t, h, dns)
		})
	}
}

// When the relay setting is invalid too, a key test calls them the network settings, so the DNS
// problem is not called a relay one.
func TestDNSSetup_AnInvalidRelayBesideInvalidDNSSettingsUsesTheNetworkWording(t *testing.T) {
	t.Parallel()
	h, src := dnsSetupShodan(t, "")
	path := dnsSetupFile(t, "egress:\n  socks5: socks5://127.0.0.1:1080\ndns:\n  tcp_only: maybe\n")
	keys := append(toKeyRow("shodan"), "t", "q", "d")
	runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 2: pause})
	out := h.Stdout.String()
	if !strings.Contains(out, "could not check: the network settings in "+path+" are invalid") {
		t.Errorf("the screen does not say the test could not check because the network settings are invalid:\n%q", out)
	}
	if strings.Contains(out, "DNS setting") || strings.Contains(out, "relay setting") {
		t.Errorf("the screen uses the DNS or relay wording while both are invalid:\n%q", out)
	}
	if n := src.count(); n != 0 {
		t.Errorf("the source saw %d requests", n)
	}
	if n := h.Network(); n != 0 {
		t.Errorf("the canaries saw %d requests", n)
	}
}

// A saved file whose dns settings go invalid while setup is open takes effect at the next key
// test: the first test reaches the source, the second sends nothing.
func TestDNSSetup_DNSSettingsGoingInvalidTakeEffectAtTheNextTest(t *testing.T) {
	t.Parallel()
	h, src := dnsSetupShodan(t, "")
	dns := egresstest.NewDNS(t)
	path := dnsSetupFile(t, "")
	keys := append(toKeyRow("shodan"), "t", "t", "q", "d")
	first := settle(func() bool { return src.count() >= 1 })
	runSetupKeys(t, h, path, keys, map[int]func(){
		len(keys) - 3: func() { // before the second t
			first()
			clitest.WriteFile(t, filepath.Dir(path), filepath.Base(path), "keys:\n  shodan: "+relayShodanKey+"\ndns:\n  resolvers:\n    - "+dns.Addr+"\n    - dns.example\n")
		},
		len(keys) - 2: pause,
	})
	if n := src.count(); n != 1 {
		t.Errorf("the source saw %d requests, want the first test's one", n)
	}
	out := h.Stdout.String()
	if !strings.Contains(out, "accepted") {
		t.Errorf("the screen does not show the first test's result:\n%q", out)
	}
	if !strings.Contains(out, "could not check: "+dnsSetupProblem(path)) {
		t.Errorf("the screen does not say the second test could not check because %q:\n%q", dnsSetupProblem(path), out)
	}
	dnsSetupSilent(t, h, dns)
}

// While the dns settings saved in the file are invalid, t on the blank github row still asks gh,
// and the row still shows gh's sign-in; only its test is refused, sending nothing.
func TestDNSSetup_TheGHKeyTestWithInvalidDNSSettingsSendsNothing(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range dnsSetupInvalid("RESOLVER") {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h, gh, f := dnsSetupGH(t, "")
			dns := egresstest.NewDNS(t)
			path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", strings.ReplaceAll(c.block, "RESOLVER", dns.Addr))
			keys := append(toGithub(), "t", "q")
			runSetupKeys(t, h, path, keys, map[int]func(){
				0:             settle(func() bool { return gh.Count() >= 1 }),
				len(keys) - 1: settle(func() bool { return gh.Count() >= 2 }),
			})
			if n := gh.Count(); n != 2 {
				t.Errorf("gh was asked %d times, want twice: as setup opened and on t", n)
			}
			out := h.Stdout.String()
			if !strings.Contains(out, "to github.com") {
				t.Errorf("the github row does not show gh's sign-in:\n%q", out)
			}
			if strings.Contains(out, "gh not used") {
				t.Errorf("the github row says gh is not used:\n%q", out)
			}
			if !strings.Contains(out, "could not check: "+dnsSetupProblem(path)) {
				t.Errorf("the screen does not say gh's token could not be checked because %q:\n%q", dnsSetupProblem(path), out)
			}
			if reqs := f.log(); len(reqs) != 0 {
				t.Errorf("api.github.com saw %q", reqs)
			}
			dnsSetupSilent(t, h, dns)
			noGHToken(t, h)
		})
	}
}

// While the dns settings saved in the default file are invalid, or hold an unknown key, u on the
// Threat data tab sends nothing and the lists say the update failed because the DNS setting is
// invalid.
func TestDNSSetup_TheThreatTabWithInvalidDNSSettingsSendsNothing(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range []struct {
		name string
		set  func(h *clitest.Harness, resolver string)
	}{
		{"a hostname among the resolvers", func(h *clitest.Harness, r string) { h.Set("dns.resolvers", []any{r, "dns.example"}) }},
		{"a tcp_only that is not a boolean", func(h *clitest.Harness, r string) { h.Set("dns.resolvers", r); h.Set("dns.tcp_only", "maybe") }},
		{"an unknown key under dns", func(h *clitest.Harness, r string) { h.Set("dns.resolvers", r); h.Set("dns.bogus", 1) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h, _ := dnsSetupShodan(t, "")
			w := newThreatWorldOn(t, h)
			dns := egresstest.NewDNS(t)
			c.set(h, dns.Addr)
			if code := threatTab(w, pause, "u"); code != 0 {
				t.Fatalf("exit %d\nstderr %q", code, h.Stderr.String())
			}
			out := h.Stdout.String()
			if want := "failed: " + dnsSetupProblem(h.ConfigPath()); !strings.Contains(out, want) {
				t.Errorf("the tab does not say %q:\n%q", want, out)
			}
			if got := w.requests(); len(got) != 0 {
				t.Errorf("the hosts saw %v", got)
			}
			for _, s := range []string{threatdata.Spamhaus, threatdata.Ipapi} {
				if st := threatfixture.ReadState(t, w.dir(), s); st.LastChecked != nil {
					t.Errorf("%s was checked at %v", s, *st.LastChecked)
				}
			}
			dnsSetupSilent(t, h, dns)
		})
	}
}

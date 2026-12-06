package setup_test

import (
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/egress/egresstest/threatfeed"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// Source brokers as nyx setup sees them: a key test and the threat-data update send a mapped
// source's requests to the broker the saved file names and an unmapped source's directly; while
// the saved sources settings are invalid, the update stops before sending and setup's key tests,
// the github sign-in's test and the Threat data tab's update send nothing and say why; and setup
// neither shows nor changes the settings. Through the harness with scripted keys, fake brokers on
// loopback, and the test hook's fakes of the source hosts, which a mapped source must not reach.

// setupBrokerVTKey is the virustotal key the files hold beside relayShodanKey.
const setupBrokerVTKey = "vt-KEY-broker-0123456789abcdef"

// setupBrokerSource starts a fake source host that counts its requests and accepts every key, and
// returns it with its base URL.
func setupBrokerSource(t *testing.T) (*keySource, string) {
	t.Helper()
	src := &keySource{}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		src.n.Add(1)
		_, _ = rw.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return src, srv.URL
}

// setupBrokerFile is a config file holding the shodan and virustotal keys, then block (YAML, ""
// for none).
func setupBrokerFile(t *testing.T, block string) string {
	t.Helper()
	return clitest.WriteFile(t, t.TempDir(), "nyx.yaml",
		"keys:\n  shodan: "+relayShodanKey+"\n  virustotal: "+setupBrokerVTKey+"\n"+block)
}

// setupBrokerSources is a sources block mapping each host to the broker by the name localhost,
// trusting the broker's CA.
func setupBrokerSources(b *egresstest.Broker, hosts ...string) string {
	s := "sources:\n  base_urls:\n"
	for _, h := range hosts {
		s += "    " + h + ": " + b.BaseURL("localhost") + "\n"
	}
	return s + "  ca_file: " + b.CAFile + "\n"
}

// setupBrokerProblem is the start of the reason a key test or an update gives while the sources
// settings saved in the file at path are invalid.
func setupBrokerProblem(path string) string {
	return "the sources setting in " + path + " is invalid: "
}

// setupBrokerInvalid is the invalid sources blocks a key test or the tab's update is run with,
// each of which would map host to b if it were accepted, so that the broker shows whether
// anything was sent; want is the problem's name, which the reason gives.
func setupBrokerInvalid(b *egresstest.Broker, host string) []struct{ name, block, want string } {
	base := b.BaseURL("localhost")
	return []struct{ name, block, want string }{
		{"an unknown key under sources", setupBrokerSources(b, host) + "  bogus: 1\n", "sources.bogus"},
		{"a base URL with a path", "sources:\n  base_urls:\n    " + host + ": " + base + "/prefix\n  ca_file: " + b.CAFile + "\n", "sources.base_urls"},
		{"an undeclared key", setupBrokerSources(b, host, "undeclared.example"), "sources.base_urls"},
		{"keys that differ only in case", setupBrokerSources(b, host, strings.ToUpper(host)), "sources.base_urls"},
		{"a missing CA file", "sources:\n  base_urls:\n    " + host + ": " + base + "\n  ca_file: " + filepath.Join(filepath.Dir(b.CAFile), "missing.pem") + "\n", "sources.ca_file"},
		{"sources not a mapping", "sources: " + base + "\n", "sources"},
	}
}

// setupBrokerNothing fails when b received any request.
func setupBrokerNothing(t *testing.T, b *egresstest.Broker) {
	t.Helper()
	if reqs := b.Requests(); len(reqs) != 0 {
		t.Errorf("the broker received %d requests, the first %s %s", len(reqs), reqs[0].Method, reqs[0].Path)
	}
}

// setupBrokerForward answers each request a broker receives with to's answer to the same request,
// as a broker in front of the real source would.
func setupBrokerForward(to string) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		var body io.Reader = http.NoBody
		if r.ContentLength != 0 {
			body = r.Body
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, to+r.URL.RequestURI(), body)
		if err != nil {
			rw.WriteHeader(http.StatusBadGateway)
			return
		}
		req.Header = r.Header.Clone()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			rw.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		maps.Copy(rw.Header(), resp.Header)
		rw.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(rw, resp.Body)
	}
}

// setupBrokerConfig writes body as the default config file of w's runs.
func setupBrokerConfig(t *testing.T, w *threatWorld, body string) {
	t.Helper()
	clitest.WriteFile(t, filepath.Dir(w.h.ConfigPath()), filepath.Base(w.h.ConfigPath()), body)
}

// setupBrokerFlag finds a flag that could set a broker or its CA, such as --base-url or --ca-file.
var setupBrokerFlag = regexp.MustCompile(`--(base-?urls?|ca-?(file|cert)s?|ca\b|brokers?\b|sources?\b)`)

// ---- setup's key tests ----

// A key test of a source mapped to a broker sends its one request to the broker, by the
// broker's hostname, and not to the source; a key test of an unmapped source in the same session
// reaches the source directly.
func TestSetupBroker_AKeyTestOfAMappedSourceGoesToTheBroker(t *testing.T) { // mutation target
	t.Parallel()
	h, shodan := relaySetupHarness(t)
	vt, vtURL := setupBrokerSource(t)
	h.Egress.SourceBaseURLs["www.virustotal.com"] = vtURL
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	path := setupBrokerFile(t, setupBrokerSources(b, "api.shodan.io"))
	keys := toKeyRow("virustotal")
	keys = append(keys, "t")
	keys = append(keys, slices.Repeat([]string{clitest.KeyDown}, len(toKeyRow("shodan"))-len(toKeyRow("virustotal")))...)
	keys = append(keys, "t", "q", "d")
	runSetupKeys(t, h, path, keys, map[int]func(){
		len(toKeyRow("virustotal")) + 1: settle(func() bool { return vt.count() >= 1 }),        // after virustotal's test
		len(keys) - 2:                   settle(func() bool { return len(b.Requests()) >= 1 }), // before q
	})
	reqs := b.Requests()
	if len(reqs) != 1 {
		t.Fatalf("the broker received %d requests, want shodan's one test", len(reqs))
	}
	if r := reqs[0]; r.Method != http.MethodGet || r.Path != "/api-info" || r.Host != "localhost:"+b.Port || r.ServerName != "localhost" {
		t.Errorf("the broker received %s %s with Host %q and server name %q, want GET /api-info to localhost:%s",
			r.Method, r.Path, r.Host, r.ServerName, b.Port)
	}
	if n := shodan.count(); n != 0 {
		t.Errorf("api.shodan.io was contacted directly %d times", n)
	}
	if n := vt.count(); n != 1 {
		t.Errorf("www.virustotal.com saw %d requests, want its one test, sent directly", n)
	}
	if out := h.Stdout.String(); !strings.Contains(out, "accepted") || strings.Contains(out, "could not check") {
		t.Errorf("the screen does not show both tests accepted:\n%q", out)
	}
	if n := h.Network(); n != 0 {
		t.Errorf("the canaries saw %d requests", n)
	}
}

// While the sources settings saved in the file are invalid, or hold an unknown key, a key test
// sends nothing, to the broker or the source, and could not check because the sources setting is
// invalid.
func TestSetupBroker_AKeyTestWithInvalidSourcesSettingsSendsNothing(t *testing.T) { // mutation target
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	for _, c := range setupBrokerInvalid(b, "api.shodan.io") {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h, src := relaySetupHarness(t)
			path := setupBrokerFile(t, c.block)
			keys := append(toKeyRow("shodan"), "t", "q", "d")
			runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 2: pause})
			out := h.Stdout.String()
			want := "could not check: " + setupBrokerProblem(path)
			if !strings.Contains(out, want) {
				t.Errorf("the screen does not say %q:\n%q", want, out)
			} else if _, why, _ := strings.Cut(out, want); !strings.Contains(why, c.want) {
				t.Errorf("the reason does not name %s:\n%q", c.want, why)
			}
			if n := src.count(); n != 0 {
				t.Errorf("the source saw %d requests", n)
			}
			if n := h.Network(); n != 0 {
				t.Errorf("the canaries saw %d requests", n)
			}
		})
	}
	t.Cleanup(func() { setupBrokerNothing(t, b) })
}

// When the dns settings are invalid as well as the sources settings, a key test names both.
func TestSetupBroker_InvalidSourcesAndDNSSettingsAreBothNamed(t *testing.T) {
	t.Parallel()
	h, src := relaySetupHarness(t)
	h.Width = 400 // wide enough for both problems after a long temporary path
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	path := setupBrokerFile(t, setupBrokerSources(b, "api.shodan.io")+"  bogus: 1\ndns:\n  tcp_only: maybe\n")
	keys := append(toKeyRow("shodan"), "t", "q", "d")
	runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 2: pause})
	out := h.Stdout.String()
	if want := "could not check: the sources and DNS settings in " + path + " are invalid: "; !strings.Contains(out, want) {
		t.Errorf("the screen does not say %q:\n%q", want, out)
	}
	for _, w := range []string{"sources.bogus", "dns.tcp_only"} {
		if !strings.Contains(out, w) {
			t.Errorf("the reason does not name %s:\n%q", w, out)
		}
	}
	if strings.Contains(out, "the sources setting in") || strings.Contains(out, "the DNS setting in") {
		t.Errorf("the screen names only one of the two settings:\n%q", out)
	}
	if n := src.count(); n != 0 {
		t.Errorf("the source saw %d requests", n)
	}
	setupBrokerNothing(t, b)
}

// A saved file whose sources settings are fixed while setup is open takes effect at the next key
// test: the first test sends nothing, the second reaches the broker.
func TestSetupBroker_FixingTheFileLetsTheNextKeyTestSend(t *testing.T) {
	t.Parallel()
	h, src := relaySetupHarness(t)
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	valid := setupBrokerSources(b, "api.shodan.io")
	path := setupBrokerFile(t, valid+"  bogus: 1\n")
	keys := append(toKeyRow("shodan"), "t", "t", "q", "d")
	runSetupKeys(t, h, path, keys, map[int]func(){
		len(keys) - 3: func() { // before the second t
			pause()
			if n := len(b.Requests()); n != 0 {
				t.Errorf("the first test sent the broker %d requests", n)
			}
			clitest.WriteFile(t, filepath.Dir(path), filepath.Base(path),
				"keys:\n  shodan: "+relayShodanKey+"\n  virustotal: "+setupBrokerVTKey+"\n"+valid)
		},
		len(keys) - 2: settle(func() bool { return len(b.Requests()) >= 1 }),
	})
	out := h.Stdout.String()
	if want := "could not check: " + setupBrokerProblem(path); !strings.Contains(out, want) {
		t.Errorf("the screen does not say the first test could not check because %q:\n%q", want, out)
	}
	if !strings.Contains(out, "accepted") {
		t.Errorf("the screen does not show the second test's result:\n%q", out)
	}
	if n := len(b.Requests()); n != 1 {
		t.Errorf("the broker received %d requests, want the second test's one", n)
	}
	if n := src.count(); n != 0 {
		t.Errorf("the source was contacted directly %d times", n)
	}
}

// ---- the github sign-in's test ----

// While the sources settings saved in the file are invalid, t on the blank github row sends
// nothing, to the broker or api.github.com, and could not check because the sources setting is
// invalid.
func TestSetupBroker_TheGHKeyTestWithInvalidSourcesSettingsSendsNothing(t *testing.T) { // mutation target
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	for _, c := range setupBrokerInvalid(b, "api.github.com") {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h, gh, f := ghSetupHarness(t, signedIn())
			h.Width = 300
			path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", c.block)
			keys := append(toGithub(), "t", "q")
			runSetupKeys(t, h, path, keys, map[int]func(){
				0:             settle(func() bool { return gh.Count() >= 1 }),
				len(keys) - 1: settle(func() bool { return gh.Count() >= 2 }),
			})
			out := h.Stdout.String()
			want := "could not check: " + setupBrokerProblem(path)
			if !strings.Contains(out, want) {
				t.Errorf("the screen does not say gh's token could not be checked because %q:\n%q", want, out)
			} else if _, why, _ := strings.Cut(out, want); !strings.Contains(why, c.want) {
				t.Errorf("the reason does not name %s:\n%q", c.want, why)
			}
			if reqs := f.log(); len(reqs) != 0 {
				t.Errorf("api.github.com saw %q", reqs)
			}
			if n := h.Network(); n != 0 {
				t.Errorf("the canaries saw %d requests", n)
			}
			noGHToken(t, h)
		})
	}
	t.Cleanup(func() { setupBrokerNothing(t, b) })
}

// ---- the Threat data tab ----

// While the sources settings saved in the default file are invalid, or hold an unknown key, u on
// the Threat data tab sends nothing and the lists say the update failed because the sources
// setting is invalid.
func TestSetupBroker_TheThreatTabWithInvalidSourcesSettingsSendsNothing(t *testing.T) { // mutation target
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	for _, c := range setupBrokerInvalid(b, threatdata.SpamhausHost) {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.SetupHarness(t)
			h.Width = 300
			w := newThreatWorldOn(t, h)
			setupBrokerConfig(t, w, c.block)
			if code := threatTab(w, pause, "u"); code != 0 {
				t.Fatalf("exit %d\nstderr %q", code, h.Stderr.String())
			}
			out := h.Stdout.String()
			want := "failed: " + setupBrokerProblem(h.ConfigPath())
			if !strings.Contains(out, want) {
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
			if n := h.Network(); n != 0 {
				t.Errorf("the canaries saw %d requests", n)
			}
		})
	}
	t.Cleanup(func() { setupBrokerNothing(t, b) })
}

// ---- what setup shows and saves ----

// Setup opens a file whose sources settings are valid, invalid or hold an unknown key, shows none
// of them, and saves another edit with the sources block byte for byte as it was.
func TestSetupBroker_SourcesSettingsOpenAndAreKeptUnchangedOnSave(t *testing.T) {
	t.Parallel()
	ca := egresstest.NewCA(t).WriteFile(t)
	for _, c := range []struct{ name, block string }{
		{"valid", "sources:\n  # the sandbox's broker\n  base_urls:\n    api.shodan.io: https://broker.example:8443\n    API.GitHub.com.: 'https://[2001:db8::1]:0443/'\n  ca_file: " + ca + "\n"},
		{"a base URL with a path", "sources:\n  base_urls:\n    api.shodan.io: https://broker.example/prefix\n"},
		{"http to a host that isn't loopback", "sources:\n  base_urls:\n    api.shodan.io: http://broker.example\n"},
		{"an undeclared key", "sources:\n  base_urls:\n    undeclared.example: https://broker.example\n"},
		{"keys that differ only in case", "sources:\n  base_urls:\n    api.shodan.io: https://broker.example\n    API.Shodan.io: https://broker.example\n"},
		{"a missing CA file", "sources:\n  ca_file: /nonexistent/broker-ca.pem\n"},
		{"sources not a mapping", "sources: https://broker.example\n"},
		{"an unknown key under sources", "sources:\n  base_urls:\n    api.shodan.io: https://broker.example\n  bogus: 1\n"},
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
				t.Errorf("the sources block was not kept byte for byte:\n%s\nwant within it:\n%s", got, c.block)
			}
			out := h.Stdout.String()
			if strings.Contains(out, "Cannot save") {
				t.Errorf("the sources settings blocked saving:\n%q", out)
			}
			for _, v := range []string{"broker.example", "2001:db8::1", "base_urls", "ca_file", "broker-ca.pem", ca, "undeclared.example", "bogus"} {
				if strings.Contains(out, v) {
					t.Errorf("the screen shows %q", v)
				}
			}
			if n := h.Network(); n != 0 {
				t.Errorf("the canaries saw %d requests", n)
			}
		})
	}
}

// Setup shows the sources settings on no tab, and no command has a flag that sets them.
func TestSetupBroker_NoRowAndNoFlagSetsTheSourcesSettings(t *testing.T) {
	t.Parallel()
	h := clitest.SetupHarness(t)
	h.Width = 300
	ca := egresstest.NewCA(t).WriteFile(t)
	path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "sources:\n  base_urls:\n    api.shodan.io: https://broker.example:8443\n  ca_file: "+ca+"\n")
	runSetupKeys(t, h, path, []string{clitest.KeyTab, clitest.KeyTab, clitest.KeyTab, clitest.KeyTab, "q"}, nil)
	out := h.Stdout.String()
	for _, tab := range []string{"Keys", "Settings", "Skip", "Threat data"} {
		if !strings.Contains(out, tab) {
			t.Errorf("the %s tab was never drawn", tab)
		}
	}
	for _, v := range []string{"broker.example", "base_urls", "ca_file", ca} {
		if strings.Contains(out, v) {
			t.Errorf("the screen shows %q", v)
		}
	}
	for _, args := range [][]string{{"--help"}, {"recon", "--help"}, {"recon", "export", "--help"}, {"cve", "--help"}, {"ip", "--help"}, {"setup", "--help"}} {
		h.ResetOutput()
		if code := h.Run(args...); code != 0 {
			t.Errorf("nyx %v: exit %d, stderr %q", args, code, h.Stderr.String())
			continue
		}
		if m := setupBrokerFlag.FindString(h.Stdout.String()); m != "" {
			t.Errorf("nyx %v lists the flag %s:\n%s", args, m, h.Stdout.String())
		}
	}
}

// A key written twice exactly under sources.base_urls makes the file unparseable: setup reports
// it as it reports any file that can't be parsed, and doesn't open.
func TestSetupBroker_AKeyWrittenTwiceIsAParseError(t *testing.T) {
	t.Parallel()
	h := clitest.SetupHarness(t)
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", setupBrokerSources(b, "api.shodan.io", "api.shodan.io"))
	f := h.Failed(h.Setup([]string{"--config", path}, "q"), 2, false)
	if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "config file "+path+": ") ||
		!strings.Contains(f.Message, `mapping key "api.shodan.io" already defined`) {
		t.Errorf("error %+v: want INVALID_INPUT saying %s repeats api.shodan.io", f, path)
	}
	setupBrokerNothing(t, b)
}

// ---- nyx setup --update-threat-data ----

// The update sends a source mapped to a broker to the broker, by the broker's hostname, and the
// other source directly to its host; both are updated.
func TestSetupBroker_TheUpdateSendsAMappedSourceToTheBroker(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range []struct {
		name, host  string
		paths       []string
		mapped, raw func(w *threatWorld) *threatfeed.Server
	}{
		{"spamhaus", threatdata.SpamhausHost, []string{threatfeed.PathV4, threatfeed.PathV6, threatfeed.PathASN},
			func(w *threatWorld) *threatfeed.Server { return w.sh }, func(w *threatWorld) *threatfeed.Server { return w.ip }},
		{"ipapi.is", threatdata.IpapiHost, []string{threatfeed.PathNetworks, threatfeed.PathASNs},
			func(w *threatWorld) *threatfeed.Server { return w.ip }, func(w *threatWorld) *threatfeed.Server { return w.sh }},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newThreatWorld(t)
			// The test hook still routes both hosts to their fakes; the mapped one must not use it.
			// Its fake sees the broker's forwarded requests, the other's sees direct ones.
			b := egresstest.NewBroker(t, egresstest.BrokerOptions{Handler: setupBrokerForward(c.mapped(w).URL)})
			setupBrokerConfig(t, w, setupBrokerSources(b, c.host))
			if code := w.update("--json"); code != 0 {
				t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
			}
			var paths []string
			for _, r := range b.Requests() {
				paths = append(paths, r.Path)
				if r.Host != "localhost:"+b.Port || r.ServerName != "localhost" {
					t.Errorf("the broker received %s with Host %q and server name %q, want localhost:%s", r.Path, r.Host, r.ServerName, b.Port)
				}
			}
			if !slices.Equal(paths, c.paths) {
				t.Errorf("the broker received %v, want %v", paths, c.paths)
			}
			if got := c.mapped(w).Requests(); len(got) != len(c.paths) {
				t.Errorf("%s's fake saw %v, want only the broker's %d forwarded requests", c.host, got, len(c.paths))
			}
			if got := c.raw(w).Requests(); len(got) != len(tdFiveRequests)-len(c.paths) {
				t.Errorf("the unmapped source's fake saw %v, want its lists asked for directly", got)
			}
			if got := w.requests(); !slices.Equal(got, tdFiveRequests) {
				t.Errorf("the hosts saw\n %v\nwant\n %v", got, tdFiveRequests)
			}
			if n := w.h.Network(); n != 0 {
				t.Errorf("the canaries saw %d requests", n)
			}
		})
	}
}

// setupBrokerClosedAddr is a loopback host:port nothing listens on.
func setupBrokerClosedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// An invalid sources value, or an unknown key under sources, stops the update with INVALID_INPUT
// naming the key, before anything is sent to the broker or either source.
func TestSetupBroker_TheUpdateWithInvalidSourcesSettingsExits2BeforeSending(t *testing.T) { // mutation target
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	plain := egresstest.NewBroker(t, egresstest.BrokerOptions{Plain: true})
	cases := setupBrokerInvalid(b, threatdata.SpamhausHost)
	cases = append(cases, struct{ name, block, want string }{
		"an http broker under the file's relay",
		"egress:\n  socks5: " + setupBrokerClosedAddr(t) + "\nsources:\n  base_urls:\n    " + threatdata.SpamhausHost + ": " + plain.BaseURL("localhost") + "\n",
		"sources.base_urls",
	})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newThreatWorld(t)
			setupBrokerConfig(t, w, c.block)
			f := w.h.Failed(w.update("--json"), 2, true)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, c.want) {
				t.Errorf("error %+v: want INVALID_INPUT naming %s", f, c.want)
			}
			if got := w.requests(); len(got) != 0 {
				t.Errorf("the hosts saw %v", got)
			}
			w.h.Untouched()
		})
	}
	t.Cleanup(func() {
		setupBrokerNothing(t, b)
		setupBrokerNothing(t, plain)
	})
}

// Other problems in the file don't stop the update, which still sends the mapped source to its
// broker.
func TestSetupBroker_OtherProblemsInTheFileDontStopTheUpdate(t *testing.T) {
	t.Parallel()
	w := newThreatWorld(t)
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{Handler: setupBrokerForward(w.sh.URL)})
	setupBrokerConfig(t, w, "bogus: 1\nconcurrency: abc\nrate:\n  dns: fast\n"+setupBrokerSources(b, threatdata.SpamhausHost))
	if code := w.update("--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
	}
	if n := len(b.Requests()); n != 3 {
		t.Errorf("the broker received %d requests, want Spamhaus's three lists", n)
	}
	if got := w.requests(); !slices.Equal(got, tdFiveRequests) {
		t.Errorf("the hosts saw\n %v\nwant\n %v", got, tdFiveRequests)
	}
}

// A key written twice exactly under sources.base_urls stops the update as any file that can't be
// parsed does, before anything is sent.
func TestSetupBroker_TheUpdateReportsAKeyWrittenTwiceAsAParseError(t *testing.T) {
	t.Parallel()
	w := newThreatWorld(t)
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	setupBrokerConfig(t, w, setupBrokerSources(b, threatdata.SpamhausHost, threatdata.SpamhausHost))
	f := w.h.Failed(w.update("--json"), 2, true)
	if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "cannot be parsed as YAML") {
		t.Errorf("error %+v: want INVALID_INPUT saying the file cannot be parsed", f)
	}
	if got := w.requests(); len(got) != 0 {
		t.Errorf("the hosts saw %v", got)
	}
	setupBrokerNothing(t, b)
}

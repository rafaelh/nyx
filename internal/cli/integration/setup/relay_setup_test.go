package setup_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/relayfixture"
	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/egress/egresstest/threatfeed"
	"github.com/rafaelh/nyx/internal/setup/keycheck"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// The SOCKS5 relay as nyx setup sees it: key tests and the Threat data tab use the relay saved
// in the file, the github row doesn't run gh under one, and the relay setting is neither shown
// nor a reason not to save. Through the harness with scripted keys and the fake relay of
// relay_lookup_test.go.

// relayShodanKey is the shodan key the files hold.
const relayShodanKey = "sh0dan-KEY-relay-abcdefgh-WXYZ"

// keySource is a source host a key test reaches: it counts requests and accepts every key.
type keySource struct{ n atomic.Int32 }

func (s *keySource) count() int { return int(s.n.Load()) }

// relaySetupHarness is setupHarness, wide enough that a key test's whole reason fits on its row,
// with api.shodan.io served by the returned fake.
func relaySetupHarness(t *testing.T) (*clitest.Harness, *keySource) {
	t.Helper()
	h := clitest.SetupHarness(t)
	h.Width = 300
	src := &keySource{}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		src.n.Add(1)
		_, _ = rw.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	h.Egress.SourceBaseURLs = map[string]string{"api.shodan.io": srv.URL}
	return h, src
}

// toKeyRow is the keys that select source's row on the Keys tab.
func toKeyRow(source string) []string {
	return slices.Repeat([]string{clitest.KeyDown}, slices.Index(keycheck.Sources(), source))
}

// shodanFile is a config file holding the shodan key and, before it, egress (YAML lines under
// egress:, "" for none).
func shodanFile(t *testing.T, egress string) string {
	t.Helper()
	body := "keys:\n  shodan: " + relayShodanKey + "\n"
	if egress != "" {
		body = "egress:\n" + egress + body
	}
	return clitest.WriteFile(t, t.TempDir(), "nyx.yaml", body)
}

// pause waits for a key test or an update to end and its result to be drawn, when there is
// nothing to poll for.
func pause() { time.Sleep(400 * time.Millisecond) }

// A key test goes through the relay saved in the file: the relay is asked for the source's
// address, and nothing bypasses it.
func TestRelaySetup_AKeyTestGoesThroughTheRelay(t *testing.T) { // mutation target
	t.Parallel()
	h, src := relaySetupHarness(t)
	rig := relayfixture.New(t)
	rig.Behind(h, nil)
	path := shodanFile(t, "  socks5: "+rig.Addr+"\n")
	keys := append(toKeyRow("shodan"), "t", "q", "d")
	runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 2: settle(func() bool { return src.count() >= 1 })})
	if n := src.count(); n != 1 {
		t.Errorf("the source saw %d requests, want the one test", n)
	}
	if !strings.Contains(h.Stdout.String(), "accepted") {
		t.Errorf("the screen does not show the test's result:\n%q", h.Stdout.String())
	}
	if len(rig.Connects()) == 0 {
		t.Fatal("the relay saw no CONNECT")
	}
	rig.OnlyTo(rig.Sources["api.shodan.io"])
	rig.Silent(h)
}

// A key test with a relay that can't be used could not check, with a reason naming the relay, and
// changes no key record.
func TestRelaySetup_AnUnusableRelayCouldNotCheck(t *testing.T) { // mutation target
	t.Parallel()
	h, src := relaySetupHarness(t)
	rig := relayfixture.New(t)
	rig.Behind(h, nil)
	rig.SetHandshake(egresstest.HandshakeNoAcceptable)
	path := shodanFile(t, "  socks5: "+rig.Addr+"\n")
	before := clitest.ReadFileOrEmpty(t, path)
	keys := append(toKeyRow("shodan"), "t", clitest.KeyCtrlS, "q", "d")
	runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 3: settle(func() bool { return rig.Accepts() >= 1 })})
	out := h.Stdout.String()
	if !strings.Contains(out, "could not check") || !strings.Contains(out, rig.Addr) {
		t.Errorf("the screen does not say the test could not check, naming the relay %s:\n%q", rig.Addr, out)
	}
	if got := clitest.ReadFileOrEmpty(t, path); got != before {
		t.Errorf("the key record changed:\n%s\nwas:\n%s", got, before)
	}
	if n := src.count(); n != 0 {
		t.Errorf("the source saw %d requests", n)
	}
	rig.Silent(h)
}

// A key test whose relay rejects the credentials could not check, and neither the screen nor
// stderr holds the credentials.
func TestRelaySetup_ARejectedCredentialIsNotShown(t *testing.T) { // mutation target
	t.Parallel()
	h, src := relaySetupHarness(t)
	rig := relayfixture.New(t)
	rig.Behind(h, nil)
	rig.RequireAuth(relayfixture.RelayUser, "another-password")
	path := shodanFile(t, "  socks5: "+rig.Addr+"\n  socks5_username: "+relayfixture.RelayUser+"\n  socks5_password: "+relayfixture.RelayPass+"\n")
	keys := append(toKeyRow("shodan"), "t", "q", "d")
	runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 2: settle(func() bool { return len(rig.Sessions()) >= 1 && rig.Sessions()[0].Pass != "" })})
	if !strings.Contains(h.Stdout.String(), "could not check") {
		t.Errorf("the screen does not say the test could not check:\n%q", h.Stdout.String())
	}
	if n := src.count(); n != 0 {
		t.Errorf("the source saw %d requests", n)
	}
	relayfixture.NoCredential(t, h)
	rig.Silent(h)
}

// While the relay saved in the file is invalid, a key test sends nothing and says the relay
// setting is invalid.
func TestRelaySetup_AnInvalidSavedRelayCouldNotCheck(t *testing.T) {
	t.Parallel()
	h, src := relaySetupHarness(t)
	rig := relayfixture.New(t)
	rig.Behind(h, nil)
	path := shodanFile(t, "  socks5: socks5://"+rig.Addr+"\n")
	keys := append(toKeyRow("shodan"), "t", "q", "d")
	runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 2: pause})
	out := h.Stdout.String()
	if !strings.Contains(out, "could not check") || !strings.Contains(out, "relay setting") || !strings.Contains(out, "invalid") {
		t.Errorf("the screen does not say the test could not check because the relay setting is invalid:\n%q", out)
	}
	if n := src.count(); n != 0 {
		t.Errorf("the source saw %d requests", n)
	}
	if n := rig.Accepts(); n != 0 {
		t.Errorf("the relay was sent %d connections", n)
	}
	rig.Silent(h)
}

// A saved file that can no longer be parsed when a key test starts gives could not check, and
// nothing is sent.
func TestRelaySetup_AFileThatBecomesUnparseableCouldNotCheck(t *testing.T) {
	t.Parallel()
	h, src := relaySetupHarness(t)
	rig := relayfixture.New(t)
	rig.Behind(h, nil)
	path := shodanFile(t, "  socks5: "+rig.Addr+"\n")
	keys := append(toKeyRow("shodan"), "t", "q", "d")
	runSetupKeys(t, h, path, keys, map[int]func(){
		len(keys) - 3: func() { clitest.WriteFile(t, filepath.Dir(path), filepath.Base(path), "egress:\n  socks5: [\n") }, // before t
		len(keys) - 2: pause,
	})
	if !strings.Contains(h.Stdout.String(), "could not check") {
		t.Errorf("the screen does not say the test could not check:\n%q", h.Stdout.String())
	}
	if n := src.count(); n != 0 {
		t.Errorf("the source saw %d requests", n)
	}
	if n := rig.Accepts(); n != 0 {
		t.Errorf("the relay was sent %d connections", n)
	}
	rig.Silent(h)
}

// Setup opens a file whose relay value is invalid, doesn't show the value, and saves another
// edit, keeping the relay value as it was.
func TestRelaySetup_AnInvalidRelayIsNotShownAndDoesNotBlockSaving(t *testing.T) {
	t.Parallel()
	h, _ := relaySetupHarness(t)
	const value = "socks5://127.0.0.1:1080"
	path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "egress:\n  socks5: "+value+"\nconcurrency: 7\n")
	keys := append(clitest.TypedKey("shodan", relayShodanKey), clitest.KeyCtrlS, "q", "d")
	runSetupKeys(t, h, path, keys, nil)
	got := clitest.ReadFileOrEmpty(t, path)
	if !strings.Contains(got, relayShodanKey) {
		t.Errorf("the edit was not saved:\n%s", got)
	}
	if !strings.Contains(got, "socks5: "+value) {
		t.Errorf("the relay value was not kept:\n%s", got)
	}
	out := h.Stdout.String()
	if strings.Contains(out, value) {
		t.Errorf("the screen shows the relay value %q", value)
	}
	if strings.Contains(out, "Cannot save") {
		t.Errorf("the relay value blocked saving:\n%q", out)
	}
}

// Setup's error for a config file that won't parse never shows the relay's credentials.
func TestRelaySetup_AnUnparseableFileErrorShowsNoCredential(t *testing.T) { // mutation target
	t.Parallel()
	creds := "  socks5: 127.0.0.1:1080\n  socks5_username: " + relayfixture.RelayUser + "\n  socks5_password: " + relayfixture.RelayPass + "\n"
	for _, c := range []struct{ name, body string }{
		{"syntax error after the credentials", "egress:\n" + creds + "keys: [\n"},
		{"the password given twice", "egress:\n" + creds + "  socks5_password: " + relayfixture.RelayPass + "\n"},
		{"an unknown key beside a lone password", "bogus: 1\negress:\n  socks5_password: " + relayfixture.RelayPass + "\n"},
		{"an unknown key beside a password over 255 bytes", "bogus: 1\negress:\n" + strings.Replace(creds, relayfixture.RelayPass, relayfixture.RelayPass+strings.Repeat("x", 250), 1)},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.SetupHarness(t)
			path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", c.body)
			f := h.Failed(h.Setup([]string{"--config", path}), 2, false)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, path) {
				t.Errorf("error %+v: want INVALID_INPUT naming %s", f, path)
			}
			relayfixture.NoCredential(t, h)
		})
	}
}

// With a relay saved, the blank github row says gh isn't used because of the relay, and gh is not
// run, as setup opens or on t; nothing is sent.
func TestRelaySetup_TheGithubRowDoesNotRunGh(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		value func(rig *relayfixture.RelayRig) string
		want  []string
	}{
		{"relay set", func(rig *relayfixture.RelayRig) string { return rig.Addr }, []string{"gh not used: a SOCKS5 relay is set"}},
		{"relay setting invalid", func(rig *relayfixture.RelayRig) string { return "socks5://" + rig.Addr }, []string{"gh not used", "relay setting is invalid"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h, gh, f := ghSetupHarness(t, signedIn())
			h.Width = 200
			rig := relayfixture.New(t)
			rig.Behind(h, nil)
			path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "egress:\n  socks5: "+c.value(rig)+"\n")
			keys := append(toGithub(), "t", "q")
			runSetupKeys(t, h, path, keys, map[int]func(){len(keys) - 1: pause})
			if n := gh.Count(); n != 0 {
				t.Errorf("gh was run %d times, want never", n)
			}
			out := h.Stdout.String()
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("the screen does not say %q:\n%q", w, out)
				}
			}
			if reqs := f.log(); len(reqs) != 0 {
				t.Errorf("api.github.com saw %q", reqs)
			}
			if n := rig.Accepts(); n != 0 {
				t.Errorf("the relay was sent %d connections", n)
			}
			noGHToken(t, h)
			rig.Silent(h)
		})
	}
}

// u on the Threat data tab goes through the relay saved in the default file.
func TestRelaySetup_TheThreatTabUpdatesThroughTheRelay(t *testing.T) {
	t.Parallel()
	h, _ := relaySetupHarness(t)
	w := newThreatWorldOn(t, h)
	rig := relayfixture.New(t)
	rig.Behind(h, nil)
	h.Relay(rig.Addr)
	wait := func() {
		done := func() bool {
			return threatfixture.ReadState(t, w.dir(), threatdata.Spamhaus).LastChecked != nil &&
				threatfixture.ReadState(t, w.dir(), threatdata.Ipapi).LastChecked != nil
		}
		if !threatfeed.Poll(10*time.Second, done) {
			t.Errorf("u did not finish an update: the hosts saw %v, the relay %v", w.requests(), rig.Dests())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if code := threatTab(w, wait, "u"); code != 0 {
		t.Fatalf("exit %d\nstderr %q", code, h.Stderr.String())
	}
	relayedBoth(t, rig)
	rig.Silent(h)
}

// While the relay saved in the file is invalid, u on the Threat data tab sends nothing and the
// lists say the update failed because of the relay setting.
func TestRelaySetup_TheThreatTabWithAnInvalidRelayFails(t *testing.T) {
	t.Parallel()
	h, _ := relaySetupHarness(t)
	w := newThreatWorldOn(t, h)
	rig := relayfixture.New(t)
	rig.Behind(h, nil)
	h.Relay("socks5://" + rig.Addr)
	if code := threatTab(w, pause, "u"); code != 0 {
		t.Fatalf("exit %d\nstderr %q", code, h.Stderr.String())
	}
	out := h.Stdout.String()
	if !strings.Contains(out, "failed") || !strings.Contains(out, "relay setting") {
		t.Errorf("the tab does not say the update failed because of the relay setting:\n%q", out)
	}
	if got := w.requests(); len(got) != 0 {
		t.Errorf("the hosts saw %v", got)
	}
	if n := rig.Accepts(); n != 0 {
		t.Errorf("the relay was sent %d connections", n)
	}
	rig.Silent(h)
}

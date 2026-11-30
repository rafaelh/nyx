package cli_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/lookup/cve"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// The SOCKS5 relay as nyx cve and the threat-data update see it, through the harness with the
// fake relay of relay_lookup_test.go in front of the fake NVD and the fake threat-data hosts.

// cveRelayWorld is a harness with a fake NVD behind a fake relay that the default file names.
func cveRelayWorld(t *testing.T, ids ...string) (*harness, *nvdFake, *relayRig) {
	t.Helper()
	h := newHarness(t)
	nvd := newNVD(t, h)
	for _, id := range ids {
		nvd.entry(id)
	}
	rig := newRelayRig(t)
	rig.behind(h, nil)
	h.relay(rig.Addr)
	return h, nvd, rig
}

// idsOf are the "id" of each record in data.
func idsOf(data []json.RawMessage) []string {
	return lookupEnvelope{Data: data}.ids()
}

// ---- nyx cve ----

// nyx cve sends its NVD calls through the relay, to the source's address, and nothing else.
func TestRelayCVE_CallsGoThroughTheRelay(t *testing.T) { // mutation target
	t.Parallel()
	h, nvd, rig := cveRelayWorld(t, "CVE-2021-44228")
	if code := h.cveRun(true, "CVE-2021-44228"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if got := idsOf(h.loose().data()); !slices.Equal(got, []string{"CVE-2021-44228"}) {
		t.Errorf("records %v", got)
	}
	if got := nvd.requests(); !slices.Equal(got, []string{"CVE-2021-44228"}) {
		t.Errorf("the NVD saw %v", got)
	}
	if len(rig.Connects()) == 0 {
		t.Fatal("the relay saw no CONNECT")
	}
	rig.onlyTo(rig.sources[cve.Host])
	rig.silent(h)
}

// A relay value in the config file that isn't valid is an INVALID_INPUT, exit 2, before anything
// is sent.
func TestRelayCVE_AnInvalidRelayInTheFileExitsTwo(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, value, hint string }{
		{"hostname", "relay.example.com:1080", ""},
		{"scheme prefix", "socks5://127.0.0.1:1080", "drop"},
		{"port out of range", "127.0.0.1:65536", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			nvd := newNVD(t, h)
			nvd.entry("CVE-2021-44228")
			h.relay(c.value)
			f := h.failed(h.cveRun(true, "CVE-2021-44228"), 2, true)
			if f.code != "INVALID_INPUT" || !strings.Contains(f.msg, "egress.socks5") {
				t.Errorf("error %+v: want INVALID_INPUT naming egress.socks5", f)
			}
			if c.hint != "" && !strings.Contains(f.hint, c.hint) {
				t.Errorf("hint %q does not say to %s the prefix", f.hint, c.hint)
			}
			if got := nvd.requests(); len(got) != 0 {
				t.Errorf("the NVD saw %v", got)
			}
			h.untouched()
		})
	}
}

// --socks5 overrides the file's relay: the file's relay is sent nothing.
func TestRelayCVE_TheFlagOverridesTheFile(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	nvd := newNVD(t, h)
	nvd.entry("CVE-2021-44228")
	file, flag := newRelayRig(t), newRelayRig(t)
	flag.behind(h, nil)
	h.relay(file.Addr)
	if code := h.cveRun(true, "CVE-2021-44228", "--socks5", flag.Addr); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if n := file.Accepts(); n != 0 {
		t.Errorf("the file's relay was sent %d connections", n)
	}
	if len(flag.Connects()) == 0 {
		t.Error("the flag's relay saw no CONNECT")
	}
	if got := h.loose().relay(); got != quoted(flag.Addr) {
		t.Errorf("meta.relay = %s, want %s", got, quoted(flag.Addr))
	}
	flag.silent(h)
}

// When one ID's call fails at the relay (01, general failure) on every attempt, the other ID
// returns, the failing one is a transient NETWORK_ERROR naming the relay, never a not-found, and
// the call exits 7.
func TestRelayCVE_OneCallFailingAtTheRelayIsPartial(t *testing.T) { // mutation target
	t.Parallel()
	ids := []string{"CVE-2021-44228", "CVE-2023-4863"}
	h, nvd, rig := cveRelayWorld(t, ids...)
	nvd.srv.Config.SetKeepAlivesEnabled(false) // every call opens its own connection
	var n atomic.Int32
	rig.Decide(func(egresstest.Connect) (egresstest.Action, bool) {
		if n.Add(1) == 1 {
			return egresstest.Action{}, false // the first connection is carried
		}
		return egresstest.Action{Rep: egresstest.RepGeneralFailure}, true
	})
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
	e := errs[0]
	if e.Code != "NETWORK_ERROR" || !e.Transient || !strings.Contains(e.Error, rig.Addr) || !strings.Contains(fmt.Sprint(e.Input), failed) {
		t.Errorf("the error of %s is %+v, want a transient NETWORK_ERROR naming the relay %s", failed, e, rig.Addr)
	}
	rig.silent(h)
}

// A relay that can't be used fails the remaining IDs as transient NETWORK_ERRORs, with one
// warning naming the relay; the NVD is sent nothing.
func TestRelayCVE_AnUnusableRelayFailsTheIDsAsNetworkErrors(t *testing.T) { // mutation target
	t.Parallel()
	h, nvd, rig := cveRelayWorld(t, "CVE-2021-44228", "CVE-2023-4863")
	rig.SetHandshake(egresstest.HandshakeBadVersion)
	f := h.failed(h.cveRun(true, "CVE-2021-44228", "CVE-2023-4863"), clierr.ExitCode(clierr.NetworkError), true)
	if f.code != "NETWORK_ERROR" || !f.transient {
		t.Errorf("error %+v, want a transient NETWORK_ERROR", f)
	}
	if ws := h.messages("warning", rig.Addr); len(ws) != 1 {
		t.Errorf("warnings naming the relay: %q, want one", ws)
	}
	if got := nvd.requests(); len(got) != 0 {
		t.Errorf("the NVD saw %v", got)
	}
	rig.silent(h)
}

// A relay that rejects the credentials marks the remaining IDs AUTH_FAILED, which is not
// transient, and no output or event holds the credentials.
func TestRelayCVE_RejectedCredentialsAreAuthFailed(t *testing.T) { // mutation target
	t.Parallel()
	h, nvd, rig := cveRelayWorld(t, "CVE-2021-44228", "CVE-2023-4863")
	rig.RequireAuth(relayUser, "another-password")
	h.relay(rig.Addr, relayUser, relayPass)
	f := h.failed(h.cveRun(true, "CVE-2021-44228", "CVE-2023-4863", "--debug"), clierr.ExitCode(clierr.AuthFailed), true)
	if f.code != "AUTH_FAILED" || f.transient {
		t.Errorf("error %+v, want an AUTH_FAILED that is not transient", f)
	}
	if got := nvd.requests(); len(got) != 0 {
		t.Errorf("the NVD saw %v", got)
	}
	noCredential(t, h)
	rig.silent(h)
}

// nyx cve says once on stderr that it went through the relay, naming it, unless --quiet or
// --json is given; --json names it in meta.relay. No output holds the credentials.
func TestRelayCVE_TheRelayIsNamedOnce(t *testing.T) {
	t.Parallel()
	h, _, rig := cveRelayWorld(t, "CVE-2021-44228")
	rig.RequireAuth(relayUser, relayPass)
	h.relay(rig.Addr, relayUser, relayPass)
	if code := h.cveRun(false, "CVE-2021-44228"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	checkRelayNote(t, h, rig.Addr)
	noCredential(t, h)
	if code := h.cveRun(false, "CVE-2021-44228", "--quiet"); code != 0 {
		t.Fatalf("--quiet: exit %d: %s", code, h.stderr.String())
	}
	noRelayNote(t, h, "--quiet")
	if code := h.cveRun(true, "CVE-2021-44228"); code != 0 {
		t.Fatalf("--json: exit %d: %s", code, h.stderr.String())
	}
	noRelayNote(t, h, "--json")
	if got := h.loose().relay(); got != quoted(rig.Addr) {
		t.Errorf("meta.relay = %s, want %s", got, quoted(rig.Addr))
	}
	noCredential(t, h)
	rig.silent(h)
}

// Without a relay, meta.relay is null in the envelopes of nyx ip, nyx cve and the threat-data
// update, and no line mentions a relay.
func TestRelayLookups_MetaRelayIsNullWithoutARelay(t *testing.T) {
	t.Parallel()
	t.Run("ip", func(t *testing.T) {
		t.Parallel()
		w := newIPWorld(t)
		w.seed("8.8.4.4")
		if got := relayIP(w, false, "8.8.4.4").relay(); got != "null" {
			t.Errorf("meta.relay = %q, want null", got)
		}
		noRelayNote(t, w.h, "ip")
	})
	t.Run("cve", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		newNVD(t, h).entry("CVE-2021-44228")
		if code := h.cveRun(true, "CVE-2021-44228"); code != 0 {
			t.Fatalf("exit %d: %s", code, h.stderr.String())
		}
		if got := h.loose().relay(); got != "null" {
			t.Errorf("meta.relay = %q, want null", got)
		}
		noRelayNote(t, h, "cve")
	})
	t.Run("threat update", func(t *testing.T) {
		t.Parallel()
		w := newThreatWorld(t)
		if code := w.update("--json"); code != 0 {
			t.Fatalf("exit %d: %s", code, w.h.stderr.String())
		}
		if got := w.h.loose().relay(); got != "null" {
			t.Errorf("meta.relay = %q, want null", got)
		}
		noRelayNote(t, w.h, "threat update")
	})
}

// ---- the threat-data update ----

// threatRelayWorld is a threat world whose two hosts are behind a fake relay.
func threatRelayWorld(t *testing.T) (*threatWorld, *relayRig) {
	t.Helper()
	w := newThreatWorld(t)
	rig := newRelayRig(t)
	rig.behind(w.h, nil)
	return w, rig
}

// relayedBoth fails the test unless the relay carried calls to both threat-data hosts and nothing
// else.
func relayedBoth(t *testing.T, rig *relayRig) {
	t.Helper()
	sh, ip := rig.sources[threatdata.SpamhausHost], rig.sources[threatdata.IpapiHost]
	if d := rig.Dests(); !slices.Contains(d, sh) || !slices.Contains(d, ip) {
		t.Errorf("the relay was asked for %v, want both %s and %s", d, sh, ip)
	}
	rig.onlyTo(sh, ip)
}

// The update sends both sources' calls through the relay the default file names, and nothing
// else.
func TestRelayThreat_TheUpdateGoesThroughTheRelay(t *testing.T) { // mutation target
	t.Parallel()
	w, rig := threatRelayWorld(t)
	w.h.relay(rig.Addr)
	if code := w.update("--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, w.h.stderr.String())
	}
	if got := w.requests(); len(got) != len(tdFiveRequests) {
		t.Errorf("the hosts saw %v, want one request per list", got)
	}
	relayedBoth(t, rig)
	rig.silent(w.h)
}

// The update honours --config for the relay only: it goes through the relay that file names,
// and the threat data is written where it is without --config.
func TestRelayThreat_ConfigNamesTheRelayButNotTheDataDirectory(t *testing.T) {
	t.Parallel()
	w, rig := threatRelayWorld(t)
	dir := t.TempDir()
	path := writeFile(t, dir, "nyx.yaml", "egress:\n  socks5: "+rig.Addr+"\n")
	if code := w.update("--config", path, "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, w.h.stderr.String())
	}
	relayedBoth(t, rig)
	for _, f := range []string{tdSpamhausData, tdIpapiData} {
		if !tdExists(w.path(f)) {
			t.Errorf("%s was not written to %s", f, w.dir())
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("the --config file's directory holds %d entries, want only the file", len(entries))
	}
	rig.silent(w.h)
}

// An explicit --config file that is missing, unreadable or unparseable, or whose relay value is
// invalid, is exit 2 before anything is sent, with a relay or without one.
func TestRelayThreat_ConfigFileProblemsExitTwoBeforeSending(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range []struct {
		name string
		make func(t *testing.T, rig *relayRig) string
		want string // what the message names; "" for the path
	}{
		{"missing", func(t *testing.T, _ *relayRig) string { return filepath.Join(t.TempDir(), "nyx.yaml") }, ""},
		{"unreadable", func(t *testing.T, _ *relayRig) string {
			p := filepath.Join(t.TempDir(), "nyx.yaml")
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
			return p
		}, ""},
		{"unparseable", func(t *testing.T, _ *relayRig) string {
			return writeFile(t, t.TempDir(), "nyx.yaml", "keys: [\n")
		}, ""},
		{"invalid relay", func(t *testing.T, rig *relayRig) string {
			return writeFile(t, t.TempDir(), "nyx.yaml", "egress:\n  socks5: socks5://"+rig.Addr+"\n")
		}, "egress.socks5"},
	} {
		for _, defaultRelay := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s default relay=%v", c.name, defaultRelay), func(t *testing.T) {
				t.Parallel()
				w, rig := threatRelayWorld(t)
				if defaultRelay {
					w.h.relay(rig.Addr)
				}
				path := c.make(t, rig)
				f := w.h.failed(w.update("--config", path, "--json"), 2, true)
				want := c.want
				if want == "" {
					want = path
				}
				if f.code != "INVALID_INPUT" || !strings.Contains(f.msg, want) {
					t.Errorf("error %+v: want INVALID_INPUT naming %s", f, want)
				}
				if got := w.requests(); len(got) != 0 {
					t.Errorf("the hosts saw %v", got)
				}
				if n := rig.Accepts(); n != 0 {
					t.Errorf("the relay was sent %d connections", n)
				}
				rig.silent(w.h)
			})
		}
	}
}

// The update reads only the relay from the file: unknown keys and invalid values of other
// settings don't stop it, and it still goes through the relay.
func TestRelayThreat_OtherProblemsInTheFileDontStopIt(t *testing.T) {
	t.Parallel()
	w, rig := threatRelayWorld(t)
	writeFile(t, filepath.Dir(w.h.configFile()), "config.yaml",
		"bogus: 1\nconcurrency: abc\nrate:\n  dns: fast\negress:\n  socks5: "+rig.Addr+"\n")
	if code := w.update("--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, w.h.stderr.String())
	}
	relayedBoth(t, rig)
	rig.silent(w.h)
}

// A default file that can't be parsed is exit 2 before anything is sent, as an explicit one is.
func TestRelayThreat_AnUnparseableDefaultFileExitsTwo(t *testing.T) {
	t.Parallel()
	w := newThreatWorld(t)
	path := w.h.configFile()
	writeFile(t, filepath.Dir(path), filepath.Base(path), "keys: [\n")
	f := w.h.failed(w.update("--json"), 2, true)
	if f.code != "INVALID_INPUT" || !strings.Contains(f.msg, path) {
		t.Errorf("error %+v: want INVALID_INPUT naming %s", f, path)
	}
	if got := w.requests(); len(got) != 0 {
		t.Errorf("the hosts saw %v", got)
	}
	w.h.untouched()
}

// With no file at the default path, the update runs as it does today.
func TestRelayThreat_NoDefaultFileRunsAsToday(t *testing.T) {
	t.Parallel()
	w := newThreatWorld(t)
	if err := os.Remove(w.h.configFile()); err != nil {
		t.Fatal(err)
	}
	if code := w.update("--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, w.h.stderr.String())
	}
	if got := w.requests(); len(got) != len(tdFiveRequests) {
		t.Errorf("the hosts saw %v, want one request per list", got)
	}
}

// A relay that rejects the credentials fails the update with AUTH_FAILED's exit code, and no
// output or event holds the credentials.
func TestRelayThreat_RejectedCredentialsAreAuthFailed(t *testing.T) { // mutation target
	t.Parallel()
	for _, jsonMode := range modes {
		t.Run(fmt.Sprintf("json=%v", jsonMode), func(t *testing.T) {
			t.Parallel()
			w, rig := threatRelayWorld(t)
			rig.RequireAuth(relayUser, "another-password")
			w.h.relay(rig.Addr, relayUser, relayPass)
			code := w.update(jsonArgs(jsonMode)...)
			if want := clierr.ExitCode(clierr.AuthFailed); code != want {
				t.Fatalf("exit %d, want %d\nstdout %q\nstderr %q", code, want, w.h.stdout.String(), w.h.stderr.String())
			}
			if jsonMode {
				if f := w.h.theError(true); f.code != "AUTH_FAILED" || f.transient {
					t.Errorf("error %+v, want an AUTH_FAILED that is not transient", f)
				}
			} else if !slices.ContainsFunc(strings.Split(w.h.stderr.String(), "\n"), func(l string) bool {
				return strings.HasPrefix(l, "error: ") && strings.HasSuffix(l, " (AUTH_FAILED)")
			}) {
				t.Errorf("stderr has no AUTH_FAILED error:\n%s", w.h.stderr.String())
			}
			if got := w.requests(); len(got) != 0 {
				t.Errorf("the hosts saw %v", got)
			}
			noCredential(t, w.h)
			rig.silent(w.h)
		})
	}
}

// The update says once on stderr that it went through the relay, naming it, unless --quiet or
// --json is given; --json names it in meta.relay. No output holds the credentials.
func TestRelayThreat_TheRelayIsNamedOnce(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		args []string
	}{{"human", nil}, {"quiet", []string{"--quiet"}}, {"json", []string{"--json"}}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w, rig := threatRelayWorld(t)
			rig.RequireAuth(relayUser, relayPass)
			w.h.relay(rig.Addr, relayUser, relayPass)
			if code := w.update(c.args...); code != 0 {
				t.Fatalf("exit %d: %s", code, w.h.stderr.String())
			}
			switch c.name {
			case "human":
				checkRelayNote(t, w.h, rig.Addr)
			case "json":
				noRelayNote(t, w.h, c.name)
				if got := w.h.loose().relay(); got != quoted(rig.Addr) {
					t.Errorf("meta.relay = %s, want %s", got, quoted(rig.Addr))
				}
			default:
				noRelayNote(t, w.h, c.name)
			}
			noCredential(t, w.h)
			rig.silent(w.h)
		})
	}
}

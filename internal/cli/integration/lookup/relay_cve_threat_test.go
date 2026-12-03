package lookup_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/relayfixture"
	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/lookup/cve"
)

// The SOCKS5 relay as nyx cve and the threat-data update see it, through the harness with the
// fake relay of relay_lookup_test.go in front of the fake NVD and the fake threat-data hosts.

// cveRelayWorld is a harness with a fake NVD behind a fake relay that the default file names.
func cveRelayWorld(t *testing.T, ids ...string) (*clitest.Harness, *nvdFake, *relayfixture.RelayRig) {
	t.Helper()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	for _, id := range ids {
		nvd.entry(id)
	}
	rig := relayfixture.New(t)
	rig.Behind(h, nil)
	h.Relay(rig.Addr)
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
	if code := cveRun(h, true, "CVE-2021-44228"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if got := idsOf(relayfixture.Loose(h).Data()); !slices.Equal(got, []string{"CVE-2021-44228"}) {
		t.Errorf("records %v", got)
	}
	if got := nvd.requests(); !slices.Equal(got, []string{"CVE-2021-44228"}) {
		t.Errorf("the NVD saw %v", got)
	}
	if len(rig.Connects()) == 0 {
		t.Fatal("the relay saw no CONNECT")
	}
	rig.OnlyTo(rig.Sources[cve.Host])
	rig.Silent(h)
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
			h := clitest.New(t)
			nvd := newNVD(t, h)
			nvd.entry("CVE-2021-44228")
			h.Relay(c.value)
			f := h.Failed(cveRun(h, true, "CVE-2021-44228"), 2, true)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "egress.socks5") {
				t.Errorf("error %+v: want INVALID_INPUT naming egress.socks5", f)
			}
			if c.hint != "" && !strings.Contains(f.Hint, c.hint) {
				t.Errorf("hint %q does not say to %s the prefix", f.Hint, c.hint)
			}
			if got := nvd.requests(); len(got) != 0 {
				t.Errorf("the NVD saw %v", got)
			}
			h.Untouched()
		})
	}
}

// --socks5 overrides the file's relay: the file's relay is sent nothing.
func TestRelayCVE_TheFlagOverridesTheFile(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	nvd.entry("CVE-2021-44228")
	file, flag := relayfixture.New(t), relayfixture.New(t)
	flag.Behind(h, nil)
	h.Relay(file.Addr)
	if code := cveRun(h, true, "CVE-2021-44228", "--socks5", flag.Addr); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if n := file.Accepts(); n != 0 {
		t.Errorf("the file's relay was sent %d connections", n)
	}
	if len(flag.Connects()) == 0 {
		t.Error("the flag's relay saw no CONNECT")
	}
	if got := relayfixture.Loose(h).Relay(); got != relayfixture.Quoted(flag.Addr) {
		t.Errorf("meta.relay = %s, want %s", got, relayfixture.Quoted(flag.Addr))
	}
	flag.Silent(h)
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
	e := errs[0]
	if e.Code != "NETWORK_ERROR" || !e.Transient || !strings.Contains(e.Error, rig.Addr) || !strings.Contains(fmt.Sprint(e.Input), failed) {
		t.Errorf("the error of %s is %+v, want a transient NETWORK_ERROR naming the relay %s", failed, e, rig.Addr)
	}
	rig.Silent(h)
}

// A relay that can't be used fails the remaining IDs as transient NETWORK_ERRORs, with one
// warning naming the relay; the NVD is sent nothing.
func TestRelayCVE_AnUnusableRelayFailsTheIDsAsNetworkErrors(t *testing.T) { // mutation target
	t.Parallel()
	h, nvd, rig := cveRelayWorld(t, "CVE-2021-44228", "CVE-2023-4863")
	rig.SetHandshake(egresstest.HandshakeBadVersion)
	f := h.Failed(cveRun(h, true, "CVE-2021-44228", "CVE-2023-4863"), clierr.ExitCode(clierr.NetworkError), true)
	if f.Code != "NETWORK_ERROR" || !f.Transient {
		t.Errorf("error %+v, want a transient NETWORK_ERROR", f)
	}
	if ws := h.Messages("warning", rig.Addr); len(ws) != 1 {
		t.Errorf("warnings naming the relay: %q, want one", ws)
	}
	if got := nvd.requests(); len(got) != 0 {
		t.Errorf("the NVD saw %v", got)
	}
	rig.Silent(h)
}

// A relay that rejects the credentials marks the remaining IDs AUTH_FAILED, which is not
// transient, and no output or event holds the credentials.
func TestRelayCVE_RejectedCredentialsAreAuthFailed(t *testing.T) { // mutation target
	t.Parallel()
	h, nvd, rig := cveRelayWorld(t, "CVE-2021-44228", "CVE-2023-4863")
	rig.RequireAuth(relayfixture.RelayUser, "another-password")
	h.Relay(rig.Addr, relayfixture.RelayUser, relayfixture.RelayPass)
	f := h.Failed(cveRun(h, true, "CVE-2021-44228", "CVE-2023-4863", "--debug"), clierr.ExitCode(clierr.AuthFailed), true)
	if f.Code != "AUTH_FAILED" || f.Transient {
		t.Errorf("error %+v, want an AUTH_FAILED that is not transient", f)
	}
	if got := nvd.requests(); len(got) != 0 {
		t.Errorf("the NVD saw %v", got)
	}
	relayfixture.NoCredential(t, h)
	rig.Silent(h)
}

// nyx cve says once on stderr that it went through the relay, naming it, unless --quiet or
// --json is given; --json names it in meta.relay. No output holds the credentials.
func TestRelayCVE_TheRelayIsNamedOnce(t *testing.T) {
	t.Parallel()
	h, _, rig := cveRelayWorld(t, "CVE-2021-44228")
	rig.RequireAuth(relayfixture.RelayUser, relayfixture.RelayPass)
	h.Relay(rig.Addr, relayfixture.RelayUser, relayfixture.RelayPass)
	if code := cveRun(h, false, "CVE-2021-44228"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	relayfixture.CheckRelayNote(t, h, rig.Addr)
	relayfixture.NoCredential(t, h)
	if code := cveRun(h, false, "CVE-2021-44228", "--quiet"); code != 0 {
		t.Fatalf("--quiet: exit %d: %s", code, h.Stderr.String())
	}
	relayfixture.NoRelayNote(t, h, "--quiet")
	if code := cveRun(h, true, "CVE-2021-44228"); code != 0 {
		t.Fatalf("--json: exit %d: %s", code, h.Stderr.String())
	}
	relayfixture.NoRelayNote(t, h, "--json")
	if got := relayfixture.Loose(h).Relay(); got != relayfixture.Quoted(rig.Addr) {
		t.Errorf("meta.relay = %s, want %s", got, relayfixture.Quoted(rig.Addr))
	}
	relayfixture.NoCredential(t, h)
	rig.Silent(h)
}

// Without a relay, meta.relay is null in the envelopes of nyx ip, nyx cve and the threat-data
// update, and no line mentions a relay.
func TestRelayLookups_MetaRelayIsNullWithoutARelay(t *testing.T) {
	t.Parallel()
	t.Run("ip", func(t *testing.T) {
		t.Parallel()
		w := newIPWorld(t)
		w.seed("8.8.4.4")
		if got := relayIP(w, false, "8.8.4.4").Relay(); got != "null" {
			t.Errorf("meta.relay = %q, want null", got)
		}
		relayfixture.NoRelayNote(t, w.h, "ip")
	})
	t.Run("cve", func(t *testing.T) {
		t.Parallel()
		h := clitest.New(t)
		newNVD(t, h).entry("CVE-2021-44228")
		if code := cveRun(h, true, "CVE-2021-44228"); code != 0 {
			t.Fatalf("exit %d: %s", code, h.Stderr.String())
		}
		if got := relayfixture.Loose(h).Relay(); got != "null" {
			t.Errorf("meta.relay = %q, want null", got)
		}
		relayfixture.NoRelayNote(t, h, "cve")
	})
}

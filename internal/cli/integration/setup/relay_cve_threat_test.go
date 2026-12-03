package setup_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/relayfixture"
	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/threatdata"
)

func TestRelayLookups_MetaRelayIsNullWithoutARelay(t *testing.T) {
	t.Parallel()
	t.Run("threat update", func(t *testing.T) {
		t.Parallel()
		w := newThreatWorld(t)
		if code := w.update("--json"); code != 0 {
			t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
		}
		if got := relayfixture.Loose(w.h).Relay(); got != "null" {
			t.Errorf("meta.relay = %q, want null", got)
		}
		relayfixture.NoRelayNote(t, w.h, "threat update")
	})
}

// ---- the threat-data update ----

// threatRelayWorld is a threat world whose two hosts are behind a fake relay.
func threatRelayWorld(t *testing.T) (*threatWorld, *relayfixture.RelayRig) {
	t.Helper()
	w := newThreatWorld(t)
	rig := relayfixture.New(t)
	rig.Behind(w.h, nil)
	return w, rig
}

// relayedBoth fails the test unless the relay carried calls to both threat-data hosts and nothing
// else.
func relayedBoth(t *testing.T, rig *relayfixture.RelayRig) {
	t.Helper()
	sh, ip := rig.Sources[threatdata.SpamhausHost], rig.Sources[threatdata.IpapiHost]
	if d := rig.Dests(); !slices.Contains(d, sh) || !slices.Contains(d, ip) {
		t.Errorf("the relay was asked for %v, want both %s and %s", d, sh, ip)
	}
	rig.OnlyTo(sh, ip)
}

// The update sends both sources' calls through the relay the default file names, and nothing
// else.
func TestRelayThreat_TheUpdateGoesThroughTheRelay(t *testing.T) { // mutation target
	t.Parallel()
	w, rig := threatRelayWorld(t)
	w.h.Relay(rig.Addr)
	if code := w.update("--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
	}
	if got := w.requests(); len(got) != len(tdFiveRequests) {
		t.Errorf("the hosts saw %v, want one request per list", got)
	}
	relayedBoth(t, rig)
	rig.Silent(w.h)
}

// The update honours --config for the relay only: it goes through the relay that file names,
// and the threat data is written where it is without --config.
func TestRelayThreat_ConfigNamesTheRelayButNotTheDataDirectory(t *testing.T) {
	t.Parallel()
	w, rig := threatRelayWorld(t)
	dir := t.TempDir()
	path := clitest.WriteFile(t, dir, "nyx.yaml", "egress:\n  socks5: "+rig.Addr+"\n")
	if code := w.update("--config", path, "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
	}
	relayedBoth(t, rig)
	for _, f := range []string{threatfixture.SpamhausData, threatfixture.IpapiData} {
		if !tdExists(w.path(f)) {
			t.Errorf("%s was not written to %s", f, w.dir())
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("the --config file's directory holds %d entries, want only the file", len(entries))
	}
	rig.Silent(w.h)
}

// An explicit --config file that is missing, unreadable or unparseable, or whose relay value is
// invalid, is exit 2 before anything is sent, with a relay or without one.
func TestRelayThreat_ConfigFileProblemsExitTwoBeforeSending(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range []struct {
		name string
		make func(t *testing.T, rig *relayfixture.RelayRig) string
		want string // what the message names; "" for the path
	}{
		{"missing", func(t *testing.T, _ *relayfixture.RelayRig) string { return filepath.Join(t.TempDir(), "nyx.yaml") }, ""},
		{"unreadable", func(t *testing.T, _ *relayfixture.RelayRig) string {
			p := filepath.Join(t.TempDir(), "nyx.yaml")
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
			return p
		}, ""},
		{"unparseable", func(t *testing.T, _ *relayfixture.RelayRig) string {
			return clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "keys: [\n")
		}, ""},
		{"invalid relay", func(t *testing.T, rig *relayfixture.RelayRig) string {
			return clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "egress:\n  socks5: socks5://"+rig.Addr+"\n")
		}, "egress.socks5"},
	} {
		for _, defaultRelay := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s default relay=%v", c.name, defaultRelay), func(t *testing.T) {
				t.Parallel()
				w, rig := threatRelayWorld(t)
				if defaultRelay {
					w.h.Relay(rig.Addr)
				}
				path := c.make(t, rig)
				f := w.h.Failed(w.update("--config", path, "--json"), 2, true)
				want := c.want
				if want == "" {
					want = path
				}
				if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, want) {
					t.Errorf("error %+v: want INVALID_INPUT naming %s", f, want)
				}
				if got := w.requests(); len(got) != 0 {
					t.Errorf("the hosts saw %v", got)
				}
				if n := rig.Accepts(); n != 0 {
					t.Errorf("the relay was sent %d connections", n)
				}
				rig.Silent(w.h)
			})
		}
	}
}

// The update reads only the relay from the file: unknown keys and invalid values of other
// settings don't stop it, and it still goes through the relay.
func TestRelayThreat_OtherProblemsInTheFileDontStopIt(t *testing.T) {
	t.Parallel()
	w, rig := threatRelayWorld(t)
	clitest.WriteFile(t, filepath.Dir(w.h.ConfigPath()), "config.yaml",
		"bogus: 1\nconcurrency: abc\nrate:\n  dns: fast\negress:\n  socks5: "+rig.Addr+"\n")
	if code := w.update("--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
	}
	relayedBoth(t, rig)
	rig.Silent(w.h)
}

// A default file that can't be parsed is exit 2 before anything is sent, as an explicit one is.
func TestRelayThreat_AnUnparseableDefaultFileExitsTwo(t *testing.T) {
	t.Parallel()
	w := newThreatWorld(t)
	path := w.h.ConfigPath()
	clitest.WriteFile(t, filepath.Dir(path), filepath.Base(path), "keys: [\n")
	f := w.h.Failed(w.update("--json"), 2, true)
	if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, path) {
		t.Errorf("error %+v: want INVALID_INPUT naming %s", f, path)
	}
	if got := w.requests(); len(got) != 0 {
		t.Errorf("the hosts saw %v", got)
	}
	w.h.Untouched()
}

// With no file at the default path, the update runs as it does today.
func TestRelayThreat_NoDefaultFileRunsAsToday(t *testing.T) {
	t.Parallel()
	w := newThreatWorld(t)
	if err := os.Remove(w.h.ConfigPath()); err != nil {
		t.Fatal(err)
	}
	if code := w.update("--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
	}
	if got := w.requests(); len(got) != len(tdFiveRequests) {
		t.Errorf("the hosts saw %v, want one request per list", got)
	}
}

// A relay that rejects the credentials fails the update with AUTH_FAILED's exit code, and no
// output or event holds the credentials.
func TestRelayThreat_RejectedCredentialsAreAuthFailed(t *testing.T) { // mutation target
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		t.Run(fmt.Sprintf("json=%v", jsonMode), func(t *testing.T) {
			t.Parallel()
			w, rig := threatRelayWorld(t)
			rig.RequireAuth(relayfixture.RelayUser, "another-password")
			w.h.Relay(rig.Addr, relayfixture.RelayUser, relayfixture.RelayPass)
			code := w.update(clitest.JSONArgs(jsonMode)...)
			if want := clierr.ExitCode(clierr.AuthFailed); code != want {
				t.Fatalf("exit %d, want %d\nstdout %q\nstderr %q", code, want, w.h.Stdout.String(), w.h.Stderr.String())
			}
			if jsonMode {
				if f := w.h.TheError(true); f.Code != "AUTH_FAILED" || f.Transient {
					t.Errorf("error %+v, want an AUTH_FAILED that is not transient", f)
				}
			} else if !slices.ContainsFunc(strings.Split(w.h.Stderr.String(), "\n"), func(l string) bool {
				return strings.HasPrefix(l, "error: ") && strings.HasSuffix(l, " (AUTH_FAILED)")
			}) {
				t.Errorf("stderr has no AUTH_FAILED error:\n%s", w.h.Stderr.String())
			}
			if got := w.requests(); len(got) != 0 {
				t.Errorf("the hosts saw %v", got)
			}
			relayfixture.NoCredential(t, w.h)
			rig.Silent(w.h)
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
			rig.RequireAuth(relayfixture.RelayUser, relayfixture.RelayPass)
			w.h.Relay(rig.Addr, relayfixture.RelayUser, relayfixture.RelayPass)
			if code := w.update(c.args...); code != 0 {
				t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
			}
			switch c.name {
			case "human":
				relayfixture.CheckRelayNote(t, w.h, rig.Addr)
			case "json":
				relayfixture.NoRelayNote(t, w.h, c.name)
				if got := relayfixture.Loose(w.h).Relay(); got != relayfixture.Quoted(rig.Addr) {
					t.Errorf("meta.relay = %s, want %s", got, relayfixture.Quoted(rig.Addr))
				}
			default:
				relayfixture.NoRelayNote(t, w.h, c.name)
			}
			relayfixture.NoCredential(t, w.h)
			rig.Silent(w.h)
		})
	}
}

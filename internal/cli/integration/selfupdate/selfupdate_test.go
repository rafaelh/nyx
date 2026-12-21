package selfupdate_test

import (
	"cmp"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/relayfixture"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/selfupdate"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// nyx updates itself as nyx setup and nyx view open: through the harness with scripted keys, the
// release world of world_test.go, and the screen read back as a terminal shows it.

// keyPgDown is the page-down key's sequence.
const keyPgDown = "\x1b[6~"

// capture is a hook that runs wait, then keeps the frame in *into.
func (s *session) capture(into *[]string, wait func()) func() {
	return func() {
		wait()
		*into = s.frame()
	}
}

// responds is a hook that waits for the tab row to differ from the one *before holds, as it
// does once a tab change is drawn.
func (s *session) responds(before *[]string) func() {
	return s.until("a tab change", func(f []string) bool { return *before != nil && tabRow(f) != tabRow(*before) })
}

// Opening nyx setup or nyx view on an older release installs the newer one's build in place of
// the executable and asks for a restart on the rule row; the build is downloaded once, and no
// temporary file is left.
func TestSelfUpdate_EachScreenInstallsTheNewerRelease(t *testing.T) {
	t.Parallel()
	for _, scr := range screens {
		t.Run(scr, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, latest())
			args, ready := open(t, scr)
			s := newSession(t, f.h)
			if code := s.run(args, step{s.ruleShows(ready, installedLine(newTag)), "q"}); code != 0 {
				t.Fatalf("exit %d, stderr %q", code, f.h.Stderr.String())
			}
			holds(t, f.exe, newBuild, "the new build")
			noTemporary(t, f.exe)
			if n := f.w.lookups(); n != 1 {
				t.Errorf("the latest release was looked up %d times, want once", n)
			}
			if n := f.w.downloads(asset); n != 1 {
				t.Errorf("%s was downloaded %d times, want once; the fakes saw %q", asset, n, f.w.requests())
			}
		})
	}
}

// However often the user switches between nyx setup and nyx view, nyx looks for a release once,
// and the line shows on both screens, including the one opened after the result arrived.
func TestSelfUpdate_SwitchingScreensChecksOnce(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name             string
		args             func(t *testing.T) []string
		first, other     string // the text each screen shows once drawn
		toOther, toFirst string
	}{
		{"setup first", func(*testing.T) []string { return []string{"setup"} }, setupReady, cwdHost, "V", "S"},
		{"view first", func(t *testing.T) []string { return []string{"view", resultsDir(t)} }, viewHost, setupReady, "S", "V"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, latest())
			s := newSession(t, f.h)
			line := installedLine(newTag)
			code := s.run(c.args(t),
				step{s.ruleShows(c.first, line), c.toOther},
				step{s.ruleShows(c.other, line), c.toFirst},
				step{s.ruleShows(c.first, line), c.toOther},
				step{s.ruleShows(c.other, line), c.toFirst},
				step{s.ruleShows(c.first, line), "q"})
			if code != 0 {
				t.Fatalf("exit %d, stderr %q", code, f.h.Stderr.String())
			}
			if n := f.w.lookups(); n != 1 {
				t.Errorf("the latest release was looked up %d times, want once; the fakes saw %q", n, f.w.requests())
			}
			if n, m := f.w.downloads("SHA256SUMS"), f.w.downloads(asset); n != 1 || m != 1 {
				t.Errorf("SHA256SUMS was downloaded %d times and %s %d, want each once", n, asset, m)
			}
			holds(t, f.exe, newBuild, "the new build")
		})
	}
}

// With a SOCKS5 relay set, the lookup and every download go through it, and nothing goes direct.
func TestSelfUpdate_GoesThroughTheRelay(t *testing.T) {
	t.Parallel()
	for _, scr := range screens {
		t.Run(scr, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, latest())
			rig := relayfixture.New(t)
			rig.Behind(f.h, nil)
			f.h.Relay(rig.Addr)
			args, ready := open(t, scr)
			s := newSession(t, f.h)
			if code := s.run(args, step{s.ruleShows(ready, installedLine(newTag)), "q"}); code != 0 {
				t.Fatalf("exit %d, stderr %q", code, f.h.Stderr.String())
			}
			holds(t, f.exe, newBuild, "the new build")
			if n := f.w.lookups(); n != 1 {
				t.Errorf("the latest release was looked up %d times, want once", n)
			}
			if len(rig.Connects()) == 0 {
				t.Fatal("the relay saw no CONNECT")
			}
			var hosts []string
			for _, host := range releaseHosts {
				hosts = append(hosts, rig.Sources[host])
			}
			rig.OnlyTo(hosts...)
			rig.Silent(f.h)
		})
	}
}

// failures are the releases that can't be installed, each with what makes it so and the reason
// the line gives.
func failures() []struct {
	name    string
	rel     func() release
	prepare func(t *testing.T, exe string) // nil for none
	reason  func(t *testing.T, exe string) string
} {
	return []struct {
		name    string
		rel     func() release
		prepare func(t *testing.T, exe string)
		reason  func(t *testing.T, exe string) string
	}{
		{"an unwritable directory", latest, func(t *testing.T, exe string) {
			t.Helper()
			if os.Geteuid() == 0 {
				t.Skip("root can write to any directory")
			}
			dir := filepath.Dir(exe)
			if err := os.Chmod(dir, 0o555); err != nil { //nolint:gosec // a directory nobody may write to
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // so that the test's cleanup can remove it
		}, func(t *testing.T, exe string) string {
			t.Helper()
			dir, err := filepath.EvalSymlinks(filepath.Dir(exe))
			if err != nil {
				t.Fatal(err)
			}
			return "no write access to " + dir
		}},
		{"no build for this platform", func() release {
			other := "nyx-darwin-arm64"
			if asset == other {
				other = "nyx-linux-amd64"
			}
			return release{Tag: newTag, Builds: map[string][]byte{other: newBuild}}
		}, nil, func(*testing.T, string) string { return "no build for " + platform }},
		{"a checksum mismatch", func() release {
			rel := latest()
			rel.Sums = sumLine([]byte("another build altogether\n"), asset)
			return rel
		}, nil, func(*testing.T, string) string { return "its checksum doesn't match SHA256SUMS" }},
	}
}

// A newer release that can't be installed gives one caution line naming the version, the reason
// and the release's page; the executable is unchanged and the screen still responds to keys.
func TestSelfUpdate_AReleaseThatCantBeInstalledSaysWhy(t *testing.T) {
	t.Parallel()
	for _, c := range failures() {
		for _, scr := range screens {
			t.Run(c.name+" on "+scr, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, c.rel())
				if c.prepare != nil {
					c.prepare(t, f.exe)
				}
				line := cannotLine(newTag, c.reason(t, f.exe))
				args, ready := open(t, scr)
				s := newSession(t, f.h)
				var shown []string
				code := s.run(args,
					step{s.capture(&shown, s.ruleShows(ready, line)), clitest.KeyTab},
					step{s.responds(&shown), "q"})
				if code != 0 {
					t.Fatalf("exit %d, stderr %q", code, f.h.Stderr.String())
				}
				holds(t, f.exe, []byte(oldBuild), "the old build")
				if n := f.w.lookups(); n != 1 {
					t.Errorf("the latest release was looked up %d times, want once", n)
				}
				if shown != nil && strings.Count(strings.Join(shown, "\n"), "can't be installed") != 1 {
					t.Errorf("the screen does not show the line once:\n%s", strings.Join(shown, "\n"))
				}
			})
		}
	}
}

// A relay password set in the config file never reaches the screen, even when the update fails.
func TestSelfUpdate_ARelayPasswordNeverShows(t *testing.T) {
	t.Parallel()
	rel := latest()
	rel.Sums = sumLine([]byte("another build altogether\n"), asset)
	f := newFixture(t, rel)
	rig := relayfixture.New(t)
	rig.Behind(f.h, nil)
	rig.RequireAuth(relayfixture.RelayUser, relayfixture.RelayPass)
	f.h.Relay(rig.Addr, relayfixture.RelayUser, relayfixture.RelayPass)
	s := newSession(t, f.h)
	var shown []string
	line := cannotLine(newTag, "its checksum doesn't match SHA256SUMS")
	if code := s.run([]string{"setup"}, step{s.capture(&shown, s.ruleShows(setupReady, line)), "q"}); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, f.h.Stderr.String())
	}
	if text := strings.Join(shown, "\n"); strings.Contains(text, relayfixture.RelayPass) {
		t.Errorf("the frame holds the relay password:\n%s", text)
	}
	relayfixture.NoCredential(t, f.h)
	if n := f.w.lookups(); n != 1 {
		t.Errorf("the latest release was looked up %d times, want once", n)
	}
	rig.Silent(f.h)
}

// A failed check shows nothing: after an API answer of 500, or a refused connection, the frame is
// identical to one where the latest release is the running version.
func TestSelfUpdate_AFailedCheckShowsNothing(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		fail  func(t *testing.T, f *fixture)
		asked bool // whether the API fake sees the failed check
	}{
		{"an API answer of 500", func(_ *testing.T, f *fixture) {
			f.w.publish(release{Tag: newTag, Status: http.StatusInternalServerError})
		}, true},
		{"a refused connection", func(_ *testing.T, f *fixture) {
			srv := httptest.NewServer(http.NotFoundHandler())
			srv.Close() // nothing listens on its address now
			f.h.Egress.SourceBaseURLs[selfupdate.APIHost] = srv.URL
		}, false},
	} {
		for _, scr := range screens {
			t.Run(c.name+" on "+scr, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, release{Tag: running, Builds: map[string][]byte{asset: newBuild}})
				args, ready := open(t, scr)
				base := newSession(t, f.h)
				var want []string
				looked := func() bool { return f.w.lookups() >= 1 }
				if code := base.run(args, step{base.capture(&want, base.after("the first run's lookup", looked)), "q"}); code != 0 {
					t.Fatalf("exit %d, stderr %q", code, f.h.Stderr.String())
				}
				c.fail(t, f)
				s := newSession(t, f.h)
				var got []string
				wait := s.quiet(ready)
				if c.asked {
					wait = s.after("the second run's lookup", func() bool { return f.w.lookups() >= 2 })
				}
				if code := s.run(args, step{s.capture(&got, wait), "q"}); code != 0 {
					t.Fatalf("exit %d, stderr %q", code, f.h.Stderr.String())
				}
				if want == nil || got == nil {
					t.Fatal("a frame was not captured")
				}
				noBanner(t, got, "after "+c.name)
				if !slices.Equal(got, want) {
					t.Errorf("the frame differs from one with no update:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
				}
				holds(t, f.exe, []byte(oldBuild), "the old build")
			})
		}
	}
}

// gated runs screen with h as set up and checks that it opens, sends nothing to the release
// hosts and draws no line about a release.
func gated(t *testing.T, f *fixture, args []string, ready string) {
	t.Helper()
	s := newSession(t, f.h)
	var got []string
	if code := s.run(args, step{s.capture(&got, s.quiet(ready)), "q"}); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, f.h.Stderr.String())
	}
	if got == nil {
		t.Fatal("no frame was captured")
	}
	noBanner(t, got, "a gated run")
	f.w.nothing(t)
	holds(t, f.exe, []byte(oldBuild), "the old build")
}

// A build whose version isn't exactly vMAJOR.MINOR.PATCH never looks for a release.
func TestSelfUpdate_ABuildThatIsNotAReleaseNeverChecks(t *testing.T) { // mutation target
	t.Parallel()
	for _, v := range []string{"", "(devel)", "v1.0.1-0.20261201000000-abcdef123456", "v1.0.0+dirty", "v1.1.0-rc.1"} {
		for _, scr := range screens {
			t.Run(scr+" "+cmp.Or(v, "unset"), func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, latest())
				f.h.Version = v
				args, ready := open(t, scr)
				gated(t, f, args, ready)
			})
		}
	}
}

// With self_update false, in the file each screen reads, nyx never looks for a release.
func TestSelfUpdate_TurnedOffNeverChecks(t *testing.T) { // mutation target
	t.Parallel()
	for _, scr := range screens {
		for _, where := range []string{"the default file", "--config"} {
			t.Run(scr+" with "+where, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, latest())
				args, ready := open(t, scr)
				if where == "--config" {
					path := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "self_update: false\n")
					args = slices.Concat(args[:1], []string{"--config", path}, args[1:])
				} else {
					defaultConfig(t, f.h, "self_update: false\n")
				}
				gated(t, f, args, ready)
			})
		}
	}
}

// While the config file's relay, dns or sources settings, or self_update, can't be read, nyx
// never looks for a release.
func TestSelfUpdate_AnUnreadableSettingNeverChecks(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, body string }{
		{"a relay with a scheme", "egress:\n  socks5: socks5://127.0.0.1:1080\n"},
		{"a hostname among the resolvers", "dns:\n  resolvers:\n    - 127.0.0.1\n    - dns.example\n"},
		{"a tcp_only that is not a boolean", "dns:\n  tcp_only: maybe\n"},
		{"an unknown key under sources", "sources:\n  bogus: 1\n"},
		{"sources not a mapping", "sources: https://localhost:8443\n"},
		{"a self_update that is not a boolean", "self_update: maybe\n"},
	} {
		for _, scr := range screens {
			t.Run(c.name+" on "+scr, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, latest())
				defaultConfig(t, f.h, c.body)
				args, ready := open(t, scr)
				gated(t, f, args, ready)
			})
		}
	}
}

// A config file that can't be parsed stops nyx setup before it opens, and nyx view, given a
// directory, opens without looking for a release; neither sends anything.
func TestSelfUpdate_AnInvalidConfigFileNeverChecks(t *testing.T) {
	t.Parallel()
	t.Run(onSetup, func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, latest())
		defaultConfig(t, f.h, "keys: [\n")
		f.h.Stdin = &clitest.Sequence{Chunks: []string{"q"}} // quits a screen that opened when it should not
		f.h.Failed(f.h.ExecRootTimeout("setup"), 2, false)
		f.w.nothing(t)
		holds(t, f.exe, []byte(oldBuild), "the old build")
	})
	t.Run(onView, func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, latest())
		defaultConfig(t, f.h, "keys: [\n")
		args, ready := open(t, onView)
		gated(t, f, args, ready)
	})
}

// nyx setup --update-threat-data, which opens no screen, never looks for a release.
func TestSelfUpdate_UpdateThreatDataNeverChecks(t *testing.T) {
	t.Parallel()
	f := newFixture(t, latest())
	threat := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(threat.Close)
	f.h.Egress.SourceBaseURLs[threatdata.SpamhausHost] = threat.URL
	f.h.Egress.SourceBaseURLs[threatdata.IpapiHost] = threat.URL
	f.h.Run("setup", "--update-threat-data") // its outcome is the threat-data tests' concern
	f.w.nothing(t)
	holds(t, f.exe, []byte(oldBuild), "the old build")
}

// Commands other than nyx setup and nyx view never look for a release.
func TestSelfUpdate_OtherCommandsNeverCheck(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"recon", "list", "--output-dir", "OUT"}, {"--version"}, {"help", "passive-boundary"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, latest())
			for i, a := range args {
				if a == "OUT" {
					args = slices.Clone(args)
					args[i] = f.h.OutputDir
				}
			}
			f.h.Run(args...)
			time.Sleep(300 * time.Millisecond) // for anything a command left running to be sent
			f.w.nothing(t)
			holds(t, f.exe, []byte(oldBuild), "the old build")
		})
	}
}

// A self_update false saved in setup takes effect the next time setup opens, not in the run
// that saved it, which has already looked for its one release.
func TestSelfUpdate_TurningItOffInSetupTakesEffectNextRun(t *testing.T) {
	t.Parallel()
	f := newFixture(t, latest())
	path := f.h.ConfigPath()
	s := newSession(t, f.h)
	saved := func() bool { on, err := config.LoadSelfUpdate(path, true, nil); return err == nil && !on }
	selected := s.until("the self_update row selected", func(fr []string) bool {
		return slices.ContainsFunc(fr, func(l string) bool { return strings.HasPrefix(l, "> self_update") })
	})
	steps := []step{{s.ruleShows(setupReady, installedLine(newTag)), clitest.KeyTab}}
	for range 5 {
		steps = append(steps, step{nil, keyPgDown}) // the last row of the Settings tab
	}
	steps = append(steps,
		step{selected, "x"},
		step{nil, clitest.KeyEnter},
		step{nil, "false"},
		step{nil, clitest.KeyEnter},
		step{nil, clitest.KeyCtrlS},
		step{s.after("the file to be saved", saved), "q"})
	if code := s.run([]string{"setup"}, steps...); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, f.h.Stderr.String())
	}
	if !saved() {
		t.Fatalf("self_update: false was not saved:\n%s", clitest.ReadFileOrEmpty(t, path))
	}
	if n := f.w.lookups(); n != 1 {
		t.Errorf("the run that saved the setting looked up the latest release %d times, want once", n)
	}
	next := newSession(t, f.h)
	var got []string
	if code := next.run([]string{"setup"}, step{next.capture(&got, next.quiet(setupReady)), "q"}); code != 0 {
		t.Fatalf("next run: exit %d, stderr %q", code, f.h.Stderr.String())
	}
	if n := f.w.lookups(); n != 1 {
		t.Errorf("the next run looked up the latest release again: %d lookups in all, want the first run's one", n)
	}
	if got != nil {
		noBanner(t, got, "the next run")
	}
}

// Quitting while the build is downloading exits as usual: the download's request is cancelled,
// and the executable is unchanged with no temporary file beside it.
func TestSelfUpdate_QuitDuringADownload(t *testing.T) {
	t.Parallel()
	for _, scr := range screens {
		t.Run(scr, func(t *testing.T) {
			t.Parallel()
			rel := latest()
			rel.Hold = asset
			f := newFixture(t, rel)
			args, _ := open(t, scr)
			s := newSession(t, f.h)
			if code := s.run(args, step{s.after("the download's request", f.w.heldArrived), "q"}); code != 0 {
				t.Fatalf("exit %d, stderr %q", code, f.h.Stderr.String())
			}
			holds(t, f.exe, []byte(oldBuild), "the old build")
			noTemporary(t, f.exe)
			for deadline := time.Now().Add(5 * time.Second); !f.w.heldEnded() && time.Now().Before(deadline); {
				time.Sleep(10 * time.Millisecond)
			}
			if !f.w.heldEnded() {
				t.Error("the download's request was not cancelled")
			}
		})
	}
}

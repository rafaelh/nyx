package procedures_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// Explicit skipping takes priority over other procedure-gating reasons and performs no work.
func TestSkip_StateAndNoJobs(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"example.com": {"a.example.com"}}, nil)
	// virustotal has no key and httpprobe is passive-only: skipped wins over both.
	args := []string{"--passive", "--skip", "crtsh", "--skip", "virustotal", "--skip", "httpprobe", "example.com"}
	if code := w.run(args...); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, s := range []string{"crtsh", "virustotal", "httpprobe"} {
		if st, reason := stateOf(w, s); st != "not-configured" || reason != "skipped" {
			t.Errorf("%s = %s (%s), want not-configured (skipped)", s, st, reason)
		}
	}
	if st, reason := stateOf(w, "securitytrails"); reason != "no key" {
		t.Errorf("an unskipped procedure keeps its own reason: securitytrails = %s (%s)", st, reason)
	}
	if st, reason := stateOf(w, "crawl"); reason != "passive-only" {
		t.Errorf("crawl = %s (%s), want passive-only", st, reason)
	}
	if n := len(w.requests("crt.sh")); n != 0 {
		t.Errorf("a skipped procedure sent %d requests", n)
	}
	if done := w.h.Completed(clitest.Engagement, "crtsh"); len(done) != 0 {
		t.Errorf("a skipped procedure completed jobs: %v", done)
	}
	if st, _ := stateOf(w, "hackertarget"); st != "done" {
		t.Errorf("other procedures still run: hackertarget = %s", st)
	}
	// The console form.
	if code := w.h.Recon("--passive", "--rate-per-source", "1000", "--rate-dns", "100000", "--skip", "crtsh", "-e", clitest.Engagement); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !slices.ContainsFunc(w.h.LogLines(), func(l clitest.LogLine) bool { return strings.Contains(l.Message, "not-configured (skipped)") }) {
		t.Errorf("console does not show not-configured (skipped):\n%s", w.h.Stderr.String())
	}
}

// Skipping marks nothing not current: what a procedure found earlier stays.
func TestSkip_KeepsEarlierResults(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.crtsh(map[string][]string{"example.com": {"a.example.com"}}, nil)
	w.dns.A("a.example.com", "203.0.113.5")
	if code := w.run("--passive", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !slices.Contains(w.lines(clitest.Engagement, "subdomains.txt"), "a.example.com") {
		t.Fatalf("first run found nothing: %v", w.lines(clitest.Engagement, "subdomains.txt"))
	}
	before := len(w.requests("crt.sh"))
	if code := w.run("--passive", "--skip", "crtsh", "-e", clitest.Engagement); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := w.lines(clitest.Engagement, "subdomains.txt"); !slices.Contains(got, "a.example.com") {
		t.Errorf("skipping crtsh dropped its name: %v", got)
	}
	if st, _ := stateOf(w, "crtsh"); st != "not-configured" {
		t.Errorf("crtsh = %s", st)
	}
	if done := w.h.Completed(clitest.Engagement, "crtsh"); !slices.Equal(done, []string{"example.com"}) {
		t.Errorf("completed jobs changed: %v", done)
	}
	if n := len(w.requests("crt.sh")); n != before {
		t.Errorf("crt.sh was queried while skipped: %d, then %d", before, n)
	}
}

func TestSkip_InvalidExits2(t *testing.T) {
	t.Parallel()
	protected := []string{"resolve", "wildcard", "ipowner", "providerranges"}
	type tc struct {
		name            string
		args            []string
		want            string // in the message
		listsProcedures bool   // the message names the procedures that can be skipped
	}
	cases := []tc{
		{"unknown procedure", []string{"--skip", "nonesuch"}, "nonesuch", true},
		{"also redo", []string{"--skip", "crtsh", "--redo", "crtsh"}, "crtsh", true},
		{"none with names", []string{"--skip", "none", "--skip", "crtsh"}, "none", false},
	}
	for _, p := range protected {
		cases = append(cases, tc{"protected " + p, []string{"--skip", p}, p, true})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			if code := w.run(append(c.args, "--passive", "example.com")...); code != 2 {
				t.Fatalf("exit %d, want 2", code)
			}
			f := w.h.TheError(true)
			msg := f.Message + "; " + f.Hint // the valid procedures are in the hint
			if !strings.Contains(msg, c.want) {
				t.Errorf("message %q does not mention %q", msg, c.want)
			}
			if c.listsProcedures {
				for _, procedure := range []string{"crtsh", "hackertarget", "certspotter"} {
					if !strings.Contains(msg, procedure) {
						t.Errorf("message does not list the procedure names (missing %s): %q", procedure, msg)
					}
				}
			}
			if w.dns.Total() != 0 || len(w.requests("crt.sh")) != 0 || len(w.requests("api.hackertarget.com")) != 0 {
				t.Error("an invalid --skip must exit before any procedure runs")
			}
		})
	}
}

// Naming an unknown procedure in the config file exits 2 too.
func TestSkip_InvalidSettingExits2(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.h.Set("skip", []string{"crtsh", "nonesuch"})
	if code := w.run("--passive", "example.com"); code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
}

// The flag and the file both set the list; the flag replaces the setting for
// the run, and none clears it.
func TestSkip_SettingAndFlagPrecedence(t *testing.T) {
	t.Parallel()
	skipped := func(w *world) []string {
		var out []string
		for _, s := range []string{"crtsh", "wayback", "hackertarget", "urlscan"} {
			if st, reason := stateOf(w, s); st == "not-configured" && reason == "skipped" {
				out = append(out, s)
			}
		}
		return out
	}
	t.Run("file", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		cfg := clitest.WriteFile(t, t.TempDir(), "config.yaml", "skip: [crtsh, wayback]\n")
		w.run("--passive", "--config", cfg, "example.com")
		if got := skipped(w); !slices.Equal(got, []string{"crtsh", "wayback"}) {
			t.Errorf("skipped = %v", got)
		}
	})
	t.Run("flag replaces the setting", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.h.Set("skip", []string{"crtsh", "wayback"})
		w.run("--passive", "--skip", "hackertarget", "--skip", "urlscan", "example.com")
		if got := skipped(w); !slices.Equal(got, []string{"hackertarget", "urlscan"}) {
			t.Errorf("skipped = %v", got)
		}
	})
	t.Run("none runs every procedure", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.h.Set("skip", []string{"crtsh", "wayback"})
		w.run("--passive", "--skip", "none", "example.com")
		if got := skipped(w); len(got) != 0 {
			t.Errorf("skipped = %v, want nothing", got)
		}
		if n := len(w.requests("crt.sh")); n == 0 {
			t.Error("crtsh did not run")
		}
	})
}

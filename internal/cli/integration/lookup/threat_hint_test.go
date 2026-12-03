package lookup_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
	"github.com/rafaelh/nyx/internal/testkit"
)

var (
	staleSpamhausWarning = strings.TrimPrefix(threatfixture.StaleSpamhausHint, "hint: ")
	staleIpapiWarning    = strings.TrimPrefix(threatfixture.StaleIpapiHint, "hint: ")
)

// warningsLike selects threat-update notices from warning lists.
func warningsLike(ws []string) []string {
	var out []string
	for _, w := range ws {
		if strings.Contains(w, "--update-threat-data") {
			out = append(out, w)
		}
	}
	return out
}

// IP staleness notices follow selected threat-field dependencies only.
func TestStaleHint_IPOnlyForTheSourcesItsKeysRead(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		fields string // "" for the default selection
		want   []string
	}{
		{"", []string{threatfixture.StaleSpamhausHint, threatfixture.StaleIpapiHint}},
		{"asn,as_name,ptr", nil},
		{"abusive_networks", []string{threatfixture.StaleIpapiHint}},
		{"abusive_asn", []string{threatfixture.StaleIpapiHint}},
		{"drop_networks", []string{threatfixture.StaleSpamhausHint}},
		{"drop_asn", []string{threatfixture.StaleSpamhausHint}},
		{"drop_networks,abusive_asn", []string{threatfixture.StaleSpamhausHint, threatfixture.StaleIpapiHint}},
	} {
		t.Run("fields="+c.fields, func(t *testing.T) {
			t.Parallel()
			w := newIPWorld(t)
			threatfixture.WithStaleData(w.h)
			w.seed("8.8.4.4")
			args := []string{"8.8.4.4"}
			if c.fields != "" {
				args = append(args, "--fields", c.fields)
			}
			if code := w.run(args...); code != 0 {
				t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
			}
			if got := threatfixture.StaleHintLines(w.h); !threatfixture.SameSet(got, c.want) {
				t.Errorf("hint lines %q, want %q\nstderr:\n%s", got, c.want, w.h.Stderr.String())
			}
		})
	}
}

// JSON staleness notices remain warnings under quiet mode without stderr output.
func TestStaleHint_UnderJSONIsAWarning(t *testing.T) {
	t.Parallel()
	want := []string{staleSpamhausWarning, staleIpapiWarning}
	for _, quiet := range []bool{false, true} {
		extra := []string{"--json"}
		if quiet {
			extra = append(extra, "--quiet")
		}
		t.Run(strings.Join(extra, " "), func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t, testkit.Noop())
			threatfixture.WithStaleData(h)
			if code := h.Recon(append([]string{"example.com"}, extra...)...); code != 0 {
				t.Fatalf("recon: exit %d: %s", code, h.Stderr.String())
			}
			if got := warningsLike(h.Envelope().Meta.Warnings); !threatfixture.SameSet(got, want) {
				t.Errorf("recon meta.warnings %q, want %q", got, want)
			}
			if l := threatfixture.StaleHintLines(h); len(l) != 0 {
				t.Errorf("recon printed %q under --json", l)
			}
			w := newIPWorld(t)
			threatfixture.WithStaleData(w.h)
			w.seed("8.8.4.4")
			args := []string{"8.8.4.4"}
			if quiet {
				args = append(args, "--quiet")
			}
			if code := w.runJSON(args...); code != 0 {
				t.Fatalf("nyx ip: exit %d: %s", code, w.h.Stderr.String())
			}
			if got := warningsLike(readIPEnvelope(w.h).Meta.Warnings); !threatfixture.SameSet(got, want) {
				t.Errorf("nyx ip meta.warnings %q, want %q", got, want)
			}
			if l := threatfixture.StaleHintLines(w.h); len(l) != 0 {
				t.Errorf("nyx ip printed %q under --json", l)
			}
		})
	}
}

// --quiet alone prints no hint, and neither does a usage error.
func TestStaleHint_NotPrinted(t *testing.T) {
	t.Parallel()
	recon := []struct {
		name string
		args []string
	}{
		{"recon --quiet", []string{"example.com", "--quiet"}},
		{"recon bad value", []string{"example.com", "--concurrency", "abc"}},
		{"recon bad flag", []string{"example.com", "--no-such-flag"}},
		{"recon no inputs", nil},
	}
	for _, c := range recon {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t, testkit.Noop())
			threatfixture.WithStaleData(h)
			h.Recon(c.args...)
			if l := threatfixture.StaleHintLines(h); len(l) != 0 {
				t.Errorf("hint lines %q\nstderr:\n%s", l, h.Stderr.String())
			}
		})
	}
	ip := []struct {
		name string
		args []string
		code int
	}{
		{"ip --quiet", []string{"8.8.4.4", "--quiet"}, 0},
		{"ip unknown field", []string{"8.8.4.4", "--fields", "drop_networks,bogus"}, 2},
		{"ip bad input", []string{"https://example.com/x"}, 2},
	}
	for _, c := range ip {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newIPWorld(t)
			threatfixture.WithStaleData(w.h)
			w.seed("8.8.4.4")
			if code := w.run(c.args...); code != c.code {
				t.Fatalf("exit %d, want %d: %s", code, c.code, w.h.Stderr.String())
			}
			if l := threatfixture.StaleHintLines(w.h); len(l) != 0 {
				t.Errorf("hint lines %q\nstderr:\n%s", l, w.h.Stderr.String())
			}
		})
	}
}

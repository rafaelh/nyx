package recon_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
	"github.com/rafaelh/nyx/internal/testkit"
)

// Old active data adds one dated hint per stale source without changing recon results.
func TestStaleHint_Recon(t *testing.T) {
	t.Parallel()
	fresh := clitest.New(t, testkit.Noop())
	if code := fresh.Recon("example.com"); code != 0 {
		t.Fatalf("exit %d: %s", code, fresh.Stderr.String())
	}
	if l := threatfixture.StaleHintLines(fresh); len(l) != 0 {
		t.Errorf("fresh data: hint lines %q", l)
	}
	h := clitest.New(t, testkit.Noop())
	threatfixture.WithStaleData(h)
	if code := h.Recon("example.com"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if got := threatfixture.StaleHintLines(h); !threatfixture.SameSet(got, []string{threatfixture.StaleSpamhausHint, threatfixture.StaleIpapiHint}) {
		t.Errorf("hint lines %q, want exactly %q and %q\nstderr:\n%s", got, threatfixture.StaleSpamhausHint, threatfixture.StaleIpapiHint, h.Stderr.String())
	}
	for _, m := range h.Messages("warning", "") {
		if strings.Contains(m, "--update-threat-data") {
			t.Errorf("the hint is a warning event in the human layout: %q", m)
		}
	}
	if h.Stdout.String() != fresh.Stdout.String() {
		t.Errorf("stdout differs with old data:\n%q\n%q", h.Stdout.String(), fresh.Stdout.String())
	}
}

// In recon, the stale hints come after the no-config hint and before the error.
func TestStaleHint_OrderOnStderr(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Erring("flaky", 1, errors.New("boom")))
	threatfixture.WithStaleData(h)
	path := clitest.RemoveDefaultConfig(t, h)
	if code := h.Recon("example.com"); code != 7 {
		t.Fatalf("exit %d, want 7: %s", code, h.Stderr.String())
	}
	lines := strings.Split(h.Stderr.String(), "\n")
	noConfig := slices.Index(lines, strings.TrimSuffix("hint: no config file at "+path+"; run nyx setup to store API keys and settings", "\n"))
	spam, ipapi := slices.Index(lines, threatfixture.StaleSpamhausHint), slices.Index(lines, threatfixture.StaleIpapiHint)
	firstError := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "error: ") })
	if noConfig < 0 || spam < 0 || ipapi < 0 || firstError < 0 {
		t.Fatalf("stderr lacks a line (no-config %d, Spamhaus %d, ipapi.is %d, error %d):\n%s", noConfig, spam, ipapi, firstError, h.Stderr.String())
	}
	if noConfig >= min(spam, ipapi) || max(spam, ipapi) >= firstError {
		t.Errorf("the order is not no-config hint, stale hints, error:\n%s", h.Stderr.String())
	}
}

// Recent data or a successful check prevents staleness; merely receiving a response does not.
func TestStaleHint_ARecentCheckOrCopyHidesIt(t *testing.T) {
	t.Parallel()
	recent := func(h *clitest.Harness) string { return h.Now.Add(-24 * time.Hour).Format(time.RFC3339) }
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, h *clitest.Harness)
		want  []string
	}{
		{"nothing recorded", func(*testing.T, *clitest.Harness) {}, []string{threatfixture.StaleSpamhausHint, threatfixture.StaleIpapiHint}},
		{"Spamhaus checked yesterday", func(t *testing.T, h *clitest.Harness) {
			threatfixture.WriteThreatFile(t, h, "spamhaus.state.json", `{"last_response":"`+recent(h)+`","last_checked":"`+recent(h)+`"}`)
		}, []string{threatfixture.StaleIpapiHint}},
		{"ipapi.is checked yesterday", func(t *testing.T, h *clitest.Harness) {
			threatfixture.WriteThreatFile(t, h, "ipapi.state.json", `{"last_response":"`+recent(h)+`","last_checked":"`+recent(h)+`"}`)
		}, []string{threatfixture.StaleSpamhausHint}},
		{"both answered yesterday, never checked", func(t *testing.T, h *clitest.Harness) {
			threatfixture.WriteThreatFile(t, h, "spamhaus.state.json", `{"last_response":"`+recent(h)+`","last_checked":null}`)
			threatfixture.WriteThreatFile(t, h, "ipapi.state.json", `{"last_response":"`+recent(h)+`","last_checked":null}`)
		}, []string{threatfixture.StaleSpamhausHint, threatfixture.StaleIpapiHint}},
		{"a recent downloaded Spamhaus copy", func(t *testing.T, h *clitest.Harness) {
			threatfixture.WriteDownloadedDrop(t, h, threatfixture.DownloadedAt, nil, nil)
		}, []string{threatfixture.StaleIpapiHint}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t, testkit.Noop())
			threatfixture.WithStaleData(h)
			c.setup(t, h)
			if code := h.Recon("example.com"); code != 0 {
				t.Fatalf("exit %d: %s", code, h.Stderr.String())
			}
			if got := threatfixture.StaleHintLines(h); !threatfixture.SameSet(got, c.want) {
				t.Errorf("hint lines %q, want %q\nstderr:\n%s", got, c.want, h.Stderr.String())
			}
		})
	}
}

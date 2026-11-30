package report_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/term/palette"
)

// meta.relay is the relay's address, mapped like any other string and never aliasing the
// original, and it is null without a relay.
func TestEnvelope_MetaRelay(t *testing.T) {
	t.Parallel()
	relay := "127.0.0.1:1080"
	env := report.Envelope{Meta: report.Meta{Relay: &relay}}
	if out := encode(t, env); !strings.Contains(out, `"warnings":[],"relay":"127.0.0.1:1080"}}`) {
		t.Errorf("envelope = %s, want meta.relay last", out)
	}
	mapped := env.Map(strings.ToUpper)
	if mapped.Meta.Relay == nil || *mapped.Meta.Relay != "127.0.0.1:1080" || mapped.Meta.Relay == env.Meta.Relay {
		t.Errorf("Map gave relay %v, want a copy of the mapped value", mapped.Meta.Relay)
	}
	mapped = report.Envelope{Meta: report.Meta{Relay: &[]string{"[::1]:1"}[0]}}.Map(func(s string) string { return "<" + s + ">" })
	if *mapped.Meta.Relay != "<[::1]:1>" {
		t.Errorf("Map did not apply its function to the relay: %q", *mapped.Meta.Relay)
	}
	if out := encode(t, report.Envelope{}); !strings.HasSuffix(out, `"warnings":[],"relay":null}}`+"\n") {
		t.Errorf("envelope without a relay = %s, want a null relay", out)
	}
}

// The summary names the relay in a line of its own, and says nothing about one without it.
func TestWriteSummary_RelayLine(t *testing.T) {
	t.Parallel()
	relay := "[::1]:1080"
	with := writeSummary(palette.None, report.Envelope{Meta: report.Meta{Relay: &relay}})
	if !strings.Contains(with, "\n  Sent through the SOCKS5 relay [::1]:1080") {
		t.Errorf("summary lacks the relay line:\n%s", with)
	}
	if without := writeSummary(palette.None, report.Envelope{}); strings.Contains(without, "SOCKS5") {
		t.Errorf("summary without a relay mentions one:\n%s", without)
	}
}

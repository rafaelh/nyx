package config_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
)

// Each malformed relay address gets a hint that says how to write it.
func TestParseRelay_Hints(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, hint string }{
		{"http://127.0.0.1:1080", "nyx supports only a SOCKS5 relay"},
		{"socks4://127.0.0.1:1080", "nyx supports only a SOCKS5 relay"},
		{"::1:1080", "put an IPv6 address in brackets"},
		{"[127.0.0.1]:1080", "put an IPv6 address in brackets"},
		{"relay.example.com:1080", "give its IP address"},
	} {
		_, why, hint := config.ParseRelay(tc.in)
		if why == "" || !strings.Contains(hint, tc.hint) {
			t.Errorf("ParseRelay(%q): why %q, hint %q; want a hint containing %q", tc.in, why, hint, tc.hint)
		}
	}
}

// A relay value that might carry credentials (user:pass@host:port) is left out of its problem's
// value and message.
func TestRelaySetting_ValueWithAtIsNotQuoted(t *testing.T) {
	t.Parallel()
	val := "alice:hunter2pass@127.0.0.1:1080"
	loadAndCheck(t, relayYAML(&val, nil, nil), func(t *testing.T, _ config.Settings, err error) {
		probs := relayProblems(t, err)
		if len(probs) != 1 {
			t.Fatalf("problems %+v, want one", probs)
		}
		if probs[0].Value != "" || strings.Contains(probs[0].Message, "hunter2pass") || strings.Contains(probs[0].Message, "alice") {
			t.Errorf("problem %+v quotes a value that may hold credentials", probs[0])
		}
	})
}

// An empty egress.socks5 is no relay, not an error.
func TestRelaySetting_EmptyAddressIsNoRelay(t *testing.T) {
	t.Parallel()
	empty := ""
	loadAndCheck(t, relayYAML(&empty, nil, nil), func(t *testing.T, s config.Settings, err error) {
		if err != nil || s.Relay.Set() {
			t.Errorf("egress.socks5 \"\": relay %v, error %v; want no relay and no error", s.Relay, err)
		}
	})
}

// KeyValues includes the relay's password, and nothing of its username, so one redactor covers
// every secret.
func TestSettingsKeyValues_RelayPassword(t *testing.T) {
	t.Parallel()
	s := config.Settings{Keys: map[string]config.Secret{"nvd": "nvd-key"}, Relay: config.Relay{Username: "alice", Password: "relay-pass"}}
	got := s.KeyValues()
	if !slices.Contains(got, "relay-pass") || !slices.Contains(got, "nvd-key") || slices.Contains(got, "alice") {
		t.Errorf("KeyValues = %v, want the key and the relay password, not the username", got)
	}
	if got := (config.Settings{Relay: config.Relay{Username: "alice"}}).KeyValues(); len(got) != 0 {
		t.Errorf("KeyValues without a password = %v, want none", got)
	}
}

// LoadRelay gives the relay it parsed beside its problems: valid credentials next to an invalid
// address come back, so a caller can redact them from the error it reports.
func TestLoadRelay_KeepsCredentialsBesideAProblem(t *testing.T) {
	t.Parallel()
	r, err := config.LoadRelay(writeFile(t, relayYAML(new("relay.example.com:1080"), new("alice"), new("hunter2pass"))), true, relayEnv(t))
	if err == nil {
		t.Fatalf("LoadRelay gave %+v and no error for an invalid address", r)
	}
	if r.Set() {
		t.Errorf("relay %v is set despite its invalid address", r)
	}
	if r.Username != "alice" || r.Password.Reveal() != "hunter2pass" {
		t.Errorf("relay credentials = %q, %q; want them kept so a caller can redact them", r.Username, r.Password.Reveal())
	}
}

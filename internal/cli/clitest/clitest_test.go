package clitest

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestErrorLines(t *testing.T) {
	t.Parallel()
	const (
		debug = "09:00:00 | DEBUG | first line"
		info  = "09:00:00 | INFO  | started"
		cont  = "                   second line"
		human = "error: no such engagement (NOT_FOUND)"
		jsonE = `{"error":"x","code":"NOT_FOUND","transient":false}`
	)
	tests := []struct {
		name      string
		stderr    []string
		json      bool
		lines     []string
		wantFault bool
	}{
		{"a continuation goes with its log line", []string{debug, cont, human}, false, []string{human}, false},
		{"an indented line after the error is kept", []string{human, cont}, false, []string{human, cont}, false},
		{"human logs may precede the error", []string{info, human}, false, []string{human}, false},
		{"no human log may follow the error", []string{human, info}, false, []string{human}, true},
		{"debug may accompany a JSON error", []string{debug, cont, jsonE, debug}, true, []string{jsonE}, false},
		{"info may not accompany a JSON error", []string{info, jsonE}, true, []string{jsonE}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			lines, problems := errorLines(strings.Join(tt.stderr, "\n")+"\n", tt.json)
			if !slices.Equal(lines, tt.lines) {
				t.Errorf("lines = %q, want %q", lines, tt.lines)
			}
			if (len(problems) != 0) != tt.wantFault {
				t.Errorf("problems = %q, want some %v", problems, tt.wantFault)
			}
		})
	}
}

func TestTargetsAre(t *testing.T) {
	t.Parallel()
	targets := []string{"CVE-1: not found (NOT_FOUND)", "CVE-2: not found (NOT_FOUND)"}
	for _, tt := range []struct {
		ids  []string
		want bool
	}{
		{[]string{"CVE-1", "CVE-2"}, true},
		{[]string{"CVE-2", "CVE-1"}, false},
		{[]string{"CVE-1"}, false},
		{[]string{"CVE-1", "CVE-2", "CVE-3"}, false},
		{[]string{"CVE-", "CVE-2"}, false},
	} {
		if got := targetsAre(targets, tt.ids); got != tt.want {
			t.Errorf("targetsAre(%q) = %v, want %v", tt.ids, got, tt.want)
		}
	}
}

func TestFilesHoldingReportsWhatItCannotRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	WriteFile(t, dir, "clean", "nothing here")
	leak := WriteFile(t, dir, "leak", "token="+LeakToken)
	if got := FilesHolding(dir, LeakToken); !slices.Equal(got, []string{leak}) {
		t.Errorf("hits = %q, want only %q", got, leak)
	}
	if got := FilesHolding(filepath.Join(dir, "missing"), LeakToken); len(got) == 0 {
		t.Error("a missing directory reports no hits, so a leak test against it would pass vacuously")
	}
}

func TestExLineProceduresRejectsNonNames(t *testing.T) {
	t.Parallel()
	if got := (ExLine{"procedures": []any{1.0, "disc"}}).Procedures(); got != nil {
		t.Errorf("Procedures() = %q, want nil", got)
	}
	if got := (ExLine{"procedures": []any{"crtsh", "disc"}}).Procedures(); !slices.Equal(got, []string{"crtsh", "disc"}) {
		t.Errorf("Procedures() = %q, want [crtsh disc]", got)
	}
}

// readConfig reads the harness's default config file back.
func readConfig(t *testing.T, h *Harness) map[string]any {
	t.Helper()
	b, err := os.ReadFile(h.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	if err := yaml.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestConfigPathFollowsNyxWithoutXDG(t *testing.T) {
	t.Parallel()
	for _, xdg := range []string{"", "relative/dir"} {
		h := New(t)
		h.SetEnv("XDG_CONFIG_HOME", xdg)
		want := filepath.Join(h.Env["HOME"], ".config", "nyx", "config.yaml")
		if got := h.ConfigPath(); got != want {
			t.Errorf("XDG_CONFIG_HOME=%q: ConfigPath() = %q, want %q", xdg, got, want)
		}
		h.SetKey("shodan", "k")
		if _, err := os.Stat(want); err != nil {
			t.Errorf("XDG_CONFIG_HOME=%q: Set did not write the file nyx reads: %v", xdg, err)
		}
	}
}

func TestRelayReplacesOnlyTheSocksSettings(t *testing.T) {
	t.Parallel()
	h := New(t)
	h.Set("egress.user_agent", "ua")
	h.Relay("127.0.0.1:1080", "user", "pass")
	h.Relay("127.0.0.1:1081")
	egress, _ := readConfig(t, h)["egress"].(map[string]any)
	want := map[string]any{"user_agent": "ua", "socks5": "127.0.0.1:1081"}
	if len(egress) != len(want) || egress["user_agent"] != "ua" || egress["socks5"] != "127.0.0.1:1081" {
		t.Errorf("after a relay without credentials, egress = %v, want %v", egress, want)
	}
	h.Relay("")
	egress, _ = readConfig(t, h)["egress"].(map[string]any)
	if len(egress) != 1 || egress["user_agent"] != "ua" {
		t.Errorf("after Relay(\"\"), egress = %v, want only user_agent", egress)
	}
}

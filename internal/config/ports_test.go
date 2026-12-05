package config_test

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
)

// Default sweeps include every risky-port default.
func TestDefaultPortsCoverRiskyPorts(t *testing.T) {
	t.Parallel()
	s, err := load(t, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range s.RiskyPorts {
		if !slices.Contains(s.Ports, p) {
			t.Errorf("risky port %d is not in the default scan list", p)
		}
	}
}

// Help distinguishes general concurrency from port-sweep workers.
func TestConcurrencyHelpNamesPortConcurrency(t *testing.T) {
	t.Parallel()
	if c := newFlagSetForHelp().Lookup("concurrency"); c == nil || c.Usage != "Workers per procedure (ports: --port-concurrency)" {
		t.Errorf("--concurrency usage = %+v", c)
	}
}

// A port listed twice is written once.
func TestFormatPortsDropsDuplicates(t *testing.T) {
	t.Parallel()
	if got := config.FormatPorts([]int{81, 80, 80, 443}); got != "80-81,443" {
		t.Errorf("FormatPorts = %q, want 80-81,443", got)
	}
}

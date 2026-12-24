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

// The default list has the ports of six management services that answer HTTP without a login
// when exposed: Selenium Grid, Nomad, CouchDB, Prometheus, Alertmanager and Envoy's admin
// interface. An open one is no finding by itself, so none is a risky port.
func TestDefaultPortsIncludeManagementPorts(t *testing.T) {
	t.Parallel()
	s, err := load(t, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []int{4444, 4646, 5984, 9090, 9093, 9901} {
		if !slices.Contains(s.Ports, p) {
			t.Errorf("port %d is not in the default scan list", p)
		}
		if slices.Contains(s.RiskyPorts, p) {
			t.Errorf("port %d is a risky port", p)
		}
		if !slices.Contains(config.DefaultPorts(), p) {
			t.Errorf("DefaultPorts lacks %d", p)
		}
	}
	if !slices.IsSorted(s.Ports) || len(slices.Compact(slices.Clone(s.Ports))) != len(s.Ports) {
		t.Errorf("default ports are not sorted and unique: %v", s.Ports)
	}
}

// A port list the user sets, by flag or in the config file, is used as given: the default
// list's management ports are not added to it.
func TestSetPortsAreUsedUnchanged(t *testing.T) {
	t.Parallel()
	s, err := load(t, nil, "", "--ports", "80,443")
	if err != nil {
		t.Fatal(err)
	}
	if got := config.FormatPorts(s.Ports); got != "80,443" {
		t.Errorf("--ports 80,443 gave %s", got)
	}
	s, err = load(t, nil, writeFile(t, "ports: [22, 8080]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := config.FormatPorts(s.Ports); got != "22,8080" {
		t.Errorf("ports: [22, 8080] gave %s", got)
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

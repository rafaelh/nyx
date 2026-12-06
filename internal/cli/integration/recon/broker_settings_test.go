package recon_test

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/lookup/cve"
)

// reconBrokerInvalid are invalid sources settings: the key set, its value, and the key the
// problem names.
var reconBrokerInvalid = []struct {
	name, key string
	val       any
	want      string
}{
	{"an ftp base URL", "sources.base_urls", map[string]any{reconBrokerAlphaHost: "ftp://broker.example.com"}, "sources.base_urls"},
	{"a base URL with a path", "sources.base_urls", map[string]any{reconBrokerAlphaHost: "https://broker.example.com/v1"}, "sources.base_urls"},
	{"a key no source declares", "sources.base_urls", map[string]any{"api.undeclared.test": "https://broker.example.com"}, "sources.base_urls"},
	{"a missing CA file", "sources.ca_file", filepath.Join("no-such-dir", "ca.pem"), "sources.ca_file"},
	{"an unknown key under sources", "sources.bogus", "x", "sources.bogus"},
	{"sources not a mapping", "sources", "https://broker.example.com", "sources"},
}

// An invalid sources value, or an unknown key under sources, stops recon with INVALID_INPUT
// naming the key, before anything is sent.
func TestReconBroker_InvalidSettingExits2(t *testing.T) {
	t.Parallel()
	for _, c := range reconBrokerInvalid {
		for _, jsonMode := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s json=%v", c.name, jsonMode), func(t *testing.T) {
				t.Parallel()
				h := clitest.New(t, reconBrokerProc("alpha", reconBrokerAlphaHost, "", 1))
				direct := newReconBrokerFake(t)
				h.Egress.SourceBaseURLs = map[string]string{reconBrokerAlphaHost: direct.URL}
				h.Set(c.key, c.val)
				args := reconBrokerArgs()
				if jsonMode {
					args = append(args, "--json")
				}
				f := h.Failed(h.Recon(args...), 2, jsonMode)
				if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, c.want) {
					t.Errorf("error = %s %q, want INVALID_INPUT naming %s", f.Code, f.Message, c.want)
				}
				if jsonMode && !f.HasInput(c.want) {
					t.Errorf("input = %v, want it to name %s", f.Input, c.want)
				}
				if got := direct.requests(); len(got) != 0 {
					t.Errorf("the source was contacted after a validation error: %q", got)
				}
				h.Untouched()
			})
		}
	}
}

// recon export reads the same config file and rejects the same settings.
func TestReconBroker_ExportRejectsAnInvalidSetting(t *testing.T) {
	t.Parallel()
	for _, c := range reconBrokerInvalid {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t, reconBrokerProc("alpha", reconBrokerAlphaHost, "", 1))
			h.Egress.SourceBaseURLs = map[string]string{reconBrokerAlphaHost: newReconBrokerFake(t).URL}
			if code := h.Recon(reconBrokerArgs("--json")...); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.Stderr.String())
			}
			h.Set(c.key, c.val)
			f := h.Failed(h.ExportExec("-e", "a.com", "--json"), 2, true)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, c.want) || !f.HasInput(c.want) {
				t.Errorf("error = %s %q (input %v), want INVALID_INPUT naming %s", f.Code, f.Message, f.Input, c.want)
			}
		})
	}
}

// A key is accepted when any procedure in the full list declares its host, including one --skip
// turns off for the run, or when another command (here nyx cve) declares it.
func TestReconBroker_KeysDeclaredOutsideTheRunAreAccepted(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, host string }{
		{"a skipped procedure's source", reconBrokerBetaHost},
		{"nyx cve's source", cve.Host},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t, reconBrokerProc("alpha", reconBrokerAlphaHost, "", 1), reconBrokerProc("beta", reconBrokerBetaHost, "", 1))
			direct := newReconBrokerFake(t)
			h.Egress.SourceBaseURLs = map[string]string{reconBrokerAlphaHost: direct.URL}
			b := newReconBroker(t)
			reconBrokerMap(h, b.CAFile, c.host, b.BaseURL("localhost"))
			if code := h.Recon(reconBrokerArgs("--json", "--skip", "beta")...); code != 0 {
				t.Fatalf("exit %d\n%s", code, h.Stderr.String())
			}
			if got := h.Completed("a.com", "alpha"); !slices.Equal(got, []string{"j000"}) {
				t.Errorf("alpha completed %v, want j000", got)
			}
			if got := b.Requests(); len(got) != 0 {
				t.Errorf("the broker of a source nothing asked received %d requests", len(got))
			}
		})
	}
}

// reconBrokerHTTP is a run of alpha whose source is mapped to an http broker on 127.0.0.1, with
// a canary on the direct route.
func reconBrokerHTTP(t *testing.T) (*clitest.Harness, *egresstest.Broker, *reconBrokerFake) {
	t.Helper()
	h := clitest.New(t, reconBrokerProc("alpha", reconBrokerAlphaHost, "", 1))
	canary := newReconBrokerFake(t)
	h.Egress.SourceBaseURLs = map[string]string{reconBrokerAlphaHost: canary.URL}
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{Plain: true, Handler: reconBrokerAnswer})
	reconBrokerMap(h, "", reconBrokerAlphaHost, b.BaseURL("127.0.0.1"))
	return h, b, canary
}

// With no relay, an http base URL to loopback is allowed and asked.
func TestReconBroker_HTTPBaseURLToLoopbackIsAsked(t *testing.T) {
	t.Parallel()
	h, b, canary := reconBrokerHTTP(t)
	if code := h.Recon(reconBrokerArgs("--json")...); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	if got := reconBrokerPaths(b); !slices.Equal(got, []string{"/v1/alpha?job=j000"}) {
		t.Errorf("the http broker received %q, want alpha's request", got)
	}
	if got := canary.requests(); len(got) != 0 {
		t.Errorf("the mapped source was contacted directly: %q", got)
	}
}

// The same http base URL is rejected, naming sources.base_urls, when a relay is set in the
// config file or by --socks5, before anything is sent.
func TestReconBroker_HTTPBaseURLUnderARelayExits2(t *testing.T) { // mutation target
	t.Parallel()
	for _, how := range []string{"egress.socks5", "--socks5"} {
		for _, jsonMode := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s json=%v", how, jsonMode), func(t *testing.T) {
				t.Parallel()
				h, b, canary := reconBrokerHTTP(t)
				relay := egresstest.NewSOCKS5(t)
				args := reconBrokerArgs()
				if how == "--socks5" {
					args = append(args, "--socks5", relay.Addr)
				} else {
					h.Relay(relay.Addr)
				}
				if jsonMode {
					args = append(args, "--json")
				}
				f := h.Failed(h.Recon(args...), 2, jsonMode)
				if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "sources.base_urls") {
					t.Errorf("error = %s %q, want INVALID_INPUT naming sources.base_urls", f.Code, f.Message)
				}
				if jsonMode && !f.HasInput("sources.base_urls") {
					t.Errorf("input = %v, want it to name sources.base_urls", f.Input)
				}
				if len(b.Requests()) != 0 || len(canary.requests()) != 0 || relay.Accepts() != 0 {
					t.Error("the call made contact after a validation error")
				}
				h.Untouched()
			})
		}
	}
}

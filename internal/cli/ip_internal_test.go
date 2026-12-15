package cli

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/lookup/iplookup"
)

// nyx ip puts the abuse.ch key, and no other, into the egress options: a key the base options hold
// for another source is dropped, and with no key there are none.
func TestIPEgressOptions_CarriesOnlyTheAbuseKey(t *testing.T) {
	t.Parallel()
	base := egress.Options{Keys: map[string]config.Secret{"shodan": "shodan-key", "abusech": "base-abuse-key"}}
	red := config.NewRedactor("abuse-key")
	if got := ipEgressOptions(base, red, "abuse-key"); len(got.Keys) != 1 || got.Keys["abusech"] != "abuse-key" || got.Redactor != red {
		t.Errorf("keyed: keys %v", got.Keys)
	}
	for _, blank := range []config.Secret{"", "  "} {
		if got := ipEgressOptions(base, red, blank); len(got.Keys) != 0 {
			t.Errorf("blank key %q: keys %v, want none", string(blank), got.Keys)
		}
	}
	if len(base.Keys) != 2 {
		t.Error("the base options were changed")
	}
}

// The --fields line marks the keyed field and lists every name, so help does not depend on the key.
func TestIPFieldLines_MarkTheKeyedField(t *testing.T) {
	t.Parallel()
	got := ipFieldLines()
	if !strings.Contains(got, "drop_asn, threatfox_iocs (with keys.abusech), not_contacted") {
		t.Errorf("line %q", got)
	}
	if strings.Count(got, "keys.abusech") != 1 || !strings.HasSuffix(got, "not_contacted, ports, tls, web (these four only with --active), all") {
		t.Errorf("line %q", got)
	}
}

// An entry's input names what the user typed, which may be the key or the relay's password given
// back as an input: it is masked, and the entry is a copy that leaves the original as it was.
func TestRedactErrorInputs_MasksTheKeyInAnEntrysInput(t *testing.T) {
	t.Parallel()
	red := config.NewRedactor("abuse-key-123")
	orig := &clierr.Error{Code: clierr.InvalidInput, Message: "m", Input: iplookup.ErrorInput{Input: []string{"abuse-key-123", "8.8.4.4"}, Address: "abuse-key-123"}}
	other := &clierr.Error{Code: clierr.Timeout, Message: "m", Input: map[string]string{"x": "y"}}
	got := redactErrorInputs([]*clierr.Error{orig, other}, red)
	in := got[0].Input.(iplookup.ErrorInput)
	if !slices.Equal(in.Input, []string{"****", "8.8.4.4"}) || in.Address != "****" {
		t.Errorf("input %+v", in)
	}
	if o := orig.Input.(iplookup.ErrorInput); o.Input[0] != "abuse-key-123" || o.Address != "abuse-key-123" {
		t.Errorf("the original was changed: %+v", o)
	}
	if got[1] != other {
		t.Error("an entry of another shape was copied")
	}
	if got := redactErrorInputs(nil, red); len(got) != 0 {
		t.Errorf("no entries: %v", got)
	}
	if got := redactErrorInputs([]*clierr.Error{orig}, nil); got[0].Input.(iplookup.ErrorInput).Input[0] != "abuse-key-123" {
		t.Error("a nil redactor changed the input")
	}
}

// lookupKeyedNetworkConfig reads keys.<name> alone and masks it: another source's key is neither
// read nor an error however it is written, and a blank name reads no key.
func TestLookupKeyedNetworkConfig_ReadsOneKeyAndMasksIt(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := dir + "/config.yaml"
	body := "keys:\n  abusech: abuse-key-123\n  shodan: [bad, shape]\negress:\n  socks5: 127.0.0.1:1080\n  socks5_username: relay-user\n  socks5_password: relay-pass-456\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	inv := newInvocation(withDefaults(Deps{Env: config.Env{"HOME=" + dir}}), nil)
	var probs clierr.Problems
	_, key, red := inv.lookupKeyedNetworkConfig(nil, path, "abusech", &probs)
	if len(probs) != 0 || key.Reveal() != "abuse-key-123" {
		t.Errorf("key %q, problems %v", key.Reveal(), probs)
	}
	if got := red.Redact("a abuse-key-123 b relay-pass-456 c shodan"); got != "a **** b **** c shodan" {
		t.Errorf("redacted %q", got)
	}
	probs = nil
	if _, key, red = inv.lookupKeyedNetworkConfig(nil, path, "", &probs); !key.Blank() || red.Redact("abuse-key-123") != "abuse-key-123" {
		t.Errorf("a blank name read key %q", key.Reveal())
	}
	// A file that cannot be parsed is reported once.
	if err := os.WriteFile(path, []byte("keys: [unterminated"), 0o600); err != nil {
		t.Fatal(err)
	}
	probs = nil
	inv.lookupKeyedNetworkConfig(nil, path, "abusech", &probs)
	if len(probs) != 1 {
		t.Errorf("problems %v, want the parse failure once", probs)
	}
	// A key of the wrong shape is reported beside a problem with the network settings.
	if err := os.WriteFile(path, []byte("keys:\n  abusech: [bad, shape]\negress:\n  socks5: [not, an, address]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	probs = nil
	inv.lookupKeyedNetworkConfig(nil, path, "abusech", &probs)
	if !slices.ContainsFunc(probs, func(p clierr.Problem) bool { return strings.Contains(p.Message, "keys.abusech") }) ||
		!slices.ContainsFunc(probs, func(p clierr.Problem) bool { return strings.Contains(p.Message, "socks5") }) {
		t.Errorf("problems %v, want both the relay and the key problem", probs)
	}
}

// The lookup deadline allows for each distinct input hostname ThreatFox is asked about, but only
// when the ThreatFox field is selected, and not for a hostname too short to search for.
func TestThreatFoxHostnameSearches_CountsSearchableHostnamesOnce(t *testing.T) {
	t.Parallel()
	addrs := []iplookup.Address{
		{Hostnames: []string{"www.example.com", "a.io"}},
		{Hostnames: []string{"WWW.example.com.", "mail.example.com"}},
		{},
	}
	if got := threatFoxHostnameSearches(iplookup.AllFieldsKeyed(false, true), addrs); got != 2 {
		t.Errorf("keyed: got %d searches, want 2", got)
	}
	if got := threatFoxHostnameSearches(iplookup.AllFieldsKeyed(false, false), addrs); got != 0 {
		t.Errorf("keyless: got %d searches, want 0", got)
	}
}

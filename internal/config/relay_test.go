package config_test

import (
	"bytes"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
)

// relayEnv is an environment whose home holds no config file, so nothing outside the test is read.
func relayEnv(t *testing.T) config.Env {
	t.Helper()
	return config.Env{"HOME=" + t.TempDir(), "XDG_CONFIG_HOME="}
}

// relayYAML is a config file's egress section: each non-nil value is written quoted under its key
// (socks5, socks5_username, socks5_password), and a nil one is left out.
func relayYAML(addr, user, pass *string) string {
	var b strings.Builder
	b.WriteString("egress:\n")
	for _, kv := range []struct {
		key string
		val *string
	}{{"socks5", addr}, {"socks5_username", user}, {"socks5_password", pass}} {
		if kv.val != nil {
			b.WriteString("  " + kv.key + ": " + strconv.Quote(*kv.val) + "\n")
		}
	}
	return b.String()
}

// relayProblems are the problems err carries for the relay settings (egress.socks5 and its
// credentials). It fails the test when err is not a clierr.Problems.
func relayProblems(t *testing.T, err error) []clierr.Problem {
	t.Helper()
	probs, ok := errors.AsType[clierr.Problems](err)
	if !ok {
		t.Fatalf("error %v (%T) is not a clierr.Problems", err, err)
	}
	var out []clierr.Problem
	for _, p := range probs {
		if strings.HasPrefix(p.Name, "egress.socks5") {
			out = append(out, p)
		}
	}
	return out
}

// noSecretIn fails the test when err's text, or any problem's value, message or hint, holds one
// of the secrets.
func noSecretIn(t *testing.T, err error, secrets ...string) {
	t.Helper()
	probs, _ := errors.AsType[clierr.Problems](err)
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if err != nil && strings.Contains(err.Error(), s) {
			t.Errorf("the error quotes a relay credential: %v", err)
		}
		for _, p := range probs {
			if strings.Contains(p.Value, s) || strings.Contains(p.Message, s) || strings.Contains(p.Hint, s) {
				t.Errorf("problem %+v quotes a relay credential", p)
			}
		}
	}
}

// rejectedRelayAddrs are relay values that are not an IP address or localhost with a port of
// 1-65535, keyed by what is wrong with them.
var rejectedRelayAddrs = map[string]string{
	"hostname":                 "relay.example.com:1080",
	"single-label hostname":    "relay:1080",
	"socks5 scheme":            "socks5://127.0.0.1:1080",
	"socks5h scheme":           "socks5h://127.0.0.1:1080",
	"http scheme":              "http://127.0.0.1:1080",
	"no port":                  "127.0.0.1",
	"empty port":               "127.0.0.1:",
	"localhost without a port": "localhost",
	"IPv6 without a port":      "[::1]",
	"IPv6 without brackets":    "::1:1080",
	"no host":                  ":1080",
	"port only":                "1080",
	"port zero":                "127.0.0.1:0",
	"port too high":            "127.0.0.1:65536",
	"localhost port zero":      "localhost:0",
	"port not a number":        "127.0.0.1:socks",
	"zone":                     "[fe80::1%en0]:1080",
	"path after the port":      "127.0.0.1:1080/",
	"credentials in the value": "user:pass@127.0.0.1:1080",
}

// acceptedRelayAddrs map accepted relay values to the address nyx uses: unmapped, with
// localhost as 127.0.0.1.
var acceptedRelayAddrs = map[string]string{
	"127.0.0.1:1080":          "127.0.0.1:1080",
	"10.0.0.5:9050":           "10.0.0.5:9050",
	"127.0.0.1:1":             "127.0.0.1:1",
	"127.0.0.1:65535":         "127.0.0.1:65535",
	"[::1]:1080":              "[::1]:1080",
	"[2001:db8::7]:1080":      "[2001:db8::7]:1080",
	"localhost:1080":          "127.0.0.1:1080",
	"localhost:65535":         "127.0.0.1:65535",
	"[::ffff:192.0.2.1]:1080": "192.0.2.1:1080",
}

// A relay is an IP address (IPv6 in brackets) or localhost, with a port of 1-65535. Anything else
// is rejected with a reason, and a scheme prefix gets the hint to drop it.
func TestParseRelay_RejectsWhatIsNotIPAndPort(t *testing.T) {
	t.Parallel()
	cases := maps.Clone(rejectedRelayAddrs)
	cases["empty"] = ""
	for name, val := range cases {
		addr, why, hint := config.ParseRelay(val)
		if why == "" {
			t.Errorf("%s: ParseRelay(%q) = %v with no reason, want it rejected", name, val, addr)
		}
		if addr.IsValid() {
			t.Errorf("%s: ParseRelay(%q) returned the address %v with its rejection", name, val, addr)
		}
		if val == "socks5://127.0.0.1:1080" && !strings.Contains(hint, "drop the socks5:// prefix") {
			t.Errorf("ParseRelay(%q) hint = %q, want it to say \"drop the socks5:// prefix\"", val, hint)
		}
	}
}

// localhost is 127.0.0.1, an IPv4-mapped IPv6 address is unmapped, and the port bounds are
// inclusive.
func TestParseRelay_AcceptsIPAndPort(t *testing.T) {
	t.Parallel()
	for val, want := range acceptedRelayAddrs {
		addr, why, hint := config.ParseRelay(val)
		if why != "" || hint != "" {
			t.Errorf("ParseRelay(%q) rejected it: %q (hint %q)", val, why, hint)
			continue
		}
		if addr != netip.MustParseAddrPort(want) {
			t.Errorf("ParseRelay(%q) = %v, want %s", val, addr, want)
		}
	}
}

// loadAndCheck runs body through Load and Check, each with the same environment, and calls fn with
// the result of each.
func loadAndCheck(t *testing.T, body string, fn func(t *testing.T, s config.Settings, err error)) {
	t.Helper()
	path, env := writeFile(t, body), relayEnv(t)
	t.Run("load", func(t *testing.T) {
		s, err := config.Load(nil, path, env)
		fn(t, s, err)
	})
	t.Run("check", func(t *testing.T) {
		s, err := config.Check([]byte(body), path, env)
		fn(t, s, err)
	})
}

// An invalid egress.socks5 in the file is a problem named egress.socks5, from Load and from Check,
// and the socks5:// prefix carries the hint to drop it.
func TestRelaySetting_RejectsInvalidAddress(t *testing.T) {
	t.Parallel()
	for name, val := range rejectedRelayAddrs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			loadAndCheck(t, relayYAML(new(val), nil, nil), func(t *testing.T, s config.Settings, err error) {
				if err == nil {
					t.Fatalf("egress.socks5 %q was accepted as %v", val, s.Relay)
				}
				probs := relayProblems(t, err)
				if len(probs) == 0 || probs[0].Name != "egress.socks5" {
					t.Fatalf("egress.socks5 %q: problems %+v, want one named egress.socks5", val, probs)
				}
				if !strings.Contains(probs[0].Message, "egress.socks5") {
					t.Errorf("egress.socks5 %q: message %q does not name the setting", val, probs[0].Message)
				}
				if val == "socks5://127.0.0.1:1080" && !strings.Contains(probs[0].Hint, "drop the socks5:// prefix") {
					t.Errorf("egress.socks5 %q: hint %q, want \"drop the socks5:// prefix\"", val, probs[0].Hint)
				}
				if code := (clierr.Problems{probs[0]}).Usage("").Code; code != clierr.InvalidInput {
					t.Errorf("egress.socks5 %q: code %s, want %s", val, code, clierr.InvalidInput)
				}
			})
		})
	}
}

// An invalid relay address beside valid credentials names neither credential in the error.
func TestRelaySetting_InvalidAddressQuotesNoCredential(t *testing.T) {
	t.Parallel()
	user, pass := "relay-user-Kq7", "relay-pass-Wx3"
	loadAndCheck(t, relayYAML(new("relay.example.com:1080"), new(user), new(pass)), func(t *testing.T, _ config.Settings, err error) {
		if err == nil {
			t.Fatal("a hostname relay was accepted")
		}
		if probs := relayProblems(t, err); len(probs) != 1 || probs[0].Name != "egress.socks5" {
			t.Errorf("problems %+v, want one, named egress.socks5", probs)
		}
		noSecretIn(t, err, user, pass)
	})
}

// A valid egress.socks5 fills Settings.Relay with the normalised address and the credentials.
func TestRelaySetting_FillsSettings(t *testing.T) {
	t.Parallel()
	for val, want := range acceptedRelayAddrs {
		t.Run(val, func(t *testing.T) {
			t.Parallel()
			loadAndCheck(t, relayYAML(new(val), nil, nil), func(t *testing.T, s config.Settings, err error) {
				if err != nil {
					t.Fatalf("egress.socks5 %q: %v", val, err)
				}
				if s.Relay != (config.Relay{Addr: netip.MustParseAddrPort(want)}) {
					t.Errorf("egress.socks5 %q: Relay = %+v, want %s with no credentials", val, s.Relay, want)
				}
			})
		})
	}
	loadAndCheck(t, relayYAML(new("localhost:1080"), new("alice"), new("s3cret")), func(t *testing.T, s config.Settings, err error) {
		if err != nil {
			t.Fatal(err)
		}
		if s.Relay.Addr != netip.MustParseAddrPort("127.0.0.1:1080") || s.Relay.Username != "alice" || s.Relay.Password.Reveal() != "s3cret" {
			t.Errorf("Relay = %v user %q password %q, want 127.0.0.1:1080 alice s3cret", s.Relay.Addr, s.Relay.Username, s.Relay.Password.Reveal())
		}
	})
}

// Without egress.socks5 there is no relay.
func TestRelaySetting_UnsetIsNoRelay(t *testing.T) {
	t.Parallel()
	loadAndCheck(t, "concurrency: 3\n", func(t *testing.T, s config.Settings, err error) {
		if err != nil {
			t.Fatal(err)
		}
		if s.Relay != (config.Relay{}) || s.Relay.Set() {
			t.Errorf("Relay = %+v, want none", s.Relay)
		}
	})
}

// relayCredentialCase is a config file's relay settings whose credentials are rejected.
type relayCredentialCase struct {
	name             string
	addr, user, pass *string
}

// rejectedRelayCredentials are credentials that are rejected, with egress.socks5 set and without
// it: only one of the two, either present but empty, or either longer than 255 bytes.
func rejectedRelayCredentials() []relayCredentialCase {
	long := strings.Repeat("u", 256)
	longPass := strings.Repeat("p", 256)
	var out []relayCredentialCase
	for _, addr := range []*string{new("127.0.0.1:1080"), nil} {
		with := "with a relay"
		if addr == nil {
			with = "without a relay"
		}
		out = append(out,
			relayCredentialCase{"username only " + with, addr, new("relay-user-Kq7"), nil},
			relayCredentialCase{"password only " + with, addr, nil, new("relay-pass-Wx3")},
			relayCredentialCase{"empty username " + with, addr, new(""), new("relay-pass-Wx3")},
			relayCredentialCase{"empty password " + with, addr, new("relay-user-Kq7"), new("")},
			relayCredentialCase{"both empty " + with, addr, new(""), new("")},
			relayCredentialCase{"256-byte username " + with, addr, new(long), new("relay-pass-Wx3")},
			relayCredentialCase{"256-byte password " + with, addr, new("relay-user-Kq7"), new(longPass)},
		)
	}
	return out
}

// secrets are the credentials c sets.
func (c relayCredentialCase) secrets() []string {
	var out []string
	for _, v := range []*string{c.user, c.pass} {
		if v != nil {
			out = append(out, *v)
		}
	}
	return out
}

// credentialProblems fails the test unless err holds a problem for the relay credentials, each
// named for a credential with "" as its value, and quotes no credential.
func credentialProblems(t *testing.T, err error, c relayCredentialCase) {
	t.Helper()
	probs := relayProblems(t, err)
	if len(probs) == 0 {
		t.Errorf("%s: no problem for the relay credentials in %v", c.name, err)
	}
	for _, p := range probs {
		if p.Name != "egress.socks5_username" && p.Name != "egress.socks5_password" {
			t.Errorf("%s: problem %+v is not named for a credential", c.name, p)
		}
		if p.Value != "" {
			t.Errorf("%s: problem %s has the value %q, want \"\"", c.name, p.Name, p.Value)
		}
	}
	noSecretIn(t, err, c.secrets()...)
}

// Relay credentials are both set, non-empty and at most 255 bytes, whether or not egress.socks5 is
// set. A credential problem gives "" as its value and never quotes a credential.
func TestRelaySetting_RejectsInvalidCredentials(t *testing.T) {
	t.Parallel()
	for _, c := range rejectedRelayCredentials() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			loadAndCheck(t, relayYAML(c.addr, c.user, c.pass), func(t *testing.T, s config.Settings, err error) {
				if err == nil {
					t.Fatalf("accepted, with Relay %+v", s.Relay)
				}
				credentialProblems(t, err, c)
			})
		})
	}
}

// Credentials of 255 bytes each are accepted and kept.
func TestRelaySetting_Accepts255ByteCredentials(t *testing.T) {
	t.Parallel()
	user, pass := strings.Repeat("u", 255), strings.Repeat("p", 255)
	loadAndCheck(t, relayYAML(new("127.0.0.1:1080"), new(user), new(pass)), func(t *testing.T, s config.Settings, err error) {
		if err != nil {
			t.Fatal(err)
		}
		if s.Relay.Username != user || s.Relay.Password.Reveal() != pass {
			t.Errorf("credentials of %d and %d bytes were not kept", len(s.Relay.Username), len(s.Relay.Password.Reveal()))
		}
	})
}

// Valid credentials without egress.socks5 are accepted and ignored: there is no relay.
func TestRelaySetting_CredentialsWithoutRelayAreIgnored(t *testing.T) {
	t.Parallel()
	loadAndCheck(t, relayYAML(nil, new("alice"), new("s3cret")), func(t *testing.T, s config.Settings, err error) {
		if err != nil {
			t.Fatal(err)
		}
		if s.Relay != (config.Relay{}) {
			t.Errorf("Relay = %+v, want none", s.Relay)
		}
	})
}

// A key under egress other than the three relay settings is still an unknown key.
func TestRelaySetting_UnknownEgressKeyIsRejected(t *testing.T) {
	t.Parallel()
	body := relayYAML(new("127.0.0.1:1080"), nil, nil) + "  socks4: \"127.0.0.1:1080\"\n"
	loadAndCheck(t, body, func(t *testing.T, _ config.Settings, err error) {
		if err == nil || !strings.Contains(err.Error(), "socks4") {
			t.Errorf("egress.socks4: error %v, want it rejected as an unknown key", err)
		}
	})
	loadAndCheck(t, relayYAML(new("127.0.0.1:1080"), nil, nil), func(t *testing.T, _ config.Settings, err error) {
		if err != nil {
			t.Errorf("egress.socks5 alone: %v", err)
		}
	})
}

// viper's IsSet is true for a key present with an empty value and false for a missing one, which
// is how an empty credential is told from an unset one.
func TestViperIsSetSeesAnEmptyValue(t *testing.T) {
	t.Parallel()
	v := viper.New()
	v.SetConfigType("yaml")
	if err := v.ReadConfig(bytes.NewReader([]byte(relayYAML(nil, nil, new(""))))); err != nil {
		t.Fatal(err)
	}
	if !v.IsSet("egress.socks5_password") {
		t.Error("IsSet is false for a key present with an empty value")
	}
	if v.IsSet("egress.socks5_username") {
		t.Error("IsSet is true for a missing key")
	}
}

// defaultConfig writes body to the default config path of a fresh environment and returns both.
func defaultConfig(t *testing.T, body string) (string, config.Env) {
	t.Helper()
	xdg := t.TempDir()
	env := config.Env{"HOME=" + t.TempDir(), "XDG_CONFIG_HOME=" + xdg}
	path := config.DefaultConfigPath(env)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, env
}

// loadRelayFails fails the test unless LoadRelay gives an error that is a clierr.Problems and
// quotes neither secret.
func loadRelayFails(t *testing.T, what, path string, explicit bool, env config.Env, secrets ...string) {
	t.Helper()
	r, err := config.LoadRelay(path, explicit, env)
	if err == nil {
		t.Errorf("%s: LoadRelay gave %+v and no error", what, r)
		return
	}
	if probs, ok := errors.AsType[clierr.Problems](err); !ok || len(probs) == 0 {
		t.Errorf("%s: error %v (%T) is not a clierr.Problems", what, err, err)
	}
	noSecretIn(t, err, secrets...)
}

// With no file at the default path there is no relay and no error; a file there is read.
func TestLoadRelay_DefaultFile(t *testing.T) {
	t.Parallel()
	env := relayEnv(t)
	r, err := config.LoadRelay(config.DefaultConfigPath(env), false, env)
	if err != nil || r != (config.Relay{}) {
		t.Errorf("no default file: %+v, %v; want no relay and no error", r, err)
	}

	path, env := defaultConfig(t, relayYAML(new("localhost:1080"), new("alice"), new("s3cret")))
	r, err = config.LoadRelay(path, false, env)
	if err != nil {
		t.Fatalf("default file: %v", err)
	}
	if r.Addr != netip.MustParseAddrPort("127.0.0.1:1080") || r.Username != "alice" || r.Password.Reveal() != "s3cret" {
		t.Errorf("default file: Relay %v user %q password %q, want 127.0.0.1:1080 alice s3cret", r.Addr, r.Username, r.Password.Reveal())
	}
}

// A file named explicitly is read, and its relay returned.
func TestLoadRelay_ExplicitFile(t *testing.T) {
	t.Parallel()
	path := writeFile(t, relayYAML(new("[::ffff:192.0.2.1]:1080"), nil, nil))
	r, err := config.LoadRelay(path, true, relayEnv(t))
	if err != nil || r != (config.Relay{Addr: netip.MustParseAddrPort("192.0.2.1:1080")}) {
		t.Errorf("Relay %+v, %v; want 192.0.2.1:1080 with no credentials", r, err)
	}
}

// An explicit file that is missing, unreadable or unparseable, or holds an invalid relay value, is
// a problem that quotes no credential.
func TestLoadRelay_FileProblems(t *testing.T) {
	t.Parallel()
	env := relayEnv(t)
	user, pass := "relay-user-Kq7", "relay-pass-Wx3"

	loadRelayFails(t, "explicit missing file", filepath.Join(t.TempDir(), "absent.yaml"), true, env)
	loadRelayFails(t, "a directory", t.TempDir(), true, env)

	unreadable := writeFile(t, relayYAML(new("127.0.0.1:1080"), new(user), new(pass)))
	if err := os.Chmod(unreadable, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(unreadable); err == nil {
		t.Log("a file with no permissions is still readable here (running as root?); skipped that case")
	} else {
		loadRelayFails(t, "unreadable file", unreadable, true, env, user, pass)
	}

	unparseable := "egress:\n  socks5: \"127.0.0.1:1080\"\n  socks5_username: " + user + "\n  socks5_password: \"" + pass + "\n  bad: [\n"
	loadRelayFails(t, "unparseable file", writeFile(t, unparseable), true, env, user, pass)
	path, denv := defaultConfig(t, unparseable)
	loadRelayFails(t, "unparseable default file", path, false, denv, user, pass)

	for _, val := range []string{"relay.example.com:1080", "socks5://127.0.0.1:1080", "127.0.0.1:0", "[fe80::1%en0]:1080"} {
		loadRelayFails(t, "egress.socks5 "+val, writeFile(t, relayYAML(new(val), new(user), new(pass))), true, env, user, pass)
	}
	path, denv = defaultConfig(t, relayYAML(new("relay.example.com:1080"), nil, nil))
	loadRelayFails(t, "invalid relay in the default file", path, false, denv)

	_, err := config.LoadRelay(writeFile(t, relayYAML(new("socks5://127.0.0.1:1080"), nil, nil)), true, env)
	if probs, ok := errors.AsType[clierr.Problems](err); ok && (len(probs) == 0 || probs[0].Name != "egress.socks5" || !strings.Contains(probs[0].Hint, "drop the socks5:// prefix")) {
		t.Errorf("socks5:// prefix: problems %+v, want one named egress.socks5 with the hint to drop the prefix", probs)
	}
}

// A relay setting that is a list or section, or an egress that is not a section, is a problem for
// LoadRelay and LoadNetwork, as it is for Load, rather than no relay.
func TestLoadRelay_RejectsMisshapenRelay(t *testing.T) {
	t.Parallel()
	env := relayEnv(t)
	for _, body := range []string{
		"egress:\n  socks5: [\"127.0.0.1:1080\"]\n",
		"egress:\n  socks5:\n    host: 127.0.0.1\n",
		"egress: 127.0.0.1:1080\n",
		"egress:\n  socks5: 127.0.0.1:1080\n  socks5_username: [alice]\n  socks5_password: s3cret\n",
	} {
		path := writeFile(t, body)
		loadRelayFails(t, body, path, true, env, "s3cret")
		if n, err := config.LoadNetwork(path, true, env); err == nil {
			t.Errorf("%q: LoadNetwork gave %+v and no error", body, n)
		}
	}
}

// Every other setting, unknown keys and invalid values included, is ignored.
func TestLoadRelay_IgnoresOtherSettings(t *testing.T) {
	t.Parallel()
	body := "bogus: 1\nports: nonsense\nconcurrency: lots\nrate:\n  dns: -1\noutput_dir: \"\"\n" +
		"wordlist: /no/such/wordlist.txt\nskip: [none, dns]\n" +
		relayYAML(new("127.0.0.1:1080"), new("alice"), new("s3cret")) + "  socks4: whatever\n"
	r, err := config.LoadRelay(writeFile(t, body), true, relayEnv(t))
	if err != nil {
		t.Fatalf("LoadRelay: %v", err)
	}
	if r.Addr != netip.MustParseAddrPort("127.0.0.1:1080") || r.Username != "alice" || r.Password.Reveal() != "s3cret" {
		t.Errorf("Relay %v user %q password %q, want 127.0.0.1:1080 alice s3cret", r.Addr, r.Username, r.Password.Reveal())
	}
}

// LoadRelay checks the credentials as Load does: the same rejections, a "" value in each
// problem, no credential quoted, and valid credentials without a relay ignored.
func TestLoadRelay_Credentials(t *testing.T) {
	t.Parallel()
	env := relayEnv(t)
	for _, c := range rejectedRelayCredentials() {
		r, err := config.LoadRelay(writeFile(t, relayYAML(c.addr, c.user, c.pass)), true, env)
		if err == nil {
			t.Errorf("%s: LoadRelay gave %+v and no error", c.name, r)
			continue
		}
		credentialProblems(t, err, c)
	}

	r, err := config.LoadRelay(writeFile(t, relayYAML(nil, new("alice"), new("s3cret"))), true, env)
	if err != nil || r != (config.Relay{}) {
		t.Errorf("credentials without a relay: %+v, %v; want no relay and no error", r, err)
	}
	user, pass := strings.Repeat("u", 255), strings.Repeat("p", 255)
	r, err = config.LoadRelay(writeFile(t, relayYAML(new("127.0.0.1:1080"), new(user), new(pass))), true, env)
	if err != nil || r.Username != user || r.Password.Reveal() != pass {
		t.Errorf("255-byte credentials: %d and %d bytes, %v; want both kept", len(r.Username), len(r.Password.Reveal()), err)
	}
}

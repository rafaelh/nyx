package config_test

import (
	"bytes"
	"encoding/pem"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// sourcesYAML is a config file whose sources section holds lines, each indented under sources.
func sourcesYAML(lines ...string) string {
	var b strings.Builder
	b.WriteString("sources:\n")
	for _, l := range lines {
		b.WriteString("  " + l + "\n")
	}
	return b.String()
}

// baseURLsYAML is a config file whose sources.base_urls maps each key to its value, both quoted, in
// the order given as key, value pairs.
func baseURLsYAML(pairs ...string) string {
	lines := []string{"base_urls:"}
	for i := 0; i+1 < len(pairs); i += 2 {
		lines = append(lines, "  "+strconv.Quote(pairs[i])+": "+strconv.Quote(pairs[i+1]))
	}
	return sourcesYAML(lines...)
}

// caFileYAML is a config file whose sources.ca_file is path, quoted.
func caFileYAML(path string) string {
	return sourcesYAML("ca_file: " + strconv.Quote(path))
}

// sourcesEnv is an environment whose home is home and holds no config file.
func sourcesEnv(home string) config.Env {
	return config.Env{"HOME=" + home, "XDG_CONFIG_HOME="}
}

// eachSourcesLoader runs body through Load, Check and LoadNetwork (with the file named
// explicitly), each with env, and calls fn with the sources settings and the error of each.
func eachSourcesLoader(t *testing.T, body string, env config.Env, fn func(t *testing.T, s config.Sources, err error)) {
	t.Helper()
	path := writeFile(t, body)
	t.Run("load", func(t *testing.T) {
		s, err := config.Load(nil, path, env)
		fn(t, s.Sources, err)
	})
	t.Run("check", func(t *testing.T) {
		s, err := config.Check([]byte(body), path, env)
		fn(t, s.Sources, err)
	})
	t.Run("loadnetwork", func(t *testing.T) {
		n, err := config.LoadNetwork(path, true, env)
		fn(t, n.Sources, err)
	})
}

// isSourcesName reports whether a problem's name is sources or a key under it.
func isSourcesName(name string) bool {
	return name == "sources" || strings.HasPrefix(name, "sources.")
}

// sourcesProblems are the problems err carries. It fails the test when err is not a
// clierr.Problems, or when any problem is not named sources or sources.<key>: a file whose only
// fault is in its sources section has no whole-file (config) problem, and no unnamed one, so
// setup still opens it.
func sourcesProblems(t *testing.T, err error) clierr.Problems {
	t.Helper()
	probs, ok := errors.AsType[clierr.Problems](err)
	if !ok {
		t.Fatalf("error %v (%T) is not a clierr.Problems", err, err)
	}
	for _, p := range probs {
		if !isSourcesName(p.Name) {
			t.Errorf("problem %+v is not named sources or sources.<key>", p)
		}
	}
	return probs
}

// problemNamed is the first of probs named name. It fails the test when there is none.
func problemNamed(t *testing.T, probs clierr.Problems, name string) clierr.Problem {
	t.Helper()
	i := slices.IndexFunc(probs, func(p clierr.Problem) bool { return p.Name == name })
	if i < 0 {
		t.Fatalf("problems %+v, want one named %s", probs, name)
	}
	return probs[i]
}

// quotesNone fails the test when err's text, or any problem's value, message or hint, holds one
// of words.
func quotesNone(t *testing.T, err error, words ...string) {
	t.Helper()
	probs, _ := errors.AsType[clierr.Problems](err)
	for _, w := range words {
		if err != nil && strings.Contains(err.Error(), w) {
			t.Errorf("the error quotes %q: %v", w, err)
		}
		for _, p := range probs {
			if strings.Contains(p.Value, w) || strings.Contains(p.Message, w) || strings.Contains(p.Hint, w) {
				t.Errorf("problem %+v quotes %q", p, w)
			}
		}
	}
}

// writeBytes writes data to a new file named name in a temporary directory and returns its path.
func writeBytes(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// pemBlock is one PEM block of type typ holding body.
func pemBlock(typ string, body []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: body})
}

// sourcesAccepted is a valid sources section and the settings it gives.
type sourcesAccepted struct {
	name string
	body string
	want map[string]string
}

func acceptedBaseURLs() []sourcesAccepted {
	one := func(name, val, want string) sourcesAccepted {
		return sourcesAccepted{name, baseURLsYAML("api.shodan.io", val), map[string]string{"api.shodan.io": want}}
	}
	return []sourcesAccepted{
		one("https name", "https://broker.example", "https://broker.example"),
		one("https name with a lone trailing slash", "https://broker.example/", "https://broker.example"),
		one("https name lowercased with its trailing dot dropped", "https://Broker.EXAMPLE.", "https://broker.example"),
		one("https name with an explicit port", "https://broker.example:8443", "https://broker.example:8443"),
		one("https name with the default port written", "https://broker.example:443", "https://broker.example:443"),
		one("port with a leading zero", "https://broker.example:0443", "https://broker.example:443"),
		one("port 1", "https://broker.example:1", "https://broker.example:1"),
		one("port 65535", "https://broker.example:65535", "https://broker.example:65535"),
		one("https IPv4", "https://192.0.2.10", "https://192.0.2.10"),
		one("https bracketed IPv6 with a port and a trailing slash", "https://[2001:db8::1]:8443/", "https://[2001:db8::1]:8443"),
		one("https bracketed IPv6 lowercased", "https://[2001:DB8::1]", "https://[2001:db8::1]"),
		one("http localhost", "http://localhost", "http://localhost"),
		one("http LOCALHOST with a trailing dot", "http://LOCALHOST.", "http://localhost"),
		one("http localhost with a port and a slash", "http://localhost:8080/", "http://localhost:8080"),
		one("http 127.0.0.1", "http://127.0.0.1:8080", "http://127.0.0.1:8080"),
		one("http elsewhere in 127.0.0.0/8", "http://127.0.0.5", "http://127.0.0.5"),
		one("http IPv4-mapped loopback", "http://[::ffff:127.0.0.1]", "http://[::ffff:127.0.0.1]"),
		one("http ::1 with a port", "http://[::1]:8080", "http://[::1]:8080"),
		one("https localhost", "https://localhost:8443", "https://localhost:8443"),
		{
			"a declared host and a pattern-matched host",
			baseURLsYAML("api.shodan.io", "https://shodan.broker.example", "s3.eu-west-1.amazonaws.com", "https://s3.broker.example"),
			map[string]string{"api.shodan.io": "https://shodan.broker.example", "s3.eu-west-1.amazonaws.com": "https://s3.broker.example"},
		},
		{
			"a key in capitals with a trailing dot",
			baseURLsYAML("S3.EU-WEST-1.amazonaws.com.", "https://s3.broker.example"),
			map[string]string{"s3.eu-west-1.amazonaws.com": "https://s3.broker.example"},
		},
		{
			"a section and key written in capitals",
			"Sources:\n  BASE_URLS:\n    \"api.shodan.io\": \"https://broker.example\"\n",
			map[string]string{"api.shodan.io": "https://broker.example"},
		},
		{
			"unquoted keys and values",
			"sources:\n  base_urls:\n    api.shodan.io: https://broker.example:0443/\n",
			map[string]string{"api.shodan.io": "https://broker.example:443"},
		},
	}
}

// Each accepted base URL is stored against its normalised source hostname as scheme://host[:port]:
// the host lowercased without a trailing dot, an IPv6 literal still in brackets, the port without
// leading zeros, and no trailing slash. Load, Check and LoadNetwork give the same.
func TestSourcesSetting_AcceptsBaseURLs(t *testing.T) {
	t.Parallel()
	for _, c := range acceptedBaseURLs() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			eachSourcesLoader(t, c.body, relayEnv(t), func(t *testing.T, s config.Sources, err error) {
				if err != nil {
					t.Fatalf("%q: %v", c.body, err)
				}
				if !maps.Equal(s.BaseURLs, c.want) || len(s.BaseURLs) != len(c.want) {
					t.Errorf("%q: BaseURLs = %v, want %v", c.body, s.BaseURLs, c.want)
				}
				if s.CAFile != "" || len(s.CAs) != 0 {
					t.Errorf("%q: CAFile %q with %d CAs, want none", c.body, s.CAFile, len(s.CAs))
				}
			})
		})
	}
}

// Without a sources section, or with an empty one, the sources settings are the default: no
// broker and no extra CA. An empty ca_file is unset.
func TestSourcesSetting_AbsentIsDefault(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"no sources section": "concurrency: 3\n",
		"empty file":         "",
		"empty mapping":      "sources: {}\n",
		"empty base_urls":    sourcesYAML("base_urls: {}"),
		"empty ca_file":      sourcesYAML(`ca_file: ""`),
		"both empty":         sourcesYAML("base_urls: {}", `ca_file: ""`),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			eachSourcesLoader(t, body, relayEnv(t), func(t *testing.T, s config.Sources, err error) {
				if err != nil {
					t.Fatalf("%q: %v", body, err)
				}
				if len(s.BaseURLs) != 0 || s.CAFile != "" || len(s.CAs) != 0 {
					t.Errorf("%q: Sources = %+v, want the default", body, s)
				}
			})
		})
	}
}

// caCase is a CA file that is accepted: its content, and the CAs whose certificates it holds.
type caCase struct {
	name    string
	content func(t *testing.T) ([]byte, []*egresstest.CA)
}

// A CA file holding one or more certificates is accepted, and any other PEM block type in it is
// ignored. CAFile is the path as written and CAs are its certificates, in the file's order.
func TestSourcesSetting_AcceptsCAFile(t *testing.T) {
	t.Parallel()
	for _, c := range []caCase{
		{"one certificate", func(t *testing.T) ([]byte, []*egresstest.CA) {
			ca := egresstest.NewCA(t)
			return ca.PEM(), []*egresstest.CA{ca}
		}},
		{"a certificate and a private key block", func(t *testing.T) ([]byte, []*egresstest.CA) {
			ca := egresstest.NewCA(t)
			return append(ca.PEM(), pemBlock("PRIVATE KEY", []byte("not a key nyx reads"))...), []*egresstest.CA{ca}
		}},
		{"a private key block before the certificate", func(t *testing.T) ([]byte, []*egresstest.CA) {
			ca := egresstest.NewCA(t)
			return append(pemBlock("EC PRIVATE KEY", []byte("not a key nyx reads")), ca.PEM()...), []*egresstest.CA{ca}
		}},
		{"two certificates", func(t *testing.T) ([]byte, []*egresstest.CA) {
			a, b := egresstest.NewCA(t), egresstest.NewCA(t)
			return append(a.PEM(), b.PEM()...), []*egresstest.CA{a, b}
		}},
		{"text around the certificate", func(t *testing.T) ([]byte, []*egresstest.CA) {
			ca := egresstest.NewCA(t)
			return append(append([]byte("subject=nyx test CA\n"), ca.PEM()...), "trailing notes\n"...), []*egresstest.CA{ca}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			content, want := c.content(t)
			path := writeBytes(t, "ca.pem", content)
			eachSourcesLoader(t, caFileYAML(path), relayEnv(t), func(t *testing.T, s config.Sources, err error) {
				if err != nil {
					t.Fatal(err)
				}
				if s.CAFile != path {
					t.Errorf("CAFile = %q, want %q", s.CAFile, path)
				}
				assertCAs(t, s, want)
				if len(s.BaseURLs) != 0 {
					t.Errorf("BaseURLs = %v, want none", s.BaseURLs)
				}
			})
		})
	}
}

// assertCAs fails the test unless s.CAs are exactly want's certificates, in order.
func assertCAs(t *testing.T, s config.Sources, want []*egresstest.CA) {
	t.Helper()
	if len(s.CAs) != len(want) {
		t.Fatalf("%d CAs, want %d", len(s.CAs), len(want))
	}
	for i, ca := range want {
		if s.CAs[i] == nil || !bytes.Equal(s.CAs[i].Raw, ca.Cert.Raw) {
			t.Errorf("CA %d is not the certificate in the file", i)
		}
	}
}

// A leading ~ in ca_file is the home directory the environment names, as in other path settings,
// and CAFile holds the expanded path.
func TestSourcesSetting_CAFileExpandsHome(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	ca := egresstest.NewCA(t)
	if err := os.WriteFile(filepath.Join(home, "ca.pem"), ca.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	eachSourcesLoader(t, caFileYAML("~/ca.pem"), sourcesEnv(home), func(t *testing.T, s config.Sources, err error) {
		if err != nil {
			t.Fatal(err)
		}
		if want := filepath.Join(home, "ca.pem"); s.CAFile != want {
			t.Errorf("CAFile = %q, want %q", s.CAFile, want)
		}
		assertCAs(t, s, []*egresstest.CA{ca})
	})
}

// A relative ca_file is read from the working directory, not the config file's directory, as for
// other path settings. It changes the working directory, so it runs alone.
func TestSourcesSetting_RelativeCAFileIsFromTheWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	ca := egresstest.NewCA(t)
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), ca.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	eachSourcesLoader(t, caFileYAML("ca.pem"), sourcesEnv(t.TempDir()), func(t *testing.T, s config.Sources, err error) {
		if err != nil {
			t.Fatal(err)
		}
		if s.CAFile != "ca.pem" {
			t.Errorf("CAFile = %q, want %q as written", s.CAFile, "ca.pem")
		}
		assertCAs(t, s, []*egresstest.CA{ca})
	})
}

// sourcesRejected is an invalid sources section: the key its problem names, text the message must
// hold beside the key ("" for none), and words no problem may quote.
type sourcesRejected struct {
	name    string
	body    string
	key     string
	message []string
	never   []string
}

// rejectedBaseURL is a sources section mapping api.shodan.io to val, rejected under
// sources.base_urls with a message that names the hostname and quotes val.
func rejectedBaseURL(name, val string) sourcesRejected {
	return sourcesRejected{name, baseURLsYAML("api.shodan.io", val), "sources.base_urls", []string{"api.shodan.io", strconv.Quote(val)}, nil}
}

// rejectedSecretURL is a sources section mapping api.shodan.io to val, which holds an @, rejected
// under sources.base_urls with a message that names the hostname but quotes none of never.
func rejectedSecretURL(name, val string, never ...string) sourcesRejected {
	return sourcesRejected{name, baseURLsYAML("api.shodan.io", val), "sources.base_urls", []string{"api.shodan.io"}, never}
}

func rejectedSourcesSections() []sourcesRejected {
	return []sourcesRejected{
		// Not scheme://host[:port] with at most a lone trailing slash.
		rejectedBaseURL("empty", ""),
		rejectedBaseURL("no scheme", "broker.example"),
		rejectedBaseURL("no host", "https://"),
		rejectedBaseURL("no host with a slash", "https:///"),
		rejectedBaseURL("no host with a port", "https://:443"),
		rejectedBaseURL("opaque", "https:broker.example"),
		rejectedBaseURL("a path", "https://broker.example/v1"),
		rejectedBaseURL("a path of two slashes", "https://broker.example//"),
		rejectedBaseURL("a lone ?", "https://broker.example?"),
		rejectedBaseURL("a lone ? after a slash", "https://broker.example/?"),
		rejectedBaseURL("a lone #", "https://broker.example#"),
		rejectedBaseURL("a lone # after a slash", "https://broker.example/#"),
		rejectedBaseURL("a query", "https://broker.example/?a=1"),
		rejectedBaseURL("a fragment", "https://broker.example/#part"),
		rejectedSecretURL("a username and password", "https://brokeruser:brokerpass@broker.example", "brokeruser", "brokerpass"),
		rejectedSecretURL("a username", "https://brokeruser@broker.example", "brokeruser"),
		rejectedSecretURL("a password only", "https://:brokerpass@broker.example", "brokerpass"),
		rejectedSecretURL("a username over http to localhost", "http://brokeruser:brokerpass@localhost:8080", "brokeruser", "brokerpass"),

		// The port.
		rejectedBaseURL("port 0", "https://broker.example:0"),
		rejectedBaseURL("port 65536", "https://broker.example:65536"),
		rejectedBaseURL("an empty port", "https://broker.example:"),
		rejectedBaseURL("an empty port with a slash", "https://broker.example:/"),
		rejectedBaseURL("a port that is not a number", "https://broker.example:https"),
		rejectedBaseURL("IPv6 port 0", "https://[2001:db8::1]:0"),

		// The scheme.
		rejectedBaseURL("ftp", "ftp://broker.example"),
		rejectedBaseURL("socks5", "socks5://127.0.0.1:1080"),
		{"http to a name", baseURLsYAML("api.shodan.io", "http://b.example"), "sources.base_urls",
			[]string{`sources.base_urls: api.shodan.io: invalid value "http://b.example": http is allowed only to a loopback host`}, nil},
		rejectedBaseURL("http to 10.0.0.1", "http://10.0.0.1"),
		rejectedBaseURL("http to 10.0.0.1 with a port", "http://10.0.0.1:8080"),
		rejectedBaseURL("http to a name that starts with localhost", "http://localhost.example"),
		rejectedBaseURL("http to a name under localhost", "http://broker.localhost"),
		rejectedBaseURL("http to a name that starts with 127", "http://127.0.0.1.example"),
		rejectedBaseURL("http to 128.0.0.1", "http://128.0.0.1"),
		rejectedBaseURL("http to 0.0.0.0", "http://0.0.0.0"),
		rejectedBaseURL("http to ::2", "http://[::2]"),
		rejectedBaseURL("http to ::", "http://[::]"),
		rejectedBaseURL("http to an IPv4-mapped address outside loopback", "http://[::ffff:10.0.0.1]"),

		// The keys.
		{"an empty key", baseURLsYAML("", "https://broker.example"), "sources.base_urls", nil, nil},
		{"a pattern key", baseURLsYAML("*.blob.core.windows.net", "https://broker.example"), "sources.base_urls", []string{"*.blob.core.windows.net"}, nil},
		{"a lone * key", baseURLsYAML("*", "https://broker.example"), "sources.base_urls", nil, nil},
		{"a * inside a key", baseURLsYAML("s3.*.amazonaws.com", "https://broker.example"), "sources.base_urls", []string{"s3.*.amazonaws.com"}, nil},
		{"keys differing in case", baseURLsYAML("api.shodan.io", "https://a.broker.example", "API.Shodan.io", "https://b.broker.example"),
			"sources.base_urls", nil, nil},
		{"keys differing in case with the same value", baseURLsYAML("api.shodan.io", "https://broker.example", "API.SHODAN.IO", "https://broker.example"),
			"sources.base_urls", nil, nil},
		{"keys differing in a trailing dot", baseURLsYAML("api.shodan.io", "https://a.broker.example", "api.shodan.io.", "https://b.broker.example"),
			"sources.base_urls", nil, nil},
		{"a number key", sourcesYAML("base_urls:", `  443: "https://broker.example"`), "sources.base_urls", nil, nil},

		// Values that are not strings.
		{"a number value", sourcesYAML("base_urls:", "  api.shodan.io: 443"), "sources.base_urls", nil, nil},
		{"a list value", sourcesYAML("base_urls:", `  api.shodan.io: ["https://broker.example"]`), "sources.base_urls", nil, nil},
		{"a mapping value", sourcesYAML("base_urls:", `  api.shodan.io: {url: "https://broker.example"}`), "sources.base_urls", nil, nil},
		{"base_urls a string", sourcesYAML(`base_urls: "https://broker.example"`), "sources.base_urls", nil, nil},
		{"base_urls a list", sourcesYAML(`base_urls: ["https://broker.example"]`), "sources.base_urls", nil, nil},
		{"ca_file a list", sourcesYAML(`ca_file: ["/etc/ca.pem"]`), "sources.ca_file", nil, nil},
		{"ca_file a mapping", sourcesYAML(`ca_file: {path: "/etc/ca.pem"}`), "sources.ca_file", nil, nil},

		// Unknown keys, and section and key names read case-insensitively.
		{"an unknown key", sourcesYAML(`base_url: {"api.shodan.io": "https://broker.example"}`), "sources.base_url", nil, nil},
		{"another unknown key", sourcesYAML("insecure: true"), "sources.insecure", nil, nil},
		{"an unknown key under Sources", "Sources:\n  bogus: 1\n", "sources.bogus", nil, nil},
		{"an invalid value under Sources", "Sources:\n  base_urls:\n    \"api.shodan.io\": \"http://b.example\"\n",
			"sources.base_urls", []string{"api.shodan.io", `"http://b.example"`}, nil},
		{"an invalid value under BASE_URLS", sourcesYAML("BASE_URLS:", `  "api.shodan.io": "http://b.example"`),
			"sources.base_urls", []string{"api.shodan.io", `"http://b.example"`}, nil},
		{"a missing file under CA_FILE", sourcesYAML(`CA_FILE: "/no/such/nyx-ca.pem"`), "sources.ca_file", []string{"/no/such/nyx-ca.pem"}, nil},
		{"base_urls written twice in different case",
			sourcesYAML("base_urls:", `  "api.shodan.io": "https://a.broker.example"`, "BASE_URLS:", `  "api.censys.io": "https://b.broker.example"`),
			"sources.base_urls", []string{`"base_urls"`, `"BASE_URLS"`}, nil},
		{"ca_file written twice in different case", sourcesYAML(`ca_file: ""`, `CA_FILE: ""`),
			"sources.ca_file", []string{`"ca_file"`, `"CA_FILE"`}, nil},
		{"sources written twice in different case", "sources:\n  ca_file: \"\"\nSources:\n  base_urls: {}\n",
			"sources", []string{`"sources"`, `"Sources"`}, nil},

		// sources that is not a mapping.
		{"sources a string", "sources: \"https://broker.example\"\n", "sources", nil, nil},
		{"sources a number", "sources: 5\n", "sources", nil, nil},
		{"sources a list", "sources: [\"https://broker.example\"]\n", "sources", nil, nil},
		{"sources true", "sources: true\n", "sources", nil, nil},
	}
}

// Every rejected form is an INVALID_INPUT problem named for its key (sources, or sources.<key>)
// whose message names the key, from Load, Check and LoadNetwork alike. No whole-file problem is
// added, so setup still opens the file. A base URL holding an @ is never quoted, so neither a
// username nor a password reaches the message; any other base URL is quoted.
func TestSourcesSetting_Rejects(t *testing.T) {
	t.Parallel()
	for _, c := range rejectedSourcesSections() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			eachSourcesLoader(t, c.body, relayEnv(t), func(t *testing.T, s config.Sources, err error) {
				if err == nil {
					t.Fatalf("%q was accepted as %+v", c.body, s)
				}
				quotesNone(t, err, c.never...)
				p := problemNamed(t, sourcesProblems(t, err), c.key)
				if !strings.Contains(p.Message, c.key) {
					t.Errorf("%q: message %q does not name %s", c.body, p.Message, c.key)
				}
				for _, want := range c.message {
					if !strings.Contains(p.Message, want) {
						t.Errorf("%q: message %q, want it to hold %s", c.body, p.Message, want)
					}
				}
				if code := (clierr.Problems{p}).Usage("").Code; code != clierr.InvalidInput {
					t.Errorf("%q: code %s, want %s", c.body, code, clierr.InvalidInput)
				}
			})
		})
	}
}

// Two keys naming the same hostname once normalised are reported, not merged: the problem names
// the hostname, and no broker is kept for it.
func TestSourcesSetting_NormalisedDuplicateIsNotMerged(t *testing.T) {
	t.Parallel()
	for name, second := range map[string]string{"case": "API.Shodan.IO", "trailing dot": "api.shodan.io."} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			body := baseURLsYAML("api.shodan.io", "https://a.broker.example", second, "https://b.broker.example")
			eachSourcesLoader(t, body, relayEnv(t), func(t *testing.T, _ config.Sources, err error) {
				if err == nil {
					t.Fatalf("%q was accepted", body)
				}
				p := problemNamed(t, sourcesProblems(t, err), "sources.base_urls")
				if !strings.Contains(strings.ToLower(p.Message), "api.shodan.io") {
					t.Errorf("message %q does not name the hostname", p.Message)
				}
			})
		})
	}
}

// caRejected is a CA file that is invalid, and its content.
type caRejected struct {
	name    string
	content func(t *testing.T) []byte
}

// A CA file that holds no certificate, or a CERTIFICATE block that doesn't parse beside a valid
// one, is a problem named sources.ca_file that gives the path and none of the file's content.
func TestSourcesSetting_RejectsCAFileContent(t *testing.T) {
	t.Parallel()
	for _, c := range []caRejected{
		{"an empty file", func(*testing.T) []byte { return nil }},
		{"text only", func(*testing.T) []byte { return []byte("canary-content-not-a-certificate\nsecond line of notes\n") }},
		{"a private key block only", func(*testing.T) []byte {
			return pemBlock("PRIVATE KEY", []byte("canary-content-private-key-bytes"))
		}},
		{"a malformed certificate block only", func(*testing.T) []byte {
			return pemBlock("CERTIFICATE", []byte("canary-content-not-der"))
		}},
		{"a valid and a malformed certificate block", func(t *testing.T) []byte {
			return append(egresstest.NewCA(t).PEM(), pemBlock("CERTIFICATE", []byte("canary-content-not-der"))...)
		}},
		{"a malformed and a valid certificate block", func(t *testing.T) []byte {
			return append(pemBlock("CERTIFICATE", []byte("canary-content-not-der")), egresstest.NewCA(t).PEM()...)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			content := c.content(t)
			path := writeBytes(t, "ca.pem", content)
			rejectsCAFile(t, path, contentLines(content)...)
		})
	}
}

// contentLines are the lines of content a message could only hold by quoting the file: every
// line of eight characters or more except a PEM boundary, and the canary text.
func contentLines(content []byte) []string {
	out := []string{"canary-content"}
	for line := range strings.Lines(string(content)) {
		line = strings.TrimSpace(line)
		if len(line) >= 8 && !strings.HasPrefix(line, "-----") {
			out = append(out, line)
		}
	}
	return out
}

// rejectsCAFile checks that a config file whose ca_file is path is rejected by Load, Check and
// LoadNetwork with an INVALID_INPUT problem named sources.ca_file that names path, that every
// problem is named for sources, and that none quotes any of never.
func rejectsCAFile(t *testing.T, path string, never ...string) {
	t.Helper()
	eachSourcesLoader(t, caFileYAML(path), relayEnv(t), func(t *testing.T, s config.Sources, err error) {
		if err == nil {
			t.Fatalf("ca_file %s was accepted as %+v", path, s)
		}
		p := problemNamed(t, sourcesProblems(t, err), "sources.ca_file")
		if !strings.Contains(p.Message, "sources.ca_file") || !strings.Contains(p.Message, path) {
			t.Errorf("message %q, want it to name sources.ca_file and %s", p.Message, path)
		}
		if code := (clierr.Problems{p}).Usage("").Code; code != clierr.InvalidInput {
			t.Errorf("code %s, want %s", code, clierr.InvalidInput)
		}
		quotesNone(t, err, never...)
		if len(s.CAs) != 0 {
			t.Errorf("%d CAs kept from an invalid file, want none", len(s.CAs))
		}
	})
}

// A CA file that is missing, or that is a directory, is a problem named sources.ca_file that
// gives the path.
func TestSourcesSetting_RejectsMissingCAFile(t *testing.T) {
	t.Parallel()
	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		rejectsCAFile(t, filepath.Join(t.TempDir(), "absent.pem"))
	})
	t.Run("a directory", func(t *testing.T) {
		t.Parallel()
		rejectsCAFile(t, t.TempDir())
	})
	t.Run("missing under ~", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		eachSourcesLoader(t, caFileYAML("~/absent.pem"), sourcesEnv(home), func(t *testing.T, _ config.Sources, err error) {
			p := problemNamed(t, sourcesProblems(t, err), "sources.ca_file")
			if want := filepath.Join(home, "absent.pem"); !strings.Contains(p.Message, want) {
				t.Errorf("message %q, want it to name the expanded path %s", p.Message, want)
			}
		})
	})
}

// A CA file nyx can't read is a problem named sources.ca_file that gives the path and none of the
// file's content. Root reads any file, and Windows ignores the mode, so neither runs it.
func TestSourcesSetting_RejectsUnreadableCAFile(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not honour a file mode of 0")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read any file")
	}
	content := egresstest.NewCA(t).PEM()
	path := writeBytes(t, "ca.pem", content)
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	rejectsCAFile(t, path, contentLines(content)...)
}

// A key written twice exactly is a parse error for the whole file, a problem named config as for
// any duplicate key, rather than a sources problem.
func TestSourcesSetting_ExactDuplicateKeyIsAParseError(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"a base_urls key": sourcesYAML("base_urls:", `  "api.shodan.io": "https://a.broker.example"`, `  "api.shodan.io": "https://b.broker.example"`),
		"ca_file":         sourcesYAML(`ca_file: "/a.pem"`, `ca_file: "/b.pem"`),
		"base_urls":       sourcesYAML("base_urls: {}", "base_urls: {}"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			eachSourcesLoader(t, body, relayEnv(t), func(t *testing.T, _ config.Sources, err error) {
				probs, ok := errors.AsType[clierr.Problems](err)
				if !ok {
					t.Fatalf("error %v (%T) is not a clierr.Problems", err, err)
				}
				if !slices.ContainsFunc(probs, func(p clierr.Problem) bool { return p.Name == "config" }) {
					t.Errorf("problems %+v, want a config problem", probs)
				}
				if i := slices.IndexFunc(probs, func(p clierr.Problem) bool { return isSourcesName(p.Name) }); i >= 0 {
					t.Errorf("problem %+v is a sources problem, want only the parse error", probs[i])
				}
			})
		})
	}
}

// Every fault in the sources section is reported in the same run, each under its own key.
func TestSourcesSetting_ReportsEachProblem(t *testing.T) {
	t.Parallel()
	body := sourcesYAML(
		"base_urls:",
		`  "api.shodan.io": "http://b.example"`,
		`  "crt.sh": "https://broker.example/path"`,
		`  "*.blob.core.windows.net": "https://broker.example"`,
		`  "otx.alienvault.com": "https://a.broker.example"`,
		`  "OTX.AlienVault.com": "https://b.broker.example"`,
		`ca_file: "/no/such/nyx-ca.pem"`,
		"bogus: 1",
	)
	eachSourcesLoader(t, body, relayEnv(t), func(t *testing.T, _ config.Sources, err error) {
		if err == nil {
			t.Fatal("accepted")
		}
		probs := sourcesProblems(t, err)
		var names, msgs []string
		for _, p := range probs {
			names = append(names, p.Name)
			if p.Name == "sources.base_urls" {
				msgs = append(msgs, strings.ToLower(p.Message))
			}
		}
		for _, want := range []string{"sources.base_urls", "sources.ca_file", "sources.bogus"} {
			if !slices.Contains(names, want) {
				t.Errorf("problems named %v, want one named %s", names, want)
			}
		}
		for _, want := range []string{"api.shodan.io", "crt.sh", "*.blob.core.windows.net", "otx.alienvault.com"} {
			if !slices.ContainsFunc(msgs, func(m string) bool { return strings.Contains(m, want) }) {
				t.Errorf("sources.base_urls problems %q, want one that names %s", msgs, want)
			}
		}
	})
}

// Load on a valid file gives Settings.Sources beside the file's other settings, which the sources
// section leaves unchanged.
func TestSourcesSetting_LoadFillsSettings(t *testing.T) {
	t.Parallel()
	ca := egresstest.NewCA(t)
	caPath := ca.WriteFile(t)
	body := "concurrency: 3\n" + sourcesYAML(
		"base_urls:",
		`  "api.shodan.io": "https://shodan.broker.example:0443/"`,
		`  "crt.sh": "http://localhost:8080"`,
		"ca_file: "+strconv.Quote(caPath),
	)
	s, err := load(t, relayEnv(t), writeFile(t, body))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"api.shodan.io": "https://shodan.broker.example:443", "crt.sh": "http://localhost:8080"}
	if !reflect.DeepEqual(s.Sources.BaseURLs, want) {
		t.Errorf("BaseURLs = %v, want %v", s.Sources.BaseURLs, want)
	}
	if s.Sources.CAFile != caPath {
		t.Errorf("CAFile = %q, want %q", s.Sources.CAFile, caPath)
	}
	assertCAs(t, s.Sources, []*egresstest.CA{ca})
	if s.Concurrency != 3 {
		t.Errorf("concurrency = %d, want 3", s.Concurrency)
	}
}

// LoadNetwork gives the sources settings of a valid file beside the relay and dns settings, and
// ignores every other setting, unknown keys and invalid values included.
func TestLoadNetwork_ReadsSources(t *testing.T) {
	t.Parallel()
	ca := egresstest.NewCA(t)
	caPath := ca.WriteFile(t)
	body := "bogus: 1\nconcurrency: lots\nwordlist: /no/such/wordlist.txt\n" +
		relayYAML(new("127.0.0.1:1080"), nil, nil) +
		dnsYAML(`resolvers: "10.0.0.2"`) +
		sourcesYAML("base_urls:", `  "S3.EU-WEST-1.amazonaws.com.": "https://S3.Broker.Example."`, "ca_file: "+strconv.Quote(caPath))
	n, err := config.LoadNetwork(writeFile(t, body), true, relayEnv(t))
	if err != nil {
		t.Fatalf("LoadNetwork: %v", err)
	}
	want := map[string]string{"s3.eu-west-1.amazonaws.com": "https://s3.broker.example"}
	if !reflect.DeepEqual(n.Sources.BaseURLs, want) {
		t.Errorf("BaseURLs = %v, want %v", n.Sources.BaseURLs, want)
	}
	if n.Sources.CAFile != caPath {
		t.Errorf("CAFile = %q, want %q", n.Sources.CAFile, caPath)
	}
	assertCAs(t, n.Sources, []*egresstest.CA{ca})
	if !n.Relay.Set() || len(n.DNS.Resolvers) != 1 {
		t.Errorf("Relay %+v DNS %+v, want both read", n.Relay, n.DNS)
	}
}

// LoadNetwork reports the problems Load reports for the sources section, and only those, beside
// other invalid settings.
func TestLoadNetwork_SameSourcesProblemsAsLoad(t *testing.T) {
	t.Parallel()
	for name, section := range map[string]string{
		"invalid base URL":     baseURLsYAML("api.shodan.io", "http://b.example"),
		"secret in a base URL": baseURLsYAML("api.shodan.io", "https://brokeruser:brokerpass@broker.example"),
		"case duplicate":       baseURLsYAML("api.shodan.io", "https://a.broker.example", "API.shodan.io", "https://b.broker.example"),
		"missing CA file":      caFileYAML("/no/such/nyx-ca.pem"),
		"unknown key":          sourcesYAML("bogus: 1"),
		"not a mapping":        "sources: 5\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			others := "bogus: 1\nconcurrency: lots\n"
			path, env := writeFile(t, others+section), relayEnv(t)
			_, loadErr := config.Load(nil, path, env)
			_, netErr := config.LoadNetwork(path, true, env)
			if loadErr == nil || netErr == nil {
				t.Fatalf("Load: %v; LoadNetwork: %v; want both to fail", loadErr, netErr)
			}
			loadProbs, _ := errors.AsType[clierr.Problems](loadErr)
			netProbs, ok := errors.AsType[clierr.Problems](netErr)
			if !ok {
				t.Fatalf("LoadNetwork's error %v (%T) is not a clierr.Problems", netErr, netErr)
			}
			var want clierr.Problems
			for _, p := range loadProbs {
				if isSourcesName(p.Name) {
					want = append(want, p)
				}
			}
			if len(want) == 0 {
				t.Fatalf("Load's problems %+v hold none for the sources section", loadProbs)
			}
			if !reflect.DeepEqual(netProbs, want) {
				t.Errorf("LoadNetwork's problems:\n %+v\nwant Load's sources problems:\n %+v", netProbs, want)
			}
		})
	}
}

// Check gives what Load gives for a file with a sources section: the same settings and the same
// problems, in the same order.
func TestCheck_AgreesWithLoadOnSources(t *testing.T) {
	t.Parallel()
	caPath := egresstest.NewCA(t).WriteFile(t)
	for name, body := range map[string]string{
		"valid":   baseURLsYAML("api.shodan.io", "https://broker.example:0443") + "  ca_file: " + strconv.Quote(caPath) + "\n",
		"invalid": baseURLsYAML("api.shodan.io", "http://b.example", "API.shodan.io", "https://broker.example") + "  bogus: 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path, env := writeFile(t, body), relayEnv(t)
			want, wantErr := config.Load(nil, path, env)
			got, gotErr := config.Check([]byte(body), path, env)
			if !reflect.DeepEqual(got.Sources, want.Sources) {
				t.Errorf("Sources differ:\n got %+v\nwant %+v", got.Sources, want.Sources)
			}
			if !reflect.DeepEqual(gotErr, wantErr) {
				t.Errorf("error = %v, want %v", gotErr, wantErr)
			}
			if name == "valid" && (wantErr != nil || len(want.Sources.BaseURLs) != 1 || len(want.Sources.CAs) != 1) {
				t.Errorf("valid file: Sources %+v, error %v; want one broker, one CA and no error", want.Sources, wantErr)
			}
		})
	}
}

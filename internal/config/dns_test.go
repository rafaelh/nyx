package config_test

import (
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
)

// acceptedResolvers map resolver addresses ParseResolver accepts to the address nyx uses: the port
// defaults to 53, localhost is 127.0.0.1, an IPv4-mapped IPv6 address is unmapped, and loopback
// and private addresses are kept.
var acceptedResolvers = map[string]string{
	"10.0.0.2":                 "10.0.0.2:53",
	"10.0.0.2:5353":            "10.0.0.2:5353",
	"1.1.1.1":                  "1.1.1.1:53",
	"127.0.0.1":                "127.0.0.1:53",
	"192.168.1.1:53":           "192.168.1.1:53",
	"172.16.0.1":               "172.16.0.1:53",
	"10.0.0.2:1":               "10.0.0.2:1",
	"10.0.0.2:65535":           "10.0.0.2:65535",
	"localhost":                "127.0.0.1:53",
	"localhost:5353":           "127.0.0.1:5353",
	"::1":                      "[::1]:53",
	"2001:db8::7":              "[2001:db8::7]:53",
	"fd00::53":                 "[fd00::53]:53",
	"[::1]:5353":               "[::1]:5353",
	"[2001:db8::7]:53":         "[2001:db8::7]:53",
	"::ffff:10.0.0.2":          "10.0.0.2:53",
	"[::ffff:10.0.0.2]:5353":   "10.0.0.2:5353",
	"[::ffff:192.0.2.1]:65535": "192.0.2.1:65535",
}

// rejectedResolvers are resolver addresses ParseResolver rejects, keyed by what is wrong with them.
var rejectedResolvers = map[string]string{
	"empty":                       "",
	"hostname":                    "dns.example.com",
	"hostname with a port":        "dns.example.com:53",
	"single-label hostname":       "resolver",
	"udp scheme":                  "udp://10.0.0.2",
	"tcp scheme with a port":      "tcp://10.0.0.2:53",
	"spaces between addresses":    "10.0.0.2 10.0.0.3",
	"comma between addresses":     "10.0.0.2,10.0.0.3",
	"port zero":                   "10.0.0.2:0",
	"port too high":               "10.0.0.2:65536",
	"empty port":                  "10.0.0.2:",
	"port not a number":           "10.0.0.2:dns",
	"localhost port zero":         "localhost:0",
	"IPv6 port zero":              "[::1]:0",
	"IPv6 port too high":          "[::1]:65536",
	"zone":                        "fe80::1%eth0",
	"zone with a port":            "[fe80::1%eth0]:53",
	"unspecified IPv4":            "0.0.0.0",
	"unspecified IPv4 with port":  "0.0.0.0:53",
	"unspecified IPv6":            "::",
	"unspecified IPv6 with port":  "[::]:53",
	"multicast IPv4":              "224.0.0.1",
	"multicast IPv4 with port":    "224.0.0.1:53",
	"multicast IPv6":              "ff02::1",
	"bare bracketed IPv6":         "[::1]",
	"bare bracketed IPv6 (other)": "[2001:db8::7]",
	"IPv4 in brackets":            "[10.0.0.2]:53",
}

// A resolver address is an IP, localhost, IP:port or [IPv6]:port with a port of 1-65535,
// defaulting to 53. The address is unmapped and localhost is 127.0.0.1.
func TestParseResolver_Accepts(t *testing.T) {
	t.Parallel()
	for val, want := range acceptedResolvers {
		addr, why, hint := config.ParseResolver(val)
		if why != "" || hint != "" {
			t.Errorf("ParseResolver(%q) rejected it: %q (hint %q)", val, why, hint)
			continue
		}
		if addr != netip.MustParseAddrPort(want) {
			t.Errorf("ParseResolver(%q) = %v, want %s", val, addr, want)
		}
	}
}

// A hostname, a scheme, several addresses, a bad or out-of-range port, a zone, an unspecified or
// multicast address and a bare [IPv6] are rejected with a reason and no address.
func TestParseResolver_Rejects(t *testing.T) {
	t.Parallel()
	for name, val := range rejectedResolvers {
		addr, why, _ := config.ParseResolver(val)
		if why == "" {
			t.Errorf("%s: ParseResolver(%q) = %v with no reason, want it rejected", name, val, addr)
		}
		if addr.IsValid() {
			t.Errorf("%s: ParseResolver(%q) returned the address %v with its rejection", name, val, addr)
		}
	}
}

// A bare [IPv6] is told to drop the brackets or add a port.
func TestParseResolver_BareBracketHint(t *testing.T) {
	t.Parallel()
	for _, val := range []string{"[::1]", "[2001:db8::7]"} {
		_, why, hint := config.ParseResolver(val)
		if why == "" || !strings.Contains(hint, "drop the brackets") || !strings.Contains(hint, "add a port") {
			t.Errorf("ParseResolver(%q): why %q, hint %q; want a hint to drop the brackets or add a port", val, why, hint)
		}
	}
}

// dnsYAML is a config file whose dns section holds lines, each indented under dns.
func dnsYAML(lines ...string) string {
	var b strings.Builder
	b.WriteString("dns:\n")
	for _, l := range lines {
		b.WriteString("  " + l + "\n")
	}
	return b.String()
}

// eachDNSLoader runs body through Load, Check and LoadNetwork (with the file named explicitly),
// each with the same environment, and calls fn with the dns settings and the error of each.
func eachDNSLoader(t *testing.T, body string, fn func(t *testing.T, d config.DNS, err error)) {
	t.Helper()
	path, env := writeFile(t, body), relayEnv(t)
	t.Run("load", func(t *testing.T) {
		s, err := config.Load(nil, path, env)
		fn(t, s.DNS, err)
	})
	t.Run("check", func(t *testing.T) {
		s, err := config.Check([]byte(body), path, env)
		fn(t, s.DNS, err)
	})
	t.Run("loadnetwork", func(t *testing.T) {
		n, err := config.LoadNetwork(path, true, env)
		fn(t, n.DNS, err)
	})
}

// isDNSName reports whether a problem's name is dns or a key under it.
func isDNSName(name string) bool { return name == "dns" || strings.HasPrefix(name, "dns.") }

// dnsProblems are the problems err carries. It fails the test when err is not a clierr.Problems,
// or when any problem is not named dns or dns.<key>: a file whose only fault is in its dns section
// has no whole-file (config) problem.
func dnsProblems(t *testing.T, err error) clierr.Problems {
	t.Helper()
	probs, ok := errors.AsType[clierr.Problems](err)
	if !ok {
		t.Fatalf("error %v (%T) is not a clierr.Problems", err, err)
	}
	for _, p := range probs {
		if !isDNSName(p.Name) {
			t.Errorf("problem %+v is not named dns or dns.<key>", p)
		}
	}
	return probs
}

// sameDNS reports whether two dns settings hold the same resolvers (in any order), the same
// tcp_only and the same local resolver. An empty resolver list equals a nil one.
func sameDNS(got, want config.DNS) bool {
	g, w := slices.Clone(got.Resolvers), slices.Clone(want.Resolvers)
	slices.SortFunc(g, netip.AddrPort.Compare)
	slices.SortFunc(w, netip.AddrPort.Compare)
	return slices.Equal(g, w) && got.TCPOnly == want.TCPOnly && got.Local == want.Local
}

// resolvers parses each address as an AddrPort.
func resolvers(addrs ...string) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, netip.MustParseAddrPort(a))
	}
	return out
}

// dnsAccepted is a dns section that is valid, and the settings it gives.
type dnsAccepted struct {
	name  string
	lines []string
	want  config.DNS
}

func acceptedDNSSections() []dnsAccepted {
	return []dnsAccepted{
		{"one address in a string", []string{`resolvers: "10.0.0.2"`}, config.DNS{Resolvers: resolvers("10.0.0.2:53")}},
		{"one address unquoted", []string{`resolvers: 10.0.0.2`}, config.DNS{Resolvers: resolvers("10.0.0.2:53")}},
		{"a list", []string{`resolvers: ["10.0.0.2", "10.0.0.3:5353", "[2001:db8::7]:53"]`},
			config.DNS{Resolvers: resolvers("10.0.0.2:53", "10.0.0.3:5353", "[2001:db8::7]:53")}},
		{"a block list", []string{"resolvers:", "  - 10.0.0.2", "  - localhost:5353"},
			config.DNS{Resolvers: resolvers("10.0.0.2:53", "127.0.0.1:5353")}},
		{"empty string resolvers", []string{`resolvers: ""`}, config.DNS{}},
		{"empty list resolvers", []string{`resolvers: []`}, config.DNS{}},
		{"localhost with a port", []string{`resolvers: "localhost:5353"`}, config.DNS{Resolvers: resolvers("127.0.0.1:5353")}},
		{"localhost with a port as local_resolver", []string{`local_resolver: "localhost:5353"`}, config.DNS{Local: netip.MustParseAddrPort("127.0.0.1:5353")}},
		{"IPv4-mapped IPv6", []string{`resolvers: "::ffff:10.0.0.2"`}, config.DNS{Resolvers: resolvers("10.0.0.2:53")}},
		{"IPv4-mapped IPv6 as local_resolver", []string{`local_resolver: "::ffff:10.0.0.2"`}, config.DNS{Local: netip.MustParseAddrPort("10.0.0.2:53")}},
		{"quoted IPv6", []string{`resolvers: "::1"`}, config.DNS{Resolvers: resolvers("[::1]:53")}},
		{"quoted bracketed IPv6 with a port", []string{`resolvers: "[::1]:5353"`}, config.DNS{Resolvers: resolvers("[::1]:5353")}},
		// An unquoted [IPv6] is a YAML flow sequence holding one address (D15).
		{"unquoted [IPv6] is a one-entry list", []string{`resolvers: [2001:db8::7]`}, config.DNS{Resolvers: resolvers("[2001:db8::7]:53")}},
		{"loopback and private", []string{`resolvers: ["127.0.0.1", "192.168.1.1", "fd00::53"]`},
			config.DNS{Resolvers: resolvers("127.0.0.1:53", "192.168.1.1:53", "[fd00::53]:53")}},
		{"same address on another port", []string{`resolvers: ["10.0.0.2", "10.0.0.2:5353"]`},
			config.DNS{Resolvers: resolvers("10.0.0.2:53", "10.0.0.2:5353")}},
		{"local_resolver", []string{`local_resolver: "10.0.0.9"`}, config.DNS{Local: netip.MustParseAddrPort("10.0.0.9:53")}},
		{"empty local_resolver", []string{`local_resolver: ""`}, config.DNS{}},
		{"tcp_only true", []string{"tcp_only: true"}, config.DNS{TCPOnly: true}},
		{"tcp_only True", []string{"tcp_only: True"}, config.DNS{TCPOnly: true}},
		{"tcp_only 1", []string{"tcp_only: 1"}, config.DNS{TCPOnly: true}},
		{"tcp_only quoted true", []string{`tcp_only: "true"`}, config.DNS{TCPOnly: true}},
		{"tcp_only false", []string{"tcp_only: false"}, config.DNS{}},
		{"tcp_only 0", []string{"tcp_only: 0"}, config.DNS{}},
		{"tcp_only empty", []string{`tcp_only: ""`}, config.DNS{}},
		{"all three", []string{`resolvers: ["10.0.0.2", "10.0.0.3"]`, "tcp_only: true", `local_resolver: "127.0.0.1:5353"`},
			config.DNS{Resolvers: resolvers("10.0.0.2:53", "10.0.0.3:53"), TCPOnly: true, Local: netip.MustParseAddrPort("127.0.0.1:5353")}},
	}
}

// Each accepted form fills Settings.DNS (and LoadNetwork's DNS) with the normalised addresses,
// and an empty value is the default.
func TestDNSSetting_Accepts(t *testing.T) {
	t.Parallel()
	for _, c := range acceptedDNSSections() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			eachDNSLoader(t, dnsYAML(c.lines...), func(t *testing.T, d config.DNS, err error) {
				if err != nil {
					t.Fatalf("%v: %v", c.lines, err)
				}
				if !sameDNS(d, c.want) {
					t.Errorf("%v: DNS = %+v, want %+v", c.lines, d, c.want)
				}
			})
		})
	}
}

// Without a dns section, and with an empty one, the dns settings are the default.
func TestDNSSetting_AbsentIsDefault(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"no dns section": "concurrency: 3\n",
		"empty file":     "",
		"empty mapping":  "dns: {}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			eachDNSLoader(t, body, func(t *testing.T, d config.DNS, err error) {
				if err != nil {
					t.Fatal(err)
				}
				if !sameDNS(d, config.DNS{}) {
					t.Errorf("DNS = %+v, want the default", d)
				}
			})
		})
	}
}

// dnsRejected is a dns section that is invalid: the key its problem names, and text its message
// or hint must hold ("" for none).
type dnsRejected struct {
	name    string
	body    string
	key     string
	message string
	hint    string
}

func rejectedDNSSections() []dnsRejected {
	r := func(name, line, key, message, hint string) dnsRejected {
		return dnsRejected{name, dnsYAML(line), key, message, hint}
	}
	out := []dnsRejected{
		// dns.resolvers
		r("spaces between addresses", `resolvers: "10.0.0.2 10.0.0.3"`, "dns.resolvers", "several addresses in one string", "list"),
		r("comma between addresses", `resolvers: "10.0.0.2,10.0.0.3"`, "dns.resolvers", "several addresses in one string", "list"),
		r("hostname", `resolvers: "dns.example.com"`, "dns.resolvers", "", ""),
		r("hostname in a list", `resolvers: ["10.0.0.2", "resolver.internal:53"]`, "dns.resolvers", "", ""),
		r("scheme", `resolvers: "udp://10.0.0.2"`, "dns.resolvers", "", ""),
		r("empty list entry", `resolvers: ["10.0.0.2", ""]`, "dns.resolvers", "", ""),
		r("only an empty list entry", `resolvers: [""]`, "dns.resolvers", "", ""),
		r("a number list entry", `resolvers: ["10.0.0.2", 5]`, "dns.resolvers", "", ""),
		r("a list list entry", `resolvers: [["10.0.0.2"]]`, "dns.resolvers", "", ""),
		r("a mapping list entry", `resolvers: [{a: 10.0.0.2}]`, "dns.resolvers", "", ""),
		r("a number", `resolvers: 5`, "dns.resolvers", "", ""),
		r("a mapping", `resolvers: {a: 10.0.0.2}`, "dns.resolvers", "", ""),
		r("port zero", `resolvers: "10.0.0.2:0"`, "dns.resolvers", "", ""),
		r("port too high", `resolvers: "10.0.0.2:65536"`, "dns.resolvers", "", ""),
		r("port not a number", `resolvers: "10.0.0.2:dns"`, "dns.resolvers", "", ""),
		r("zone", `resolvers: "fe80::1%eth0"`, "dns.resolvers", "", ""),
		r("zone with a port", `resolvers: "[fe80::1%eth0]:53"`, "dns.resolvers", "", ""),
		r("unspecified IPv4", `resolvers: "0.0.0.0"`, "dns.resolvers", "", ""),
		r("unspecified IPv6", `resolvers: "::"`, "dns.resolvers", "", ""),
		r("multicast IPv4", `resolvers: "224.0.0.1"`, "dns.resolvers", "", ""),
		r("multicast IPv6", `resolvers: "ff02::1"`, "dns.resolvers", "", ""),
		r("bare bracketed IPv6", `resolvers: "[::1]"`, "dns.resolvers", "", "drop the brackets"),
		r("duplicate with the default port", `resolvers: ["10.0.0.2", "10.0.0.2:53"]`, "dns.resolvers", "", ""),
		r("duplicate localhost", `resolvers: ["localhost", "127.0.0.1"]`, "dns.resolvers", "", ""),
		r("duplicate unmapped", `resolvers: ["::ffff:10.0.0.2", "10.0.0.2"]`, "dns.resolvers", "", ""),
		r("duplicate as written", `resolvers: ["10.0.0.2", "10.0.0.2"]`, "dns.resolvers", "", ""),

		// dns.local_resolver
		r("local_resolver hostname", `local_resolver: "dns.example.com"`, "dns.local_resolver", "", ""),
		r("local_resolver several addresses", `local_resolver: "10.0.0.2 10.0.0.3"`, "dns.local_resolver", "", ""),
		r("local_resolver comma", `local_resolver: "10.0.0.2,10.0.0.3"`, "dns.local_resolver", "", ""),
		r("local_resolver port zero", `local_resolver: "10.0.0.2:0"`, "dns.local_resolver", "", ""),
		r("local_resolver port too high", `local_resolver: "10.0.0.2:65536"`, "dns.local_resolver", "", ""),
		r("local_resolver zone", `local_resolver: "fe80::1%eth0"`, "dns.local_resolver", "", ""),
		r("local_resolver unspecified", `local_resolver: "0.0.0.0"`, "dns.local_resolver", "", ""),
		r("local_resolver multicast", `local_resolver: "224.0.0.1"`, "dns.local_resolver", "", ""),
		r("local_resolver bare bracketed IPv6", `local_resolver: "[::1]"`, "dns.local_resolver", "", "drop the brackets"),
		r("local_resolver a list of one", `local_resolver: ["10.0.0.2"]`, "dns.local_resolver", "", "give one address; quote an IPv6 address"),
		r("local_resolver a list of two", `local_resolver: ["10.0.0.2", "10.0.0.3"]`, "dns.local_resolver", "", "give one address; quote an IPv6 address"),
		// An unquoted [IPv6] is a YAML flow sequence, so it is a list here (D15).
		r("local_resolver unquoted [IPv6]", `local_resolver: [2001:db8::7]`, "dns.local_resolver", "", "give one address; quote an IPv6 address"),

		// dns.tcp_only
		r("tcp_only yes", "tcp_only: yes", "dns.tcp_only", "", ""),
		r("tcp_only on", "tcp_only: on", "dns.tcp_only", "", ""),
		r("tcp_only a word", "tcp_only: always", "dns.tcp_only", "", ""),
		r("tcp_only a list", "tcp_only: [true]", "dns.tcp_only", "", ""),
		r("tcp_only a mapping", "tcp_only: {a: true}", "dns.tcp_only", "", ""),

		// unknown keys under dns
		r("unknown key", `resolver: "10.0.0.2"`, "dns.resolver", "unknown setting", ""),
		r("another unknown key", "tcp: true", "dns.tcp", "unknown setting", ""),
	}
	// dns that is not a mapping
	for name, body := range map[string]string{
		"dns a string": "dns: \"10.0.0.2\"\n",
		"dns a number": "dns: 53\n",
		"dns a list":   "dns: [\"10.0.0.2\"]\n",
		"dns true":     "dns: true\n",
	} {
		out = append(out, dnsRejected{name, body, "dns", "", ""})
	}
	return out
}

// Every rejected form is an INVALID_INPUT problem named for its key (dns, or dns.<key>), whose
// message names the key, from Load, Check and LoadNetwork alike. No whole-file problem is added.
func TestDNSSetting_Rejects(t *testing.T) {
	t.Parallel()
	for _, c := range rejectedDNSSections() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			eachDNSLoader(t, c.body, func(t *testing.T, d config.DNS, err error) {
				if err == nil {
					t.Fatalf("%q was accepted as %+v", c.body, d)
				}
				probs := dnsProblems(t, err)
				i := slices.IndexFunc(probs, func(p clierr.Problem) bool { return p.Name == c.key })
				if i < 0 {
					t.Fatalf("%q: problems %+v, want one named %s", c.body, probs, c.key)
				}
				p := probs[i]
				if !strings.Contains(p.Message, c.key) {
					t.Errorf("%q: message %q does not name %s", c.body, p.Message, c.key)
				}
				if c.message != "" && !strings.Contains(p.Message, c.message) {
					t.Errorf("%q: message %q, want it to say %q", c.body, p.Message, c.message)
				}
				if c.hint != "" && !strings.Contains(p.Hint, c.hint) {
					t.Errorf("%q: hint %q, want it to say %q", c.body, p.Hint, c.hint)
				}
				if code := (clierr.Problems{p}).Usage("").Code; code != clierr.InvalidInput {
					t.Errorf("%q: code %s, want %s", c.body, code, clierr.InvalidInput)
				}
			})
		})
	}
}

// A bare [IPv6] string's hint says to drop the brackets or add a port.
func TestDNSSetting_BareBracketHintSaysAddAPort(t *testing.T) {
	t.Parallel()
	eachDNSLoader(t, dnsYAML(`resolvers: "[2001:db8::7]"`), func(t *testing.T, _ config.DNS, err error) {
		probs := dnsProblems(t, err)
		if len(probs) == 0 || probs[0].Name != "dns.resolvers" || !strings.Contains(probs[0].Hint, "drop the brackets") || !strings.Contains(probs[0].Hint, "add a port") {
			t.Errorf("problems %+v, want one named dns.resolvers with the hint to drop the brackets or add a port", probs)
		}
	})
}

// Every invalid dns setting in a file is reported, each under its own key.
func TestDNSSetting_ReportsEachProblem(t *testing.T) {
	t.Parallel()
	body := dnsYAML(`resolvers: "dns.example.com"`, "tcp_only: yes", `local_resolver: ["10.0.0.2"]`, "timeout: 5")
	eachDNSLoader(t, body, func(t *testing.T, _ config.DNS, err error) {
		if err == nil {
			t.Fatal("accepted")
		}
		var names []string
		for _, p := range dnsProblems(t, err) {
			names = append(names, p.Name)
		}
		for _, want := range []string{"dns.resolvers", "dns.tcp_only", "dns.local_resolver", "dns.timeout"} {
			if !slices.Contains(names, want) {
				t.Errorf("problems named %v, want one named %s", names, want)
			}
		}
	})
}

// A list entry that isn't a string doesn't hide the problems of the entries after it: a hostname
// and a duplicate later in the same list are reported in the same run.
func TestDNSSetting_ReportsEveryResolverEntry(t *testing.T) {
	t.Parallel()
	body := dnsYAML(`resolvers: [53, "ns.example.com", "10.0.0.2", "10.0.0.2:53"]`)
	eachDNSLoader(t, body, func(t *testing.T, _ config.DNS, err error) {
		if err == nil {
			t.Fatal("accepted")
		}
		var msgs []string
		for _, p := range dnsProblems(t, err) {
			if p.Name == "dns.resolvers" {
				msgs = append(msgs, p.Message)
			}
		}
		for _, want := range []string{"53", "ns.example.com", "same resolver"} {
			if !slices.ContainsFunc(msgs, func(m string) bool { return strings.Contains(m, want) }) {
				t.Errorf("dns.resolvers problems %q, want one that says %q", msgs, want)
			}
		}
	})
}

// One address with blanks around it is not "several addresses": the problem says the blanks are
// the fault, under either key.
func TestDNSSetting_BlanksAroundOneAddress(t *testing.T) {
	t.Parallel()
	for _, line := range []string{`resolvers: "10.0.0.2 "`, `resolvers: [" 10.0.0.2"]`, `local_resolver: "10.0.0.2 "`, `local_resolver: " 10.0.0.2,10.0.0.3"`} {
		t.Run(line, func(t *testing.T) {
			t.Parallel()
			eachDNSLoader(t, dnsYAML(line), func(t *testing.T, _ config.DNS, err error) {
				probs := dnsProblems(t, err)
				if len(probs) != 1 {
					t.Fatalf("problems %+v, want one", probs)
				}
				p := probs[0]
				if !strings.Contains(p.Message, "blanks around the address") || strings.Contains(p.Message, "several") {
					t.Errorf("message %q, want it to say the blanks around the address are the fault", p.Message)
				}
				if p.Hint != "remove the blanks" {
					t.Errorf("hint %q, want %q", p.Hint, "remove the blanks")
				}
			})
		})
	}
}

// Load on a valid file gives Settings.DNS beside the file's other settings, which are unchanged by
// the dns section.
func TestDNSSetting_LoadFillsSettings(t *testing.T) {
	t.Parallel()
	body := "concurrency: 3\n" + dnsYAML(`resolvers: ["10.0.0.2", "[2001:db8::7]:5353"]`, "tcp_only: true", `local_resolver: "localhost"`)
	s, err := load(t, relayEnv(t), writeFile(t, body))
	if err != nil {
		t.Fatal(err)
	}
	want := config.DNS{
		Resolvers: resolvers("10.0.0.2:53", "[2001:db8::7]:5353"),
		TCPOnly:   true,
		Local:     netip.MustParseAddrPort("127.0.0.1:53"),
	}
	if !sameDNS(s.DNS, want) {
		t.Errorf("DNS = %+v, want %+v", s.DNS, want)
	}
	if s.Concurrency != 3 {
		t.Errorf("concurrency = %d, want 3", s.Concurrency)
	}
}

// LoadNetwork gives the relay and the dns settings of a valid file.
func TestLoadNetwork_ReadsRelayAndDNS(t *testing.T) {
	t.Parallel()
	body := relayYAML(new("localhost:1080"), new("alice"), new("s3cret")) +
		dnsYAML(`resolvers: "10.0.0.2"`, "tcp_only: true", `local_resolver: "10.0.0.9:5353"`)
	n, err := config.LoadNetwork(writeFile(t, body), true, relayEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	if n.Relay.Addr != netip.MustParseAddrPort("127.0.0.1:1080") || n.Relay.Username != "alice" || n.Relay.Password.Reveal() != "s3cret" {
		t.Errorf("Relay %v user %q password %q, want 127.0.0.1:1080 alice s3cret", n.Relay.Addr, n.Relay.Username, n.Relay.Password.Reveal())
	}
	want := config.DNS{Resolvers: resolvers("10.0.0.2:53"), TCPOnly: true, Local: netip.MustParseAddrPort("10.0.0.9:5353")}
	if !sameDNS(n.DNS, want) {
		t.Errorf("DNS = %+v, want %+v", n.DNS, want)
	}
}

// With no file at the default path, LoadNetwork gives no relay, the default dns settings and no
// error; a file there is read.
func TestLoadNetwork_DefaultFile(t *testing.T) {
	t.Parallel()
	env := relayEnv(t)
	n, err := config.LoadNetwork(config.DefaultConfigPath(env), false, env)
	if err != nil || n.Relay.Set() || !sameDNS(n.DNS, config.DNS{}) {
		t.Errorf("no default file: %+v, %v; want no relay, default dns and no error", n, err)
	}

	path, env := defaultConfig(t, dnsYAML(`resolvers: ["10.0.0.2", "10.0.0.3"]`))
	n, err = config.LoadNetwork(path, false, env)
	if err != nil {
		t.Fatalf("default file: %v", err)
	}
	if !sameDNS(n.DNS, config.DNS{Resolvers: resolvers("10.0.0.2:53", "10.0.0.3:53")}) {
		t.Errorf("default file: DNS = %+v, want 10.0.0.2:53 and 10.0.0.3:53", n.DNS)
	}
}

// Every other setting, unknown keys and invalid values included, is ignored by LoadNetwork.
func TestLoadNetwork_IgnoresOtherSettings(t *testing.T) {
	t.Parallel()
	body := "bogus: 1\nports: nonsense\nconcurrency: lots\nrate:\n  dns: -1\noutput_dir: \"\"\n" +
		"wordlist: /no/such/wordlist.txt\nskip: [none, dns]\npermutations:\n  enabled: yes\n" +
		relayYAML(new("127.0.0.1:1080"), nil, nil) + "  socks4: whatever\n" +
		dnsYAML(`resolvers: "10.0.0.2"`, "tcp_only: true")
	n, err := config.LoadNetwork(writeFile(t, body), true, relayEnv(t))
	if err != nil {
		t.Fatalf("LoadNetwork: %v", err)
	}
	if n.Relay.Addr != netip.MustParseAddrPort("127.0.0.1:1080") {
		t.Errorf("Relay = %v, want 127.0.0.1:1080", n.Relay.Addr)
	}
	if !sameDNS(n.DNS, config.DNS{Resolvers: resolvers("10.0.0.2:53"), TCPOnly: true}) {
		t.Errorf("DNS = %+v, want 10.0.0.2:53 over TCP only", n.DNS)
	}
}

// LoadNetwork reports the problems Load reports for the dns settings and the relay's keys, and
// only those, beside other invalid settings.
func TestLoadNetwork_SameProblemsAsLoad(t *testing.T) {
	t.Parallel()
	for name, network := range map[string]string{
		"invalid dns value":   dnsYAML(`resolvers: "10.0.0.2 10.0.0.3"`, "tcp_only: [true]"),
		"unknown dns key":     dnsYAML("resolver: 10.0.0.2"),
		"dns not a mapping":   "dns: 53\n",
		"invalid relay":       relayYAML(new("relay.example.com:1080"), nil, nil),
		"relay and dns":       relayYAML(new("socks5://127.0.0.1:1080"), nil, nil) + dnsYAML(`local_resolver: ["10.0.0.2"]`),
		"relay credentials":   relayYAML(new("127.0.0.1:1080"), new("alice"), nil) + dnsYAML("tcp_only: yes"),
		"duplicate resolvers": dnsYAML(`resolvers: ["localhost", "127.0.0.1"]`),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			others := "bogus: 1\nconcurrency: lots\n"
			path, env := writeFile(t, others+network), relayEnv(t)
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
				if isDNSName(p.Name) || strings.HasPrefix(p.Name, "egress.socks5") {
					want = append(want, p)
				}
			}
			if len(want) == 0 {
				t.Fatalf("Load's problems %+v hold none for the network settings", loadProbs)
			}
			if !reflect.DeepEqual(netProbs, want) {
				t.Errorf("LoadNetwork's problems:\n %+v\nwant Load's network problems:\n %+v", netProbs, want)
			}
		})
	}
}

// An explicit file that is missing or unparseable is a problem from LoadNetwork, as from LoadRelay.
func TestLoadNetwork_FileProblems(t *testing.T) {
	t.Parallel()
	env := relayEnv(t)
	for name, path := range map[string]string{
		"explicit missing file": filepath.Join(t.TempDir(), "absent.yaml"),
		"a directory":           t.TempDir(),
		"unparseable file":      writeFile(t, "dns:\n  resolvers: [\n"),
	} {
		n, err := config.LoadNetwork(path, true, env)
		if err == nil {
			t.Errorf("%s: LoadNetwork gave %+v and no error", name, n)
			continue
		}
		if probs, ok := errors.AsType[clierr.Problems](err); !ok || len(probs) == 0 {
			t.Errorf("%s: error %v (%T) is not a clierr.Problems", name, err, err)
		}
	}
}

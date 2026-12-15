package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/lookup/cve"
	"github.com/rafaelh/nyx/internal/lookup/iplookup"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/setup/keycheck"
	"github.com/rafaelh/nyx/internal/testkit"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// keyTestHosts are the hosts the key tests contact today, one per testable key.
var keyTestHosts = []string{
	"services.nvd.nist.gov", "api.github.com", "dns.projectdiscovery.io", "www.virustotal.com", "api.certspotter.com",
	"api.securitytrails.com", "api.shodan.io", "user.whoisxmlapi.com", "api.platform.censys.io", "threatfox-api.abuse.ch",
}

// The key tests' hosts are listed, one for each source a key test can test.
func TestKeycheckHosts_ListsEachKeyTestsHost(t *testing.T) {
	t.Parallel()
	got := keycheck.Hosts()
	for _, h := range keyTestHosts {
		if !slices.Contains(got, h) {
			t.Errorf("Hosts() = %v, want it to hold %s", got, h)
		}
	}
	if len(got) != len(keycheck.Sources()) {
		t.Errorf("Hosts() = %v: %d hosts for %d key tests", got, len(got), len(keycheck.Sources()))
	}
}

// The declared sources are every procedure's sources, those of nyx ip and nyx cve, the
// threat-data sources and the key tests' hosts, and nothing else.
func TestDeclaredSources_IsTheUnionOfEverySource(t *testing.T) {
	t.Parallel()
	fixed := append(append(append([]string{}, iplookup.SourceHosts()...), cve.Host, threatdata.SpamhausHost, threatdata.IpapiHost),
		keyTestHosts...)
	for _, c := range []struct {
		name  string
		procs []run.Procedure
		want  []string // besides the fixed sources
	}{
		{"no procedures", nil, nil},
		{"procedures with exact hosts and patterns", []run.Procedure{
			&testkit.Procedure{ProcedureName: "one", Kind: run.ThirdParty, Src: []string{"api.example-one.net", "s3.*.amazonaws.com"}},
			&testkit.Procedure{ProcedureName: "two", Kind: run.ThirdParty, Src: []string{"*.blob.core.windows.net", "api.example-one.net"}},
			&testkit.Procedure{ProcedureName: "three", Kind: run.None},
		}, []string{"api.example-one.net", "s3.*.amazonaws.com", "*.blob.core.windows.net"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := declaredSources(c.procs)
			want := append(slices.Clone(fixed), c.want...)
			if gs, ws := sortedSet(got), sortedSet(want); !slices.Equal(gs, ws) {
				t.Errorf("declaredSources() = %v\nwant the hosts and patterns %v", gs, ws)
			}
		})
	}
}

// sortedSet is s sorted, with each value once.
func sortedSet(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	return slices.Compact(out)
}

// A key must be a declared host or a hostname a declared pattern matches, and no base URL may be
// http while a relay is set. Each fault is a sources.base_urls problem naming the hostname.
func TestSourceProblems(t *testing.T) {
	t.Parallel()
	declared := []string{"api.shodan.io", "internetdb.shodan.io", "s3.*.amazonaws.com", "*.blob.core.windows.net"}
	const httpsBroker, httpBroker = "https://localhost:8443", "http://127.0.0.1:8080"
	for _, c := range []struct {
		name     string
		baseURLs map[string]string
		declared []string
		relay    bool
		bad      []string // the hostnames a problem must name, one problem each
	}{
		{"no base URLs", nil, declared, true, nil},
		{"a declared host", map[string]string{"api.shodan.io": httpsBroker}, declared, false, nil},
		{"a host a declared internal-wildcard pattern matches", map[string]string{"s3.eu-west-1.amazonaws.com": httpsBroker}, declared, false, nil},
		{"a host a declared subdomain pattern matches", map[string]string{"acct.blob.core.windows.net": httpsBroker}, declared, false, nil},
		{"a host only an undeclared pattern would match", map[string]string{"s3.eu-west-1.amazonaws.com": httpsBroker},
			[]string{"api.shodan.io"}, false, []string{"s3.eu-west-1.amazonaws.com"}},
		{"an undeclared host", map[string]string{"api.nosuch.example": httpsBroker}, declared, false, []string{"api.nosuch.example"}},
		{"an undeclared host beside a declared one",
			map[string]string{"api.shodan.io": httpsBroker, "api.nosuch.example": httpsBroker}, declared, false, []string{"api.nosuch.example"}},
		{"two undeclared hosts",
			map[string]string{"api.nosuch.example": httpsBroker, "other.nosuch.example": httpsBroker}, declared, false,
			[]string{"api.nosuch.example", "other.nosuch.example"}},
		{"http to loopback without a relay", map[string]string{"api.shodan.io": httpBroker}, declared, false, nil},
		{"http to localhost without a relay", map[string]string{"api.shodan.io": "http://localhost:8080"}, declared, false, nil},
		{"https under a relay", map[string]string{"api.shodan.io": httpsBroker}, declared, true, nil},
		{"http under a relay", map[string]string{"api.shodan.io": httpBroker}, declared, true, []string{"api.shodan.io"}},
		{"http to localhost under a relay", map[string]string{"api.shodan.io": "http://localhost:8080"}, declared, true, []string{"api.shodan.io"}},
		{"http under a relay beside https",
			map[string]string{"api.shodan.io": httpsBroker, "internetdb.shodan.io": httpBroker}, declared, true, []string{"internetdb.shodan.io"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			prior := clierr.Problem{Name: "rate.dns", Value: "fast", Message: "rate.dns: invalid value"}
			probs := clierr.Problems{prior}
			sourceProblems(config.Sources{BaseURLs: c.baseURLs}, c.declared, c.relay, &probs)
			if len(probs) == 0 || probs[0] != prior {
				t.Fatalf("problems %+v: the problem already there was lost", probs)
			}
			got := probs[1:]
			if len(got) != len(c.bad) {
				t.Fatalf("problems %+v, want one for each of %v", got, c.bad)
			}
			for _, host := range c.bad {
				i := slices.IndexFunc(got, func(p clierr.Problem) bool { return strings.Contains(p.Message, host) })
				if i < 0 {
					t.Errorf("no problem names %s: %+v", host, got)
					continue
				}
				if p := got[i]; p.Name != "sources.base_urls" || !strings.Contains(p.Message, "sources.base_urls") {
					t.Errorf("problem %+v, want it named sources.base_urls, with the name in its message", p)
				}
			}
		})
	}
}

// The network settings' reason names the sources setting when every problem is in it, and names
// each setting that has problems when sources is one of several. With sources valid, the relay
// and DNS wording is as it was.
func TestNetworkProblem_NamesTheSourcesSetting(t *testing.T) {
	t.Parallel()
	const path = "/home/u/nyx.yaml"
	relayProb := clierr.Problem{Name: "egress.socks5", Message: "egress.socks5: invalid value"}
	dnsProb := clierr.Problem{Name: "dns.resolvers", Message: "dns.resolvers: invalid value"}
	baseProb := clierr.Problem{Name: "sources.base_urls", Message: `sources.base_urls: api.shodan.io: invalid value "ftp://b": the scheme must be https`}
	caProb := clierr.Problem{Name: "sources.ca_file", Message: "sources.ca_file: /tmp/ca.pem: no such file"}
	sectionProb := clierr.Problem{Name: "sources", Message: "sources: must be a section"}
	unknownProb := clierr.Problem{Name: "sources.bogus", Message: "sources.bogus: unknown setting"}
	for _, c := range []struct {
		name  string
		probs clierr.Problems
		want  string   // the start of the reason
		names []string // what the words before the path must name, when want is ""
	}{
		{"a base URL", clierr.Problems{baseProb}, "the sources setting in " + path + " is invalid: ", nil},
		{"the CA file", clierr.Problems{caProb}, "the sources setting in " + path + " is invalid: ", nil},
		{"the section", clierr.Problems{sectionProb}, "the sources setting in " + path + " is invalid: ", nil},
		{"an unknown key", clierr.Problems{unknownProb}, "the sources setting in " + path + " is invalid: ", nil},
		{"several sources problems", clierr.Problems{baseProb, caProb, unknownProb}, "the sources setting in " + path + " is invalid: ", nil},
		{"sources and DNS", clierr.Problems{baseProb, dnsProb}, "the sources and DNS settings in " + path + " are invalid: ", nil},
		{"DNS and sources", clierr.Problems{dnsProb, caProb}, "the sources and DNS settings in " + path + " are invalid: ", nil},
		{"sources and the relay", clierr.Problems{relayProb, baseProb}, "", []string{"sources", "relay"}},
		{"sources, the relay and DNS", clierr.Problems{relayProb, dnsProb, baseProb}, "", []string{"sources"}},
		{"relay only", clierr.Problems{relayProb}, "the relay setting in " + path + " is invalid: ", nil},
		{"dns only", clierr.Problems{dnsProb}, "the DNS setting in " + path + " is invalid: ", nil},
		{"relay and dns", clierr.Problems{relayProb, dnsProb}, "the network settings in " + path + " are invalid: ", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := networkProblem(path, c.probs.Err())
			if c.want != "" && !strings.HasPrefix(got, c.want) {
				t.Errorf("got %q, want it to start %q", got, c.want)
			}
			if c.want == "" {
				checkNamesEachSetting(t, got, path, c.names)
			}
			for _, p := range c.probs {
				if !strings.Contains(got, p.Message) {
					t.Errorf("got %q, want it to hold %q", got, p.Message)
				}
			}
		})
	}
}

// checkNamesEachSetting fails the test unless got is "the <settings> in <path> are invalid: <why>"
// with each of names among the settings.
func checkNamesEachSetting(t *testing.T, got, path string, names []string) {
	t.Helper()
	head, _, ok := strings.Cut(got, " in "+path+" ")
	if !ok || !strings.HasPrefix(head, "the ") {
		t.Fatalf("got %q, want \"the <settings> in %s are invalid: <why>\"", got, path)
	}
	if !strings.HasPrefix(got[len(head):], " in "+path+" are invalid: ") {
		t.Errorf("got %q, want \"... in %s are invalid: <why>\"", got, path)
	}
	for _, n := range names {
		if !strings.Contains(head, n) {
			t.Errorf("got %q, want the words before the path to name %s", got, n)
		}
	}
}

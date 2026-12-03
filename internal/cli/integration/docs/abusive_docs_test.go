package docs_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli"
	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/lookup/cve"
	"github.com/rafaelh/nyx/internal/lookup/iplookup"
	"github.com/rafaelh/nyx/internal/setup/keycheck"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// nyx help findings lists both types, nyx help procedures the netblockowner procedure, and nyx ip
// --help both keys among the --fields names.
func TestAbusiveDocs_Help(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, cli.DefaultDeps().Procedures...)
	if code := h.Run("help", "findings"); code != 0 {
		t.Fatalf("help findings: exit %d", code)
	}
	var found int
	for line := range strings.SplitSeq(h.Stdout.String(), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "abusive-network" && (f[1] == "network" && f[2] == "medium" || f[1] == "asn" && f[2] == "low") {
			found++
		}
	}
	if found != 2 {
		t.Errorf("nyx help findings lists %d of the two abusive-network rows:\n%s", found, h.Stdout.String())
	}
	h2 := clitest.New(t, cli.DefaultDeps().Procedures...)
	if code := h2.Run("help", "procedures"); code != 0 {
		t.Fatalf("help procedures: exit %d", code)
	}
	if out := h2.Stdout.String(); !strings.Contains(out, "netblockowner") || !strings.Contains(out, "Team Cymru") {
		t.Errorf("nyx help procedures lacks netblockowner:\n%s", out)
	}
	h3 := clitest.New(t)
	if code := h3.Run("ip", "--help"); code != 0 {
		t.Fatalf("ip --help: exit %d", code)
	}
	out := h3.Stdout.String()
	for _, k := range []string{"abusive_networks", "abusive_asn"} {
		if !strings.Contains(out, k) {
			t.Errorf("nyx ip --help lacks %s:\n%s", k, out)
		}
	}
	if i, j := strings.Index(out, "reverse_ip_count"), strings.Index(out, "abusive_networks"); i < 0 || j < i {
		t.Errorf("the new keys do not follow reverse_ip_count in nyx ip --help:\n%s", out)
	}
}

// Check that make threat-data downloads all lists before refreshing and cleans temporary files,
// including on failure.
func TestAbusiveDocs_MakefileTarget(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(fixture.RepoPath(t, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if strings.Contains(text, "abusive-data") {
		t.Error("the Makefile still names abusive-data")
	}
	_, recipe, ok := strings.Cut(text, "\nthreat-data:")
	if !ok {
		t.Fatal("the Makefile has no threat-data target")
	}
	_, recipe, _ = strings.Cut(recipe, "\n") // past any prerequisites
	for i, line := range strings.Split(recipe, "\n") {
		if line != "" && !strings.HasPrefix(line, "\t") {
			recipe = strings.Join(strings.Split(recipe, "\n")[:i], "\n")
			break
		}
	}
	for _, want := range []string{"set -e", "mktemp -d", "trap", "rm -rf", "EXIT",
		"https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json",
		"https://www.spamhaus.org/drop/asndrop.json",
		"https://ipapi.is/most-abusive-networks.html", "https://ipapi.is/most-abusive-asn.html",
		"go run ./internal/threatdata/refresh", "-spamhaus internal/threatdata/spamhaus/builtin.jsonl",
		"-ipapi internal/threatdata/abusive/snapshot.json", "-allow-shrink"} {
		if !strings.Contains(recipe, want) {
			t.Errorf("the recipe lacks %q:\n%s", want, recipe)
		}
	}
	// The tool reads the fetched files from -dir by these names.
	for _, name := range []string{"drop_v4.json", "drop_v6.json", "asndrop.json", "networks.html", "asns.html"} {
		if !regexp.MustCompile(`-o\s+"?\S*/` + regexp.QuoteMeta(name) + `"?\s`).MatchString(recipe) {
			t.Errorf("the recipe does not fetch into a file named %s:\n%s", name, recipe)
		}
	}
	if !regexp.MustCompile(`-dir\s+\S+`).MatchString(recipe) {
		t.Errorf("the recipe does not give the refresh its -dir:\n%s", recipe)
	}
	if !strings.Contains(text, "ALLOW_SHRINK") {
		t.Error("the Makefile does not read ALLOW_SHRINK")
	}
	if i, j := strings.LastIndex(recipe, "curl"), strings.Index(recipe, "go run"); j < 0 || i > j {
		t.Error("the refresh runs before every list is fetched")
	}
	if n := strings.Count(recipe, "curl "); n != 5 || strings.Count(recipe, "curl -fsS --retry 3 -o") != 5 {
		t.Errorf("the recipe has %d curl calls, want 5, each failing on an HTTP error and retrying:\n%s", n, recipe)
	}
	_, afterPhony, _ := strings.Cut(text, ".PHONY:")
	if phony, _, _ := strings.Cut(afterPhony, "\n"); !strings.Contains(phony, "threat-data") {
		t.Error("threat-data is not .PHONY")
	}
}

// Only explicit threat-data updates may contact either provider; ordinary commands and key
// tests must not.
func TestAbusiveDocs_NoCommandContactsTheThreatDataHosts(t *testing.T) { // mutation target
	t.Parallel()
	if threatdata.SpamhausHost != "www.spamhaus.org" || threatdata.IpapiHost != "ipapi.is" {
		t.Fatalf("the threat-data hosts are %q and %q", threatdata.SpamhausHost, threatdata.IpapiHost)
	}
	// Every host or source name each command asks, with what asks it.
	var asked [][2]string
	for _, s := range cli.DefaultDeps().Procedures {
		for _, src := range s.Sources() {
			asked = append(asked, [2]string{"procedure " + s.Name() + " declares", src})
		}
	}
	for _, host := range iplookup.SourceHosts() {
		asked = append(asked, [2]string{"nyx ip asks", host})
	}
	for name := range iplookup.SourceRates() {
		asked = append(asked, [2]string{"nyx ip paces", name})
	}
	asked = append(asked, [2]string{"nyx cve asks", cve.Host})
	for _, src := range keycheck.Sources() {
		asked = append(asked, [2]string{"nyx setup tests a key for", src})
	}
	for _, a := range asked {
		if namesAThreatDataHost(a[1]) {
			t.Errorf("%s %s", a[0], a[1])
		}
	}
	for _, dir := range []string{"egress", "setup/keycheck"} {
		for name, text := range sourceFiles(t, fixture.RepoPath(t, "internal/"+dir)) {
			for _, word := range []string{"spamhaus", "ipapi"} {
				if strings.Contains(strings.ToLower(text), word) {
					t.Errorf("internal/%s/%s names %s", dir, name, word)
				}
			}
		}
	}
}

// namesAThreatDataHost reports whether a host, host pattern or source name is Spamhaus or ipapi.is.
func namesAThreatDataHost(s string) bool {
	s = strings.ToLower(s)
	if strings.Contains(s, "spamhaus") || strings.Contains(s, "ipapi") {
		return true
	}
	for _, h := range []string{threatdata.SpamhausHost, threatdata.IpapiHost} {
		if s == h || strings.HasPrefix(s, "*.") && strings.HasSuffix(h, s[1:]) {
			return true
		}
	}
	return false
}

// sourceFiles are the non-test Go files of the package in dir, by name.
func sourceFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || strings.HasSuffix(e.Name(), "_test.go") || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		b, err := os.ReadFile(dir + "/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(b)
	}
	return out
}

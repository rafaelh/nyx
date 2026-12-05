package docs_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit"
)

// Keep product and data sources, recognised banners, output and finding settings documented.
func TestEOL_DocumentedInDocsAndHelp(t *testing.T) {
	t.Parallel()
	docs := docsText(t)
	for _, want := range []string{clitest.EOLFile, "eol_warn_days", "eol-approaching"} {
		if !strings.Contains(docs, want) {
			t.Errorf("the docs do not mention %q", want)
		}
	}
	h := clitest.New(t, testkit.Noop())
	if code := h.Recon("--help"); code != 0 || !strings.Contains(h.Stdout.String(), "--eol-warn-days") {
		t.Errorf("--help = %d, lacks --eol-warn-days", code)
	}
	h.Run("help", "findings")
	for _, w := range []string{"eol-software", "eol-approaching"} {
		if !strings.Contains(h.Stdout.String(), w) {
			t.Errorf("nyx help findings lacks %q", w)
		}
	}
}

func TestGitHub_DocsStateWhatIsAndIsNotRecorded(t *testing.T) {
	t.Parallel()
	docs := docsText(t)
	// Phrases wrap across lines and start sentences, so they are matched on words.
	flat := flatWords(docs)
	for _, want := range []string{
		"code-mentions.csv",
		"personal-account repositories",
		"queries GitHub about the domain, not the target",
		"with up to three lines either side",
		"the rest of the fragment is not written",
		"asks GitHub's GraphQL API",
		"keeps only its URL",
		"--redo github",
	} {
		if !strings.Contains(flat, strings.ToLower(want)) {
			t.Errorf("the docs do not say %q", want)
		}
	}
	// The passive-boundary list of third parties names GitHub.
	i := strings.Index(docs, "Everything else comes from third parties:")
	if i < 0 || !strings.Contains(docs[i:min(len(docs), i+900)], "GitHub") {
		t.Error("the list of third parties in the passive boundary does not name GitHub")
	}
}

// --- the docs ---

// The passive-boundary section names every range publisher the procedure contacts,
// and says why Azure is not one of them.
func TestDocs_NameEveryRangePublisher(t *testing.T) {
	t.Parallel()
	section, whole := docsSection(t, "## Passive boundary")
	for _, p := range []string{"aws", "gcp", "cloudflare", "fastly", "digitalocean", "oracle", "linode"} {
		if !strings.Contains(section, p) {
			t.Errorf("the passive-boundary section does not name %q as a range publisher", p)
		}
	}
	if !strings.Contains(section, "azure") || !strings.Contains(section, "asn") {
		t.Error("the passive-boundary section does not say Azure is classified by ASN only")
	}
	if !strings.Contains(strings.ToLower(whole), "digitalocean addresses") {
		t.Error("the docs do not note that DigitalOcean addresses may now be port-checked")
	}
}

// --- The documentation ---

func TestShodanHost_DocsSayWhatItDoes(t *testing.T) {
	t.Parallel()
	docs := docsText(t)
	for _, want := range []string{
		"shodan-host", "--redo shodan-host", "--redo shodan", "shodan.max_hosts",
		"shodan_last_seen", "third-party reported", "unconfirmed", "per dedicated in-scope address", "rate-limited",
	} {
		if !strings.Contains(docs, want) {
			t.Errorf("the docs do not mention %q", want)
		}
	}
}

// Document origin requests, passive skipping, output and settings together.
func TestOrigin_DocsStateTheBoundary(t *testing.T) {
	t.Parallel()
	docs := docsText(t)
	flat := flatWords(docs)
	i := strings.Index(docs, "## Passive boundary")
	j := strings.Index(docs, "## Passive-only mode")
	if i < 0 || j < i {
		t.Fatal("the docs have no passive boundary section")
	}
	boundary := flatWords(docs[i:j])
	for _, want := range []string{"one get of `/` to an address it is already allowed to contact",
		"in-scope hostname as the server name and the host header", "whether a hostname behind a cdn or waf is also served directly"} {
		if !strings.Contains(boundary, want) {
			t.Errorf("the passive boundary does not say %q", want)
		}
	}
	passive := docs[j:min(len(docs), j+600)]
	if !strings.Contains(passive, "`origincheck`") {
		t.Errorf("the --passive procedure list does not name origincheck: %q", passive)
	}
	for _, want := range []string{"risk-origin-exposure.csv", "a-historical",
		"historical_first_seen"} {
		if !strings.Contains(flat, strings.ToLower(want)) {
			t.Errorf("the docs do not mention %q", want)
		}
	}
}

func TestReverseIP_DocsSayWhatItDoes(t *testing.T) {
	t.Parallel()
	boundary, docs := docsSection(t, "## Passive boundary")
	for _, want := range []string{
		"reverseip", "--redo reverseip", "reverseip.max_domains", "HackerTarget",
		"reverse IP", "shared hosting",
	} {
		if !strings.Contains(docs, want) {
			t.Errorf("the docs do not mention %q", want)
		}
	}
	// The sentence that lists the reserved names no longer names reverseip.
	if i := strings.Index(docs, "are reserved for procedures that are not built yet"); i >= 0 {
		if sentence := docs[strings.LastIndex(docs[:i], "The names"):i]; strings.Contains(sentence, "`reverseip`") {
			t.Errorf("the docs still list reverseip among the reserved names: %q", sentence)
		}
	}
	// The passive-boundary section names HackerTarget's reverse IP lookup.
	if !strings.Contains(boundary, "reverse") {
		t.Error("the passive-boundary section does not name the reverse IP lookups")
	}
}

func TestKeyed_DocsDescribeTheSourceColumn(t *testing.T) {
	t.Parallel()
	docs := docsText(t)
	if !strings.Contains(docs, "source") || !strings.Contains(docs, "resolve;shodan") {
		t.Error("the docs do not describe the source column of resolutions.csv")
	}
}

// --- the docs ---

func TestDocs_NameTheNewSources(t *testing.T) {
	t.Parallel()
	section, docs := docsSection(t, "## Passive boundary")
	for _, src := range []string{"hackertarget", "urlscan", "cert spotter"} {
		if !strings.Contains(section, src) {
			t.Errorf("the passive-boundary section does not name %q", src)
		}
	}
	if !strings.Contains(docs, "--skip") {
		t.Error("the docs do not document --skip")
	}
}

// New candidate sources need documentation so sources-column values stay discoverable.
func TestCandidates_DocsListEverySource(t *testing.T) {
	t.Parallel()
	docs := docsText(t)
	for _, s := range clitest.RealFamilies.Sources() {
		if !strings.Contains(docs, "`"+s+"`") {
			t.Errorf("the docs do not list the candidate source `%s`", s)
		}
	}
}

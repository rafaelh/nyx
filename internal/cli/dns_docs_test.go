package cli_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The user guide and help say where DNS lookups go once dns.resolvers, dns.tcp_only and
// dns.local_resolver exist (B10, D13, D14, the docs half of B7), and no flag sets them (B8).

// dnsDocsItemBreak ends a paragraph or a list item.
var dnsDocsItemBreak = regexp.MustCompile(`\n\s*\n|\n\s*[-*]\s`)

// dnsDocsItems are the normalised paragraphs and list items of text.
func dnsDocsItems(text string) []string {
	var items []string
	for _, it := range dnsDocsItemBreak.Split(strings.ToLower(text), -1) {
		items = append(items, flatWords(it))
	}
	return items
}

// dnsDocsSection is the level-two section of one page under heading (without "## "), lower-cased,
// up to the next level-one or level-two heading. It fails the test when the page has none.
func dnsDocsSection(t *testing.T, page, heading string) string {
	t.Helper()
	text := docPage(t, page)
	start := strings.Index(text, "\n## "+heading+"\n")
	if start < 0 {
		t.Fatalf("docs/%s has no %q section", page, "## "+heading)
	}
	rest := text[start+1:]
	return strings.ToLower(rest[:levelTwoEnd(rest)])
}

// dnsDocsSubsection is the level-three section of a lower-cased section under heading (without
// "### "), up to the next heading of level three or above.
func dnsDocsSubsection(t *testing.T, section, heading string) string {
	t.Helper()
	start := strings.Index(section, "\n### "+strings.ToLower(heading)+"\n")
	if start < 0 {
		t.Fatalf("the section has no %q subsection", "### "+heading)
	}
	rest := section[start+1:]
	if i := strings.Index(rest, "\n#"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

// dnsDocsConfigured matches a unit that says lookups go to the configured resolvers, the public
// ones by default (B10).
func dnsDocsConfigured(u string) bool {
	return unitHas(u, "configured", "resolver", "public", "default")
}

// dnsDocsStale are the phrases that say lookups go to the public resolvers. A unit holding one
// says so only alongside the configured resolvers.
var dnsDocsStale = []string{
	"through the public resolvers",
	"to the public resolvers",
	"public dns resolvers",
	"public resolvers gave",
	"public resolvers do not know",
	"same public resolvers",
	"from public resolvers",
	"rather than the public ones",
	"across public resolvers",
	"public sources and resolvers",
}

// dnsDocsFlagStart starts a help line that describes a flag.
var dnsDocsFlagStart = regexp.MustCompile(`\n\s*-`)

// dnsDocsHelpUnits are the units of a help screen (see ghUnits), each flag's line a unit of its own
// though its description has no full stop.
func dnsDocsHelpUnits(help string) []string {
	var units []string
	for _, part := range dnsDocsFlagStart.Split(help, -1) {
		units = append(units, ghUnits(part)...)
	}
	return units
}

// dnsDocsStaleUnits are the units that still say lookups go to the public resolvers and do not
// name the configured ones.
func dnsDocsStaleUnits(units []string) []string {
	var stale []string
	for _, u := range units {
		if strings.Contains(u, "configured") {
			continue
		}
		for _, p := range dnsDocsStale {
			if strings.Contains(u, p) {
				stale = append(stale, u)
				break
			}
		}
	}
	return stale
}

// dnsDocsRelayOnly are the phrases that say the config file is read for the relay alone. A unit
// holding one names the dns settings too (B10).
var dnsDocsRelayOnly = []string{"only for the socks5 relay", "only for the relay", "the socks5 relay from, and nothing else"}

// dnsDocsRelayOnlyUnits are the units that say the config file is read only for the relay and do
// not name the dns settings.
func dnsDocsRelayOnlyUnits(units []string) []string {
	var stale []string
	for _, u := range units {
		if strings.Contains(u, "dns") {
			continue
		}
		for _, p := range dnsDocsRelayOnly {
			if strings.Contains(u, p) {
				stale = append(stale, u)
				break
			}
		}
	}
	return stale
}

// dnsDocsFile matches a unit that names the config file as what is read.
const dnsDocsFile = "config file|--config|the file|saved"

// docs/configuration.md documents the three settings: what each does, the address forms (the
// port defaulting to 53, localhost, IP:port and [IPv6]:port up to 65535) and that an IPv6 address
// is quoted.
func TestDNSDocs_ConfigurationDocumentsTheSettings(t *testing.T) {
	t.Parallel()
	page := docPage(t, "configuration.md")
	lower := strings.ToLower(page)
	for _, key := range []string{"dns.resolvers", "dns.tcp_only", "dns.local_resolver"} {
		if !strings.Contains(lower, key) {
			t.Errorf("docs/configuration.md does not document %s", key)
		}
	}
	var dnsItems []string
	for _, it := range dnsDocsItems(page) {
		if strings.Contains(it, "dns.resolvers") || strings.Contains(it, "dns.tcp_only") || strings.Contains(it, "dns.local_resolver") {
			dnsItems = append(dnsItems, it)
		}
	}
	dnsText := strings.Join(dnsItems, "\n\n")
	checkUnits(t, "configuration.md's DNS", dnsText, []relayCheck{
		{"that dns.resolvers replaces the public resolvers", relayWords("dns.resolvers", "1.1.1.1|public")},
		{"that dns.tcp_only sends DNS over TCP and never over UDP", relayWords("dns.tcp_only", "tcp", "udp")},
		{"that dns.local_resolver is the resolver nyx ip uses for its local lookups", relayWords("dns.local_resolver", "nyx ip")},
		{"that a resolver's port defaults to 53", relayWords("port", "53", "default")},
		{"that an IPv6 resolver is quoted", relayWords("ipv6", "quot")},
	})
	for _, form := range []string{"localhost", "127.0.0.1", "]:", "65535"} {
		if !strings.Contains(dnsText, form) {
			t.Errorf("configuration.md's DNS settings do not give the address form %q", form)
		}
	}
}

// dnsDocsYAMLBlock is a fenced YAML block.
var dnsDocsYAMLBlock = regexp.MustCompile("(?s)```ya?ml\n(.*?)```")

// The user guide shows IPv6 resolvers quoted only (D15): a YAML example's IPv6 address is in
// quotes, as an unquoted [::1]:53 does not parse.
func TestDNSDocs_IPv6ResolversAreQuotedInExamples(t *testing.T) {
	t.Parallel()
	for _, m := range dnsDocsYAMLBlock.FindAllStringSubmatch(docsText(t), -1) {
		for line := range strings.SplitSeq(m[1], "\n") {
			_, value, ok := strings.Cut(line, ":")
			if !ok || !strings.Contains(value, "::") {
				continue
			}
			if !strings.ContainsAny(value, `"'`) {
				t.Errorf("a YAML example gives an IPv6 address unquoted: %q", line)
			}
		}
	}
}

// docs/configuration.md says that nyx ip, the threat-data update and key tests read the relay and
// the dns settings from the config file.
func TestDNSDocs_ConfigurationSaysWhoReadsTheDNSSettings(t *testing.T) {
	t.Parallel()
	page := docPage(t, "configuration.md")
	checkUnits(t, "configuration.md", page, []relayCheck{
		{"that nyx ip reads the relay and the dns settings from the config file", relayWords("nyx ip", "relay", "dns", dnsDocsFile)},
		{"that the threat-data update reads the relay and the dns settings from the config file", relayWords("threat", "relay", "dns", dnsDocsFile)},
		{"that key tests read the relay and the dns settings from the config file", relayWords("key test", "relay", "dns", dnsDocsFile)},
	})
	checkUnits(t, "Setup", dnsDocsSection(t, "configuration.md", "Setup"), []relayCheck{
		{"that the update reads the relay and the dns settings from the config file", relayWords("read", "config", "relay", "dns")},
	})
}

// docs/configuration.md says that a resolver that always refuses a name makes every recon run
// exit 7 until the name is answered or the job is no longer wanted (D8).
func TestDNSDocs_ConfigurationSaysARefusingResolverExits7(t *testing.T) {
	t.Parallel()
	checkUnits(t, "configuration.md", docPage(t, "configuration.md"), []relayCheck{
		{"that a resolver that always refuses a name makes every recon run exit 7 until the name is answered or the job is no longer wanted",
			relayWords("refus", "run", "exit", "7", "until", "no longer|remov|skip|drop")},
	})
}

// docs/configuration.md's Setup section says that setup neither shows nor edits the dns settings,
// and keeps them unchanged when it saves (B8).
func TestDNSDocs_SetupKeepsTheDNSSettings(t *testing.T) {
	t.Parallel()
	items := dnsDocsItems(dnsDocsSection(t, "configuration.md", "Setup"))
	if !slices.ContainsFunc(items, func(it string) bool {
		return unitHas(it, "dns", "show", "edit", "not |n't|neither|never", "keep|kept|unchanged|as they are|as it is")
	}) {
		t.Error("the Setup section has no paragraph or list item saying that setup neither shows nor edits the dns settings and keeps them when it saves")
	}
}

// Wherever the user guide said lookups go to the public resolvers, it says they go to the
// configured resolvers, the public ones by default.
func TestDNSDocs_GuideSaysTheConfiguredResolvers(t *testing.T) {
	t.Parallel()
	for _, u := range dnsDocsStaleUnits(ghUnits(docsText(t))) {
		t.Errorf("the user guide still says lookups go to the public resolvers without naming the configured ones: %q", u)
	}

	boundary := dnsDocsSection(t, "passive-boundary.md", "Passive boundary")
	checkUnits(t, "Passive boundary", boundary, []relayCheck{
		{"that candidates are looked up through the configured resolvers (the public ones by default)",
			func(u string) bool { return unitHas(u, "candidate", "looked up") && dnsDocsConfigured(u) }},
		{"that Team Cymru is asked through the configured resolvers (the public ones by default)",
			func(u string) bool { return unitHas(u, "cymru") && dnsDocsConfigured(u) }},
	})

	for _, s := range []struct{ page, heading string }{
		{"sources.md", "Reverse IP"},
		{"sources.md", "Name guessing"},
		{"sources.md", "Names on in-scope addresses"},
		{"sources.md", "Records of every name"},
		{"abusive-networks.md", "Findings"},
	} {
		checkUnits(t, s.page+"'s "+s.heading, dnsDocsSection(t, s.page, s.heading), []relayCheck{
			{"that its lookups go to the configured resolvers (the public ones by default)", dnsDocsConfigured},
		})
	}
	checkUnits(t, "candidates.md", strings.ToLower(docPage(t, "candidates.md")), []relayCheck{
		{"that each candidate is looked up through the configured resolvers (the public ones by default)",
			func(u string) bool { return unitHas(u, "candidate", "looked up") && dnsDocsConfigured(u) }},
	})
}

// The guide says that nyx ip's local lookups go to dns.local_resolver when it is set, and that
// when dns.local_resolver is also in dns.resolvers, that server receives the PTR queries for
// private addresses (D13).
func TestDNSDocs_LocalLookupsGoToTheLocalResolver(t *testing.T) {
	t.Parallel()
	// docs/nyx-changes.md proposes the setting, and does not count as the guide saying it.
	guide := strings.Replace(docsText(t), docPage(t, "nyx-changes.md"), "", 1)
	checkUnits(t, "user guide", guide, []relayCheck{
		{"that nyx ip's local lookups go to dns.local_resolver when it is set",
			relayWords("local_resolver", "single-label|single label|ptr|this machine|local lookup")},
	})
	checkUnits(t, "passive-boundary.md", docPage(t, "passive-boundary.md"), []relayCheck{
		{"that when dns.local_resolver is also in dns.resolvers, that server receives the PTR queries for private addresses",
			relayWords("local_resolver", "dns.resolvers", "ptr", "private|non-public")},
	})
}

// "What the relay must allow" names TCP port 53 to the configured resolvers, 1.1.1.1, 8.8.8.8 and
// 9.9.9.9 by default (B7).
func TestDNSDocs_RelayMustAllowTheConfiguredResolvers(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, relaySectionHeading)
	checkUnits(t, "What the relay must allow", dnsDocsSubsection(t, section, "What the relay must allow"), []relayCheck{
		{"that the relay must allow TCP port 53 to the configured resolvers (1.1.1.1, 8.8.8.8 and 9.9.9.9 by default)",
			relayWords("tcp", "53", "configured", "resolver", "1.1.1.1", "8.8.8.8", "9.9.9.9", "default")},
	})
}

// The threat-data update's page and the Commands page say that the update and nyx ip read the
// relay and the dns settings from the config file, and no page says the file is read only for the
// relay.
func TestDNSDocs_UpdateAndIPReadTheDNSSettings(t *testing.T) {
	t.Parallel()
	checkUnits(t, "Updating the threat data", dnsDocsSection(t, "abusive-networks.md", "Updating the threat data"), []relayCheck{
		{"that the update reads the relay and the dns settings from the config file", relayWords("config", "relay", "dns")},
	})
	checkUnits(t, "Commands", dnsDocsSection(t, "commands.md", "Commands"), []relayCheck{
		{"that nyx ip's --config names the file it reads the relay and the dns settings from", relayWords("nyx ip", "--config", "relay", "dns")},
	})
	for _, u := range dnsDocsRelayOnlyUnits(ghUnits(docsText(t))) {
		t.Errorf("the user guide still says the config file is read only for the relay: %q", u)
	}
}

// The help says the configured resolvers, the public ones by default: the resolve procedure's
// row and the footer of nyx help procedures, and recon's --rate-dns.
func TestDNSDocs_HelpSaysTheConfiguredResolvers(t *testing.T) {
	t.Parallel()
	topic := newHarness(t, defaultProcedureList()...).proceduresHelp()
	if row := flatWords(procedureRow(topic, "resolve")); !dnsDocsConfigured(row) {
		t.Errorf("the resolve row = %q, want the configured resolvers (the public ones by default)", row)
	}
	if !slices.ContainsFunc(ghUnits(topic), func(u string) bool {
		return unitHas(u, "third-party procedures|third party procedures") && dnsDocsConfigured(u)
	}) {
		t.Errorf("the procedures topic's footer does not say third-party procedures ask the configured resolvers (the public ones by default):\n%s", topic)
	}

	recon := flatWords(helpOff(t, "recon", "--help"))
	const rateDNS = "across the configured resolvers (the public ones by default)"
	if !strings.Contains(recon, rateDNS) {
		t.Errorf("recon --help's --rate-dns lacks %q:\n%s", rateDNS, recon)
	}

	for _, args := range [][]string{{"--help"}, {"recon", "--help"}, {"help", "procedures"}, {"ip", "--help"}, {"setup", "--help"}} {
		for _, u := range dnsDocsStaleUnits(dnsDocsHelpUnits(helpOff(t, args...))) {
			t.Errorf("nyx %v still says lookups go to the public resolvers without naming the configured ones: %q", args, u)
		}
	}
}

// dnsDocsFlagLine is the help line that describes flag, flattened, or "".
func dnsDocsFlagLine(help, flag string) string {
	for line := range strings.SplitSeq(help, "\n") {
		if f := strings.Fields(line); len(f) > 0 && (f[0] == flag || strings.HasPrefix(f[0], flag+",")) {
			return flatWords(line)
		}
		if f := strings.Fields(line); len(f) > 1 && strings.HasPrefix(f[0], "-") && f[1] == flag {
			return flatWords(line)
		}
	}
	return ""
}

// The help says that nyx ip and the threat-data update read the relay and the dns settings from
// the config file: ip's --config, setup's description of the update, and --update-threat-data.
func TestDNSDocs_HelpSaysIPAndTheUpdateReadTheDNSSettings(t *testing.T) {
	t.Parallel()
	ip := helpOff(t, "ip", "--help")
	if line := dnsDocsFlagLine(ip, "--config"); line == "" || !unitHas(line, "relay", "dns") {
		t.Errorf("nyx ip's --config = %q, want the relay and the dns settings", line)
	}

	setup := helpOff(t, "setup", "--help")
	if !slices.ContainsFunc(ghUnits(setup), func(u string) bool { return unitHas(u, "config file", "relay", "dns") }) {
		t.Errorf("setup --help does not say the update reads the relay and the dns settings from the config file:\n%s", setup)
	}
	for _, args := range [][]string{{"setup", "--help"}, {"--help"}} {
		if line := dnsDocsFlagLine(helpOff(t, args...), "--update-threat-data"); line == "" || !unitHas(line, "relay", "dns") {
			t.Errorf("nyx %v: --update-threat-data = %q, want the relay and the dns settings", args, line)
		}
	}
	for _, args := range [][]string{{"--help"}, {"ip", "--help"}, {"setup", "--help"}, {"help", "setup"}} {
		for _, u := range dnsDocsRelayOnlyUnits(dnsDocsHelpUnits(helpOff(t, args...))) {
			t.Errorf("nyx %v still says the config file is read only for the relay: %q", args, u)
		}
	}
}

// No command-line flag sets the dns settings (B8): no command offers one, and each spelling is an
// unknown flag on every command, refused before anything is sent.
func TestDNSDocs_NoDNSFlag(t *testing.T) {
	t.Parallel()
	commands := [][]string{{}, {"recon"}, {"recon", "export"}, {"cve"}, {"ip"}, {"setup"}, {"completion"}, {"help"}}
	dnsFlag := regexp.MustCompile(`^--(dns([-_.]|$)|.*resolver|.*tcp.only)`)
	h := newHarness(t, helpProcedures()...)
	for _, c := range commands {
		cands, _ := completions(t, h, append(slices.Clone(c), "--")...)
		for _, f := range cands {
			if dnsFlag.MatchString(f) {
				t.Errorf("nyx %v offers the flag %s", c, f)
			}
		}
	}
	for _, c := range commands[1:6] {
		for _, flag := range []string{
			"--dns", "--dns-resolvers", "--dns-resolver", "--resolvers", "--resolver",
			"--dns-tcp-only", "--tcp-only", "--dns-local-resolver", "--local-resolver",
		} {
			h := newHarness(t, noop())
			args := append(slices.Clone(c), flag+"=127.0.0.1", "example.com")
			f := h.failed(h.execRoot(args...), 2, false)
			if f.code != "INVALID_INPUT" || !strings.Contains(f.msg, "unknown flag") {
				t.Errorf("nyx %v: %+v, want an unknown flag", args, f)
			}
			h.untouched()
		}
	}
}

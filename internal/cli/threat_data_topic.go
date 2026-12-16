package cli

import "github.com/rafaelh/nyx/internal/term/layout"

// threatDataShort is the threat-data topic's summary in the root help.
const threatDataShort = "Look up the external datasets nyx ships, how it uses them and how to update them"

// threatDataSections is the threat-data topic: the third-party datasets built into nyx, what
// each is matched against and how each copy is kept current.
var threatDataSections = []guideSection{
	{"overview", "External data", []guideItem{
		para("nyx ships with copies of the datasets below. Matching against them is local and sends " +
			"nothing to their publishers. Only the threat data can be updated without a new build."),
	}},
	{"spamhaus", "Spamhaus DROP", []guideItem{
		para("Spamhaus's Don't Route Or Peer (DROP) lists identify hijacked or criminally operated " +
			"networks. DROP covers IPv4 netblocks, DROPv6 covers IPv6 netblocks and ASN-DROP covers " +
			"autonomous systems. Netblock records give the SBL listing ID and regional internet registry " +
			"(RIR). ASN records also give the AS name, country and domain."),
		para("(c) The Spamhaus Project SLU. Terms: https://www.spamhaus.org/drop/terms/. The update output " +
			"and the Threat data tab in nyx setup show the active list's copyright and terms."),
	}},
	{"ipapi", "ipapi.is Most Abusive Networks", []guideItem{
		para("ipapi.is ranks the networks and autonomous systems with the most abusive addresses. Each " +
			"entry gives its rank, score tag, abuse score (the percentage of addresses observed behaving " +
			"abusively), organisation and organisation type."),
		para("Sources: https://ipapi.is/most-abusive-networks.html and https://ipapi.is/most-abusive-asn.html."),
	}},
	{"matching", "Match addresses against the threat data", []guideItem{
		para("nyx ip and nyx recon flag an address when a DROP, DROPv6 or ipapi.is range contains it, or " +
			"when ASN-DROP or ipapi.is lists its origin AS. A match is context for triage. It has no " +
			"effect on scope, target contact, port checks or candidate rankings."),
		para("nyx treats IPv4-mapped IPv6 addresses as IPv4 and checks the first origin AS that Team " +
			"Cymru returns. It reports every matching range, most specific first, then the AS match. " +
			"Equal-sized ranges follow ipapi.is rank or Spamhaus list order. An ipapi.is range appears as " +
			"a CIDR when possible, otherwise as start-end. nyx sanitises third-party text for display."),
		para("nyx ip returns matches in drop_networks, drop_asn, abusive_networks and abusive_asn."),
		para("After applying exclusions, recon checks the current addresses of in-scope hostnames, " +
			"including shared CDN or SaaS addresses and addresses of wildcard-only names. It also checks " +
			"addresses inside in-scope netblocks that have current PTR, resolution or Shodan evidence. " +
			"Candidate status or DNS history alone does not qualify an address."),
		para("Outside in-scope netblocks, recon uses the AS that ipowner found. Inside them, " +
			"netblockowner asks Team Cymru through the configured DNS resolvers, once per /24 (IPv4) or " +
			"/48 (IPv6) containing a known address, or once per narrower in-scope netblock. These " +
			"third-party lookups also run under --passive. With --skip netblockowner, nyx still matches " +
			"address ranges."),
	}},
	{"findings", "Read abusive-network findings", []guideItem{
		para("Each matching address gives one abusive-network finding in risk-abusive-network.csv. Its " +
			"type and severity come from the strongest match: a DROP or DROPv6 netblock, then ASN-DROP, " +
			"then an ipapi.is network, then an ipapi.is ASN. The CSV keeps every match. nyx help findings " +
			"gives the severities and nyx help files the columns."),
		para("Recon uses one threat-data snapshot for a whole run. On the next run, new listings create " +
			"findings, delisted addresses become historical, and continuing matches take their current " +
			"severity. A continuing finding is announced again only if its severity rises. " +
			"nyx recon export shows the last run's findings without reading today's lists."),
	}},
	{"copy-in-use", "Know which threat data is in use", []guideItem{
		para("nyx uses the newer of the built-in and downloaded copies of each list, preferring the " +
			"download on a tie. If any downloaded list from a source fails validation, nyx uses the " +
			"built-in lists for that whole source. Recon and nyx ip warn once per affected source and " +
			"give the repair command. The warning survives --quiet and appears in meta.warnings under " +
			"--json."),
		para("Spamhaus lists carry UTC timestamps and ipapi.is lists carry calendar dates. A freshness " +
			"hint appears when both a source's oldest active list and its last successful check are over " +
			"30 days old. nyx ip checks freshness only for the fields requested. The hint goes to stderr, " +
			"--quiet hides it in text mode, and JSON warnings keep it. With neither XDG_CONFIG_HOME nor " +
			"HOME set, nyx silently uses the built-in data."),
	}},
	{"updating", "Update the threat data", []guideItem{
		command("nyx setup --update-threat-data",
			"Update both sources without opening the editor. In the Threat data tab of nyx setup, press u "+
				"for both sources or Enter for the selected one. These are the only actions that fetch the lists."),
		para("An update makes at most one GET for each of Spamhaus's /drop/drop_v4.json, " +
			"/drop/drop_v6.json and /drop/asndrop.json on www.spamhaus.org, and one for each of the two " +
			"ipapi.is pages. It contacts no target. It honours the configured relay and source broker, and " +
			"without a relay it resolves through any custom DNS resolvers. Each request has a 30-second " +
			"timeout. A redirect or other failure ends that source's update, with no retries."),
		para("Each list must parse, carry a date and contain complete entries totalling at least 90% of " +
			"its declared count, with no duplicates or control characters. A download must hold at least " +
			"one entry, keep at least half the active count and be dated no later than the end of " +
			"tomorrow (UTC). An update installs lists with newer dates, and can repair an unreadable " +
			"download even when the fetched data is no newer than the built-in copy."),
		para("Each source is stored atomically, so a failed or interrupted update leaves the previous copy " +
			"usable. Any HTTP response, including an error, starts a one-hour cooldown for that source. " +
			"Concurrent updates wait on each source's lock."),
		para("The output gives each list's active date and count, and for an updated list the old and new " +
			"dates and the entries added and removed. Under --json, data.sources gives each source's " +
			"outcome (updated, current, skipped or failed), contact times and attribution, and data.lists " +
			"gives each list's dates and counts. nyx setup --help gives the exit codes."),
		para("Every engagement and nyx ip share the downloaded copy in $XDG_CONFIG_HOME/nyx/threat-data/, " +
			"or ~/.config/nyx/threat-data/, whatever --config says. Remove that directory to go back to " +
			"the built-in data."),
	}},
	{"eol", "End-of-life software", []guideItem{
		para("Security-support dates for over 60 products come from endoflife.date " +
			"(https://endoflife.date). Recon matches the product versions it sees on web services and in " +
			"port banners and reports an eol-software finding when support has ended, or ends within " +
			"eol_warn_days (default 90, 0 turns it off). A version whose release cycle has no record gives " +
			"no finding."),
		para("The build also names the NVD's CPE name for most products. The eol-cves procedure asks the " +
			"NVD which CVEs affect each version with a finding, lists them in the finding's cves column, " +
			"and raises the finding one level when there are any, unless it is a distribution build, " +
			"which may carry the fixes. The NVD's answer is current; the CPE names change only with a " +
			"new build."),
		para("This data changes only with a new build. Recon warns when the build's copy is over twelve " +
			"months old."),
	}},
	{"wordlist", "Subdomain wordlist", []guideItem{
		para("The built-in subdomain wordlist holds about 103,000 names, the valid DNS labels among the top " +
			"110,000 of the Top 1 Million subdomains in Daniel Miessler's SecLists " +
			"(https://github.com/danielmiessler/SecLists). Recon's DNS permutations use it. Set wordlist " +
			"to use your own file instead."),
	}},
}

// threatDataHelp is the threat-data topic for s.
func threatDataHelp(s layout.Stream) string { return renderHelp(guideBlocks(threatDataSections), s) }

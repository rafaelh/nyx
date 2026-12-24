package cli

import (
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/term/layout"
)

// passiveBoundaryShort is the passive-boundary topic's summary in the root help.
const passiveBoundaryShort = "Look up what nyx sends to targets and third parties, and what passive mode skips"

// passiveBoundarySections is the passive-boundary topic: what each command sends to a target,
// and to third parties, and the limits on each kind of contact.
var passiveBoundarySections = []guideSection{
	{"overview", "Passive boundary", []guideItem{
		para("nyx recon --passive makes no direct connection to a target. It can still send names and " +
			"addresses to DNS resolvers and third-party sources. A recursive resolver may query the " +
			"target's authoritative DNS servers. A default recon run also permits the limited target " +
			"contact below."),
		para("nyx help procedures gives what each procedure contacts. nyx recon scope reports an " +
			"engagement's contact policy without making a request."),
	}},
	{"passive", "Passive-only mode", []guideItem{
		para("--passive applies to this run. It skips httpprobe, crawl, archived-pages, jsparse, " +
			"sensitive-paths, cors, origincheck, ports and takeover's HTTP fingerprinting. DNS evidence can " +
			"still produce takeover findings. The local banner-names and text-names procedures can use " +
			"data from an earlier active run. A later run without --passive can perform skipped work."),
	}},
	{"target", "What a target can receive", []guideItem{
		para("DNS: lookups through the configured resolvers. nyx never attempts a zone transfer."),
		para("TCP port check: a handshake on a configured port of an eligible address. nyx reads an " +
			"unsolicited banner and sends no application data. Before a run's first port check, nyx " +
			"attempts a handshake on each configured port at 192.0.2.1, a documentation address that " +
			"no host uses. A port that answers there is intercepted on the local network, such as " +
			"tcp/53 behind a transparent DNS proxy. nyx skips that port's checks with a warning and " +
			"retries them next run."),
		para("HTTP or HTTPS: GET or HEAD to an in-scope, non-excluded host. Requests cover the service " +
			"probe, same-host crawl links, robots and sitemap entries, archived pages, configured " +
			"sensitive paths, same-site scripts, one favicon per service and the CORS check."),
		para("CORS check: two GETs of / to each web service the sensitive-path check asks. One carries " +
			"the header Origin: " + egress.CORSOriginSite + ", a made-up site under a reserved domain " +
			"that nobody can register, and the other Origin: " + egress.CORSOriginNull + ". It does " +
			"not follow redirects."),
		para("Origin check: a GET of / to an already port-eligible address, with the in-scope hostname " +
			"in TLS SNI and the HTTP Host header. HTTPS on 443 is tried first. Only if it gets no answer " +
			"does nyx try HTTP on 80. It does not follow redirects."),
		para("The crawler reads /robots.txt for URLs and does not enforce its directives. Archived pages " +
			"are requested once per path, without a query, up to archived_pages.max_per_origin. URLs " +
			"found inside scripts are recorded only. The favicon is the page's same-host icon or " +
			"/favicon.ico. Target requests exclude credentials, form submissions and injected payloads, " +
			"apart from the two Origin values of the CORS check, \"" + egress.CORSOriginSite + "\" and \"" +
			egress.CORSOriginNull + "\". Port checks use TCP only."),
	}},
	{"eligibility", "Which addresses nyx contacts", []guideItem{
		para("Outside an in-scope netblock, port checks require a known, dedicated address of an " +
			"in-scope hostname. A cloud address counts as dedicated when an in-scope hostname is an " +
			"alias of a customer-specific endpoint that resolves to it, such as an Amazon RDS database, " +
			"an Elastic Load Balancer or a Global Accelerator, and nothing shows it is shared; " +
			"nyx recon scope names the alias. For hostname requests, redirects and origin checks, nyx rejects " +
			"non-public destinations, including loopback, private and link-local addresses, unless the " +
			"address belongs to an in-scope netblock (--cidr or an --asn expansion). Exclusions still " +
			"apply. This keeps a target-controlled DNS answer from directing requests into your network."),
		para("A candidate can receive a DNS lookup through the configured resolvers. If it qualifies as " +
			"in scope by address, nyx may contact that hostname only at its addresses inside in-scope " +
			"netblocks. A candidate that is itself a recognised third-party endpoint can receive a source " +
			"request in that role. Excluded hosts cannot."),
	}},
	{"identifying", "Identify nyx's HTTP requests", []guideItem{
		para("The default User-Agent is nyx/<version>. For nyx recon and nyx cve, set http.user_agent " +
			"(--user-agent) to replace it or http.user_agent_suffix (--user-agent-suffix) to append a run " +
			"ID or contact. The replacement must be a valid HTTP User-Agent. nyx ip uses its default. " +
			"Target requests also carry Accept and Accept-Language."),
		para("Set http.request_id_header (--request-id-header) to correlate recon evidence with target " +
			"HTTP logs. Each address attempt and redirect hop gets a fresh 32-digit hexadecimal value in " +
			"the named header. The export includes the ID in the request reference. The header is off by " +
			"default and applies only to target HTTP requests."),
		para("nyx validates the header name before sending requests. It rejects invalid field names, " +
			"User-Agent, Accept, Accept-Language, Origin, Host, Connection, Content-Length, Transfer-Encoding, " +
			"TE, Upgrade, Cookie, Authorization and all Proxy- names, case-insensitively."),
	}},
	{"third-parties", "What third parties receive", []guideItem{
		para("Configured DNS resolvers: hostnames, candidate lookups and PTR queries. Team Cymru origin " +
			"lookups also use these resolvers."),
		para("CT logs, archives, passive DNS, code search and keyed APIs: queries for names or other " +
			"identifiers within each procedure's scope. SecurityTrails also receives hostnames behind a " +
			"CDN or WAF for DNS history."),
		para("IANA and the five regional registries: RDAP bootstrap, organisation searches and eligible " +
			"address lookups."),
		para("HackerTarget and, with a key, SecurityTrails: eligible recorded addresses for reverse IP."),
		para("RIPEstat and Shodan InternetDB: public addresses in ips.csv outside shared infrastructure."),
		para("Shodan's keyed API: eligible addresses up to shodan.max_hosts, and configured netblock " +
			"searches. A reported port does not expand recon's port list."),
		para("ThreatFox (threatfox-api.abuse.ch), with keys.abusech: recon sends in-scope public " +
			"addresses outside shared infrastructure, and in-scope hostnames of 6 or more characters. " +
			"nyx ip sends the public addresses it looks up, and the input hostnames of 6 or more " +
			"characters that resolve to them."),
		para("The NVD (services.nvd.nist.gov): recon sends the CPE name, such as " +
			"cpe:2.3:a:jqueryui:jquery_ui:1.12.1, of each product version it found past, or close to, " +
			"the end of security support. nyx cve sends the CVE IDs it looks up."),
		para("Cloud providers: published address-range requests and supported cloud-storage endpoint " +
			"checks."),
		para("Firebase (<name>.firebaseio.com and <name>.<region>.firebasedatabase.app): one anonymous " +
			"GET of /.json?shallow=true, which asks for top-level keys only, to each Realtime Database " +
			"that a fetched page or script of an in-scope host names. nyx never writes to a database " +
			"and keeps none of the answer. Under --passive it asks the databases an earlier run found."),
		para("Spamhaus and ipapi.is: only an explicit threat-data update fetches the lists. Recon's local " +
			"check can use an origin AS obtained from Team Cymru. See nyx help threat-data."),
		para("GitHub: nyx setup and nyx view ask api.github.com for nyx's latest release, and download a " +
			"newer release's build. They send nothing about a target. See the setup section."),
		para("With dns.resolvers or dns.tcp_only set and no relay, source hostnames also resolve through " +
			"the configured resolvers. A brokered request resolves the broker's hostname."),
	}},
	{"source-limits", "Source limits and failures", []guideItem{
		para("The Cert Spotter, HackerTarget and urlscan.io hostname procedures record names only. An " +
			"exhausted free quota stops the affected procedure. Unfinished jobs make the run partial " +
			"(exit 7) and retry next run. Common Crawl reads up to 30 index pages per root. On HTTP 502, " +
			"503 or 504 it retries up to three times, honouring Retry-After up to 60 seconds or waiting " +
			"1, 2 and 4 seconds. A fourth failure leaves the job for the next run."),
		para("providerranges fetches separate lists from AWS, GCP, Cloudflare (IPv4 and IPv6), Fastly, " +
			"DigitalOcean, Oracle Cloud and Linode. Refresh or --redo providerranges fetches them again. " +
			"A failed or empty list leaves its previous ranges in use. Azure uses ASN classification. " +
			"Older engagements retain records from the retired otx and anubis procedures. Their names are " +
			"invalid in skip."),
	}},
	{"ip", "Standalone IP lookups", []guideItem{
		para("nyx ip has no engagement scope. By default it sends nothing to the input address. For " +
			"public addresses it can query InternetDB, RIPEstat, HackerTarget, IANA, the regional RDAP " +
			"servers, DNS resolvers (Team Cymru TXT, PTR, and A/AAAA for hostname inputs) and, with " +
			"keys.abusech, ThreatFox. It " +
			"processes a CIDR one address at a time. It keeps non-public addresses out of third-party and " +
			"public DNS lookups."),
		command("nyx ip --active",
			"Add TCP handshakes on the built-in ports and ports reported by InternetDB, TLS handshakes "+
				"on selected TLS ports, and a GET of / on selected web ports. TCP banner reads and TLS "+
				"checks send no application data. TLS checks inspect the certificate without validating "+
				"trust. HTTP requests carry no credentials and follow no redirects."),
		para("Public addresses qualify for active checks if the ownership lookup succeeds and nyx finds " +
			"no shared provider infrastructure, such as a CDN, SaaS, WAF or shared-hosting network. A " +
			"cloud provider's ASN alone does not prevent contact."),
		para("Non-public addresses qualify when supplied as an IP or CIDR, or obtained from the local " +
			"resolver. A non-public answer from the configured public-facing DNS lookup alone cannot " +
			"authorise contact. Unspecified, this-network, multicast, broadcast and IPv6 link-local " +
			"addresses are ineligible."),
		para("Without a relay, --active uses the local resolver for single-label names, a second attempt " +
			"at names the configured resolvers could not resolve, and PTR queries for non-public " +
			"addresses. dns.local_resolver overrides the machine resolver for these lookups while " +
			"preserving hosts-file and search-domain handling. The local resolver can forward queries. If " +
			"the same server is also listed in dns.resolvers, it can receive private PTRs in its " +
			"local-resolver role. Passive IP lookups skip all three local lookups."),
	}},
	{"setup", "Setup and local programs", []guideItem{
		para("A requested key test sends one authenticated request to the selected source. It can spend " +
			"quota. The endpoints are api.securitytrails.com, api.shodan.io, www.virustotal.com, " +
			"user.whoisxmlapi.com, api.platform.censys.io, dns.projectdiscovery.io, api.github.com, " +
			"api.certspotter.com, services.nvd.nist.gov and threatfox-api.abuse.ch. Setup also runs a " +
			"keyless threat-data update when asked. Source broker settings apply to it as to key tests. " +
			"nyx help threat-data describes what an update requests."),
		para("As nyx setup or nyx view opens, a release build of nyx (version vX.Y.Z) sends one keyless " +
			"request to api.github.com for its latest release. When that release is newer, nyx downloads " +
			"its build and SHA256SUMS from github.com, which redirects to release-assets.githubusercontent.com " +
			"or objects.githubusercontent.com, and replaces its own executable. It follows no redirect to " +
			"any other host. A broker set for api.github.com carries the lookup. self_update: false turns " +
			"it off."),
		para("nyx runs no other program, except gh to read an existing GitHub token when keys.github is " +
			"empty and no relay is set."),
	}},
	{"relay", "SOCKS5 relay", []guideItem{
		para("Set egress.socks5 or pass --socks5 host:port to route all nyx connections through a relay. " +
			"The same scope and passive-mode rules apply. nyx help socks5 describes setting one up, what " +
			"it receives and how nyx reads its replies."),
	}},
}

// passiveBoundaryHelp is the passive-boundary topic for s.
func passiveBoundaryHelp(s layout.Stream) string {
	return renderHelp(guideBlocks(passiveBoundarySections), s)
}

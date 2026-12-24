package schema

// fileDoc is the description of one file and of each of its columns, in one line each, for nyx
// help files. It is written beside the schema, not in it, so that the layout of the columns
// stays readable. applyDocs copies it onto the files and panics on a file or column the schema
// does not have; a column without a line here is left blank, which TestFiles_EveryFileAndColumnIsDescribed
// reports.
type fileDoc struct {
	doc  string
	cols map[string]string
}

// colDocs are a file's columns and what each holds.
type colDocs = map[string]string

// Descriptions that several files share.
const (
	severityDoc   = "Finding severity (high, medium or low)"
	detailDoc     = "Summary of the evidence for the finding"
	confirmedDoc  = "yes for a direct observation by nyx, no for a third-party report only"
	hostnamesDoc  = "The in-scope or candidate names that resolve to the address"
	bucketNameDoc = "The bucket's name, which is not a host name"
	bucketURLDoc  = "The host or URL that serves the bucket"
)

// docs is every file's description, by file name.
var docs = map[string]fileDoc{
	"scope.csv": {"Engagement inputs, netblocks derived from them and hostnames whose addresses fall within scope", colDocs{
		"type":   "The kind of item: root, org, asn or cidr (an input), netblock, or hostname (in scope by address)",
		"value":  "The item: a root domain, organisation, AS number, netblock or hostname",
		"source": "Where it came from: input, the AS input that brought a netblock in, or the address and netblock that brought a hostname in",
	}},
	"candidates.csv": {"Related items outside scope, ordered by strength of evidence", colDocs{
		"type":           "The kind of candidate: root, hostname, netblock, asn or organisation",
		"value":          "The candidate",
		"sources":        "The procedures or mechanisms that found it",
		"evidence_count": "Number of distinct (source, linking item) pairs supporting this candidate",
		"confidence":     "Confidence (high, medium or low) based on how many independent source families agree",
	}},
	"excluded.csv": {"Items left out of scope by an exclusion, and why", colDocs{
		"value":  "The excluded hostname, domain, address or netblock",
		"reason": "Why it is excluded: the exclusion that names it, or the excluded address it resolves to",
	}},
	"subdomains.txt":        {"The in-scope hostnames, one per line", nil},
	"unresolved.txt":        {"The in-scope names that did not resolve, one per line", nil},
	"wildcard-excluded.txt": {"Names dropped because their domain answers queries for arbitrary names (wildcard DNS), one per line", nil},
	"resolutions.csv": {"DNS records for in-scope names, including historical addresses and the source of each record", colDocs{
		"name":                  "The name the record belongs to",
		"type":                  "The record type (A, AAAA, CNAME, NS, MX, TXT, SOA, CAA or SRV), or A-historical or AAAA-historical for DNS history",
		"value":                 "The record's value: an address, a name or text",
		"source":                "Who reported it: resolve (nyx's own lookup), shodan or dnshistory. A shodan record that nyx's lookup does not confirm is not current",
		"self_hosted":           "On a root's NS record from nyx's lookup, yes or no for whether the server is the organisation's own; blank otherwise",
		"wildcard_match":        "yes when the name resolves only because its domain answers queries for arbitrary names (wildcard DNS), so it is not a real host; the name is also listed in wildcard-excluded.txt",
		"historical_first_seen": "For a DNS history address, when that history first saw it",
		"historical_last_seen":  "For a DNS history address, when that history last saw it",
	}},
	"ips.csv": {"Every address the names resolve to, with its owner, hosting provider, scope and port eligibility", colDocs{
		"ip":                  "The address",
		"asn":                 "The AS number that announces it, as AS<number>",
		"owner":               "AS holder if known, otherwise the netblock or provider used for attribution",
		"provider":            "The hosting provider that a published address range names",
		"service":             "The provider's service for the address, or its region when the range names no service",
		"in_scope":            "true when the address is inside an in-scope netblock",
		"port_eligible":       "true when nyx may port-check the address; false for shared infrastructure and addresses it must not contact",
		"hostnames":           "The non-excluded names that resolve to the address, and its PTR names",
		"registrant":          "Who the registry says holds the allocation (RDAP)",
		"registrant_netblock": "The registry allocation that contains the address",
		"registry":            "The registry that answered",
		"srv_ports":           "Ports that SRV records advertise for its in-scope names; nyx does not connect to them on that basis",
		"geo_country":         "The country the address is geolocated to",
		"geo_city":            "The city the address is geolocated to",
		"internetdb_tags":     "Shodan InternetDB's tags for the address",
		"internetdb_cpes":     "Shodan InternetDB's CPEs for the address",
		"internetdb_vulns":    "CVE IDs that Shodan InternetDB lists for the address",
	}},
	"provider-hosts.csv": {"Names that a shared cloud or SaaS provider serves, with the evidence for each match", colDocs{
		"hostname": "The name the provider serves",
		"provider": "The provider",
		"service":  "The provider's service; blank when the provider is not recognised",
		"evidence": "What matched: cname, range (a published address range) or asn",
		"cname":    "For cname evidence, the alias target that matched",
		"resolves": "true when the name resolves to an address",
	}},
	"web-services.csv": {"HTTP and HTTPS services with response details, TLS settings and web security observations", colDocs{
		"url":                  "Service origin (scheme and host, plus the port if non-default)",
		"host":                 "The host name or address the service was probed on",
		"environment":          "non-prod when a word of the host name marks a test system (qa, uat, test, dev, beta, staging, pentest and similar), else prod; blank for an address",
		"port":                 "The service's port",
		"scheme":               "http or https",
		"status":               "The HTTP status of the first response",
		"title":                "The page title of the final page",
		"challenge":            "The provider whose bot challenge answered in place of the page; blank when none did",
		"server":               "The Server header of the final response",
		"technologies":         "The technologies the responses showed, with versions where read",
		"redirect":             "Where the first response redirected to (its Location header)",
		"final_url":            "The URL of the final page after in-scope redirects",
		"tls_subject":          "The certificate's subject",
		"tls_sans":             "The names on the certificate",
		"tls_issuer":           "The certificate's issuer",
		"tls_expiry":           "When the certificate expires, as YYYY-MM-DD",
		"tls_version":          "The TLS version the service negotiated",
		"tls_cipher":           "The cipher suite the service negotiated",
		"tls_trust":            "Certificate validation result (trusted, expired, hostname-mismatch, self-signed or untrusted-chain). Blank without TLS",
		"hsts":                 "yes or no for whether an HTTPS service sent Strict-Transport-Security; blank when not assessed",
		"cookie_missing_flags": "Cookies set without the Secure or HttpOnly flag, each as its name followed by the flags it lacks: name(secure), name(httponly) or name(secure)(httponly)",
		"directory_listing":    "yes when the page is an automatic directory listing",
		"version_disclosure":   "The Server or X-Powered-By values of the first response that carry a version",
		"analytics_ids":        "Google Analytics and Tag Manager IDs the service's pages carry",
		"pixel_ids":            "Facebook pixel IDs the service's pages carry",
		"favicon_hash":         "The Shodan hash of the service's favicon, as a decimal integer",
		"copyright":            "The copyright line of the root page",
	}},
	"urls.csv": {"URLs that returned a response when nyx fetched them, including URLs discovered in scripts and archives", colDocs{
		"url":          "The URL",
		"host":         "The URL's host",
		"status":       "The HTTP status of the response",
		"title":        "The first title of an HTML page",
		"challenge":    "The provider whose bot challenge answered in place of the page; blank when none did",
		"found_by":     "The procedures that found the URL",
		"technologies": "The technologies the response showed",
	}},
	"technologies.csv": {"Each technology seen on each host and port, with its version, categories and CPE", colDocs{
		"technology": "The technology's name",
		"version":    "The version nyx read; blank when none showed",
		"categories": "The technology's categories, from Wappalyzer's data",
		"cpe":        "The technology's CPE, with the version when one was read",
		"host":       "The host name or address where it was seen",
		"port":       "The port where it was seen",
		"url":        "The service's URL when the probe saw it, else a page that showed it; blank for a Shodan report",
		"found_by":   "What saw it: httpprobe, crawl, shodan or shodan-host",
	}},
	"unfetched-urls.csv": {"Discovered URLs with no recorded response, including archived page variants and links the crawl skipped", colDocs{
		"url":      "The URL",
		"host":     "The URL's host",
		"found_by": "The procedures that found the URL",
	}},
	"open-ports.csv": {"Open TCP ports that nyx observed or Shodan reports, with banner, source and confirmation", colDocs{
		"ip":               "The address",
		"port":             "The TCP port",
		"banner":           "The first line of the service's banner, escaped; nyx's own when both sources have one",
		"hostnames":        hostnamesDoc,
		"source":           "Who reported the port: nyx, shodan, or both as nyx;shodan",
		"confirmed":        "yes when nyx completed a TCP handshake; no when only Shodan reports the port",
		"shodan_last_seen": "When Shodan last saw the port; blank when only nyx observed it",
		"product":          "The product a recognised SSH, FTP or SMTP banner names",
		"version":          "The version a recognised SSH, FTP or SMTP banner names",
		"technologies":     "The technologies Shodan's recorded HTTP response showed",
	}},
	"email-posture.csv": {"Email authentication results for each input root: MX, SPF, DMARC, DKIM and MTA-STS", colDocs{
		"root":           "The input root",
		"mx":             "The root's mail hosts",
		"spf":            "The root's SPF record",
		"spf_lookups":    "How many DNS lookups the SPF record needs, counting its includes",
		"dmarc":          "The DMARC record that applies to the root",
		"dmarc_policy":   "The policy the DMARC record sets: none, quarantine or reject",
		"dkim_selectors": "The DKIM selectors nyx found",
		"mta_sts":        "present or absent for a root with a mail host; blank otherwise",
		"mx_self_hosted": "The mail hosts that the organisation runs itself",
	}},
	"third-parties.csv": {"External dependencies for each root domain and the DNS records that establish them", colDocs{
		"root":      "The input root that depends on the third party, even when a subdomain gave the evidence",
		"mechanism": "How it depends on it: ns, mx, srv, txt-verification, spf, dmarc or cname",
		"domain":    "Domain of the external dependency identified by the mechanism column",
		"provider":  "The platform's name when nyx recognises it",
		"depth":     "Number of SPF includes or redirects between the root and this domain (0 for other mechanisms)",
	}},
	"code-mentions.csv": {"Public GitHub files that mention an in-scope root", colDocs{
		"repository": "The repository that holds the file",
		"path":       "The file's path in the repository",
		"url":        "The link to the file on GitHub",
		"hostnames":  "The hostnames in the file that matched",
		"root":       "The in-scope root that was searched for",
		"archived":   "true or false for whether the repository is archived; blank when GitHub did not say",
		"snippet":    "The matching line with up to three lines either side, separated by line breaks",
	}},
	"risk-takeover.csv": {"Subdomain takeover findings: names with a target that may be claimable, or a stale alias or address", colDocs{
		"severity": severityDoc,
		"target":   "The hostname at risk",
		"type":     "What was found: dns-nxdomain, http-fingerprint, storage-missing, storage-missing-link, dangling-alias or dangling-address",
		"service":  "The provider's service the name points to",
		"cname":    "The alias target",
		"detail":   detailDoc,
	}},
	"risk-exposure.csv": {"Managed databases that in-scope names lead to and that are open to the internet, non-production hosts that answer HTTP 200 from it, and Firebase databases anyone can read", colDocs{
		"severity":  severityDoc,
		"hostname":  "The in-scope name: an alias of the database endpoint, the non-production host, or the host whose pages name the Firebase database",
		"type":      "What was found: public-database, a database endpoint that resolves to a public address; non-production, a test system's name that answers HTTP 200; or firebase-readable, a Firebase Realtime Database that answers an anonymous read",
		"provider":  "The cloud provider; blank for non-production",
		"service":   "The database service, such as RDS, Redshift, Cloud SQL or Firebase Realtime Database; blank for non-production",
		"cname":     "The database endpoint the name's alias chain passes through; blank for non-production and firebase-readable",
		"addresses": "The public addresses the name resolves to; blank for non-production and firebase-readable",
		"detail":    detailDoc,
	}},
	"risk-storage.csv": {"Cloud-storage buckets that exist, are public or are listable, and that something in scope references", colDocs{
		"severity":      severityDoc,
		"provider":      "The storage provider",
		"name":          bucketNameDoc,
		"url":           bucketURLDoc,
		"exists":        "true: the bucket exists",
		"public":        "yes or no for whether an object in the bucket can be fetched without credentials; unknown when not checked",
		"listable":      "Whether anyone can list the bucket's contents; blank when not known",
		"object_count":  "How many objects the first listing held",
		"first_keys":    "The first object keys the listing showed",
		"referenced_by": "Up to five in-scope assets that reference the bucket",
	}},
	"risk-sensitive-paths.csv": {"Sensitive paths whose response matched the expected signature", colDocs{
		"severity":  severityDoc,
		"url":       "The full URL that answered, with its path",
		"path":      "The sensitive path that was requested",
		"status":    "The HTTP status of the response",
		"size":      "The size of the response in bytes",
		"signature": "The content signature that matched",
	}},
	"risk-email.csv": {"SPF, DMARC and MTA-STS weaknesses of each input root", colDocs{
		"severity": severityDoc,
		"root":     "The input root",
		"type":     "What was found, such as spf-missing, dmarc-none or mta-sts-missing",
		"detail":   detailDoc,
	}},
	"risk-dns.csv": {"Input roots that no CAA record protects, or whose zone DNSSEC does not sign", colDocs{
		"severity": severityDoc,
		"root":     "The input root",
		"type":     "What was found: caa-missing or dnssec-unsigned",
		"detail":   detailDoc,
	}},
	"risk-ports.csv": {"Open ports on the risky-port list", colDocs{
		"severity":  severityDoc,
		"ip":        "The address",
		"port":      "The TCP port",
		"banner":    "The first line of the service's banner, escaped",
		"hostnames": hostnamesDoc,
		"confirmed": confirmedDoc,
	}},
	"risk-certificates.csv": {"Expired, expiring or self-signed certificates, hostname mismatches and old TLS versions", colDocs{
		"severity":    severityDoc,
		"url":         "The web service's origin",
		"type":        "What was found: expired, expiring, hostname-mismatch, legacy-tls or self-signed",
		"tls_subject": "The certificate's subject",
		"tls_issuer":  "The certificate's issuer",
		"tls_expiry":  "When the certificate expires, as YYYY-MM-DD",
	}},
	"risk-shared-certificate.csv": {"Wildcard certificates that systems of different kinds present, one row per certificate name", colDocs{
		"severity":  severityDoc,
		"wildcard":  "The wildcard name in the certificate's subject, such as *.example.com",
		"type":      "What was found: wildcard, a wildcard certificate that services of two or more server products present",
		"servers":   "The server products that present it, from the Server header without its version, such as awselb or nginx",
		"hostnames": "The in-scope hostnames whose services present it, including those with no Server header",
		"urls":      "The web services that present it",
		"detail":    detailDoc,
	}},
	"risk-code-secret.csv": {"Public GitHub files that mention an in-scope root and hold what looks like a secret near it, one row per file", colDocs{
		"severity":     severityDoc,
		"url":          "The link to the file on GitHub",
		"type":         "What was found: secret, a likely credential in the lines around the root",
		"secret_types": "The kinds of secret found: password, secret, token, aws-access-key or private-key",
		"repository":   "The repository that holds the file",
		"path":         "The file's path in the repository",
		"root":         "The in-scope root that was searched for",
		"hostnames":    "The hostnames in the file that matched",
		"snippet":      "The lines around the root, as in code-mentions.csv, with the secret as found",
		"detail":       detailDoc,
	}},
	"risk-web-posture.csv": {"Web posture findings: missing HSTS, insecure cookies, directory listings, version disclosure, a CDN whose origin is down, framework debug pages, CORS that allows any site with credentials", colDocs{
		"severity": severityDoc,
		"url":      "The web service's origin",
		"type":     "What was found: missing-hsts, insecure-session, insecure-cookie, directory-listing, version-disclosure, origin-down, debug-page or cors-credentials",
		"detail":   detailDoc,
	}},
	"risk-wildcard.csv": {"Wildcard DNS zones where a name that does not exist reaches a live site, one row per zone", colDocs{
		"severity":     severityDoc,
		"zone":         "The zone whose wildcard record answers for any name",
		"type":         "What was found: live-app, a 2xx page for a made-up name, or default-vhost, the same page as a named host's",
		"url":          "The service of the made-up name nyx probed: a name under the zone that only the wildcard answers",
		"status":       "The HTTP status of that service's first response",
		"title":        "The title of that service's page",
		"same_page_as": "For default-vhost, the named in-scope hosts whose page has the same title or body",
		"addresses":    "The addresses the wildcard resolves to",
		"cname":        "The alias target the wildcard answers with, if any",
		"detail":       detailDoc,
	}},
	"risk-same-page.csv": {"Pages that hostnames whose names share no word all serve, one row per page", colDocs{
		"severity":     severityDoc,
		"hostname":     "The hostname the page likely belongs to: the first whose name has a word of the title, or else the first of the hostnames",
		"type":         "What was found: unrelated-names, three or more hostnames whose names share no word",
		"title":        "The page's title. Titles match ignoring case and repeated spaces",
		"favicon_hash": "The Shodan hash of the page's favicon, as a decimal integer, or empty when it has none",
		"hostnames":    "The in-scope hostnames that serve the page with a 2xx status",
		"urls":         "The web services of those hostnames that serve it",
		"detail":       detailDoc,
	}},
	"risk-eol-software.csv": {"Software past, or close to, the end of security support", colDocs{
		"severity":  severityDoc,
		"target":    "The web service's URL, or the ip:port of a banner",
		"hostnames": "For a banner, the names that resolve to its address",
		"type":      "eol (support has ended) or eol-approaching",
		"product":   "The product",
		"version":   "The version seen",
		"end_date":  "When security support for the release cycle ends",
		"seen":      "Where the version was seen: web or banner",
		"confirmed": confirmedDoc,
		"cves":      "The CVEs the NVD lists as affecting the version, as the eol-cves procedure found them. Empty before it has run, and for a product nyx has no CPE name for",
	}},
	"risk-origin-exposure.csv": {"Possible origin addresses for names behind a CDN or WAF, one row per name and address", colDocs{
		"severity":     severityDoc,
		"hostname":     "The name that sits behind the CDN or WAF",
		"provider":     "The CDN or WAF provider",
		"address":      "The address that may be the name's origin",
		"found_by":     "The evidence: historical, sibling-certificate or sibling-title",
		"confirmed_by": "For a confirmed origin, how: title or status-body-certificate",
		"confirmed":    "yes when the address answers for the name; no when it is only possible",
	}},
	"risk-abusive-network.csv": {"Addresses in networks or AS numbers that Spamhaus or ipapi.is list as abusive", colDocs{
		"severity":              severityDoc,
		"ip":                    "The address",
		"hostnames":             hostnamesDoc,
		"type":                  "The strongest match: drop-network, drop-asn, network or asn",
		"drop_networks":         "The Spamhaus DROP networks that hold the address",
		"drop_asn":              "The Spamhaus ASN-DROP entries for the AS that announces it",
		"networks":              "The ipapi.is abusive networks that hold the address",
		"asn":                   "The ipapi.is abusive AS entries for the AS that announces it",
		"drop_networks_updated": "The date of the Spamhaus DROP list used",
		"drop_asn_updated":      "The date of the Spamhaus ASN-DROP list used",
		"networks_updated":      "The date of the ipapi.is network list used",
		"asns_updated":          "The date of the ipapi.is AS list used",
	}},
	"risk-threatfox.csv": {"Addresses and hostnames that ThreatFox lists as indicators of compromise (IOCs)", colDocs{
		"severity":         severityDoc,
		"asset":            "The address or hostname ThreatFox lists",
		"asset_type":       "ip or hostname",
		"ioc":              "The IOCs, separated by semicolons: the IOC value, such as 1.2.3.4:443, a domain or a URL. A semicolon in a value is written %3B. Every other list below has one value per IOC, in this order, oldest first",
		"ioc_type":         "ip:port, domain or url, for each IOC",
		"threat_type":      "ThreatFox's code for what the IOC is, such as botnet_cc or payload_delivery, for each IOC",
		"malware":          "The malware ThreatFox names, such as Mozi, or Unknown malware, for each IOC",
		"confidence_level": "ThreatFox's confidence level, a whole number, for each IOC. nyx applies no confidence filter",
		"is_compromised":   "yes when ThreatFox marks the IOC as a compromised legitimate site, otherwise no, for each IOC",
		"ioc_first_seen":   "The date ThreatFox first saw each IOC. Not the first_seen column every file ends with, which dates the row in nyx",
		"ioc_last_seen":    "The date ThreatFox last saw each IOC; unknown for one with no date. Not the last_seen column every file ends with",
		"link":             "The IOC's ThreatFox page, for each IOC",
	}},
	"storage-unattributed.csv": {"Guessed cloud-storage buckets that nothing in scope references", colDocs{
		"provider":       "The storage provider",
		"name":           bucketNameDoc,
		"url":            bucketURLDoc,
		"exists":         "true: the bucket exists",
		"public":         "yes or no for whether an object in the bucket can be fetched without credentials; unknown when not checked",
		"listable":       "Whether anyone can list the bucket's contents; blank when not known",
		"object_count":   "How many objects the first listing held",
		"first_keys":     "The first object keys the listing showed",
		"generated_from": "The inputs the bucket's name was guessed from",
		"severity":       "low for a public or listable bucket; blank for a private one, which is no finding",
	}},
	"changes.csv": {"What is new, returned or gone since the run began", colDocs{
		"change":   "new, returned or gone",
		"kind":     "What changed, such as hostname, address, web service, certificate, open port or finding",
		"key":      "The item's identifier in the output files; a certificate's is its web service's url, subject, issuer and expiry, joined by |",
		"scope":    "in-scope, candidate or excluded where scope applies; blank otherwise",
		"severity": "For a finding, how serious it is",
	}},
}

// runDocs describe the RunColumns, which every CSV ends with.
var runDocs = map[string]string{
	"current":    "true for a current record, false for an earlier record that nyx no longer observes or derives",
	"first_seen": "When nyx first recorded the item",
	"last_seen":  "When nyx last recorded the item",
}

// RunColumnDoc is the one-line description of the RunColumn called name, or "" for any other.
func RunColumnDoc(name string) string { return runDocs[name] }

// applyDocs puts the descriptions of docs on tabs' files and columns.
func applyDocs() {
	used := map[string]bool{}
	for ti := range tabs {
		for fi := range tabs[ti].Files {
			f := &tabs[ti].Files[fi]
			d, ok := docs[f.Name]
			if !ok {
				continue
			}
			used[f.Name] = true
			f.Doc = d.doc
			named := map[string]bool{}
			for ci := range f.Columns {
				f.Columns[ci].Doc = d.cols[f.Columns[ci].Name]
				named[f.Columns[ci].Name] = true
			}
			for name := range d.cols {
				if !named[name] {
					panic("schema: " + f.Name + " has no column " + name + " to describe")
				}
			}
		}
	}
	for name := range docs {
		if !used[name] {
			panic("schema: no file " + name + " to describe")
		}
	}
}

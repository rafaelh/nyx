# Output files and export

`nyx recon` writes each engagement's results to `<output-dir>/<engagement>/`.
To browse them in a terminal, open that directory with [`nyx view`](#viewing-the-results).
To review a repeat run, start with [`changes.csv`](#what-changed-since-the-last-run).
For scripts, use the [JSON Lines export](#exporting-an-engagement).

## Output files

nyx writes a file only when it has rows and removes it when its last row disappears.
A missing `risk-*.csv` means there are no findings of that kind to report.
A file that exists can contain older results. Every CSV ends with three columns:

| Column | Meaning |
| --- | --- |
| `current` | Whether nyx still observes or derives this record. Use this column to distinguish current results from earlier observations. |
| `first_seen` | When nyx first recorded the item. |
| `last_seen` | When nyx last recorded the item. |

Rows have a consistent order in each file. For example, `candidates.csv` lists the
highest-confidence candidates first. The hidden `.nyx/` directory holds the state database
and run lock. Leave it intact.

### Scope and hosts

| File | What you'll find |
| --- | --- |
| `scope.csv` | Inputs, in-scope netblocks and roots, and their sources. For a hostname in scope by address, the row identifies the address and the netblock that brought it into scope. [Names on in-scope addresses](sources.md#names-on-in-scope-addresses) |
| `candidates.csv` | Related domains, hostnames, netblocks, autonomous systems and organisations outside scope. Confidence reflects how many independent sources support a candidate. Supply it as an input to promote it. [Ranked candidates](candidates.md) |
| `excluded.csv` | Excluded items and the reason for each exclusion. |
| `subdomains.txt` | In-scope hostnames, one per line. |
| `unresolved.txt` | In-scope names that did not resolve. |
| `wildcard-excluded.txt` | Names dropped because their domain answers queries for arbitrary names (wildcard DNS). |
| `resolutions.csv` | A, AAAA and CNAME records for in-scope names. Roots also have NS, SOA, TXT, CAA and MX records. Queried subdomains have NS, MX and TXT records. An in-scope domain that an SPF record includes or redirects to contributes TXT records. Roots and delegated zones have SOA, CAA and service-name SRV records. On a root's NS row from nyx, `self_hosted` is `yes` or `no`, and is blank otherwise. [Reading DNS and address evidence](#reading-dns-and-address-evidence) |
| `ips.csv` | Addresses, hostnames, ASN, owner, hosting provider, service or region, scope and port eligibility. Also includes RDAP registration details and ports advertised by SRV records. |
| `provider-hosts.csv` | Hostnames pointing to shared cloud or SaaS providers and the evidence for each match. [Names a third party serves](#names-a-third-party-serves) |

### Web, services and third parties

| File | What you'll find |
| --- | --- |
| `web-services.csv` | HTTP status, page title, server, technologies, redirects, TLS details, web posture evidence and web identifiers for each service. |
| `urls.csv` | URLs found by crawling, in scripts on crawled pages or in web archives. Each row gives the source and status. A crawled HTML page also has its first `<title>`, when available. |
| `open-ports.csv` | Open TCP ports observed by nyx or reported by Shodan, with banner, source and confirmation status. Recognised SSH, FTP and SMTP banners can supply `product` and `version`. [Shodan per address](sources.md#shodan-per-address) |
| `email-posture.csv` | SPF, DMARC and MX results per root. `mx_self_hosted` lists mail hosts the organisation runs, separated by `;`. For roots with a mail host, `mta_sts` is `present` if exactly one TXT record at `_mta-sts.<root>` begins with `v=STSv1`, and `absent` otherwise. Roots without a mail host have a blank value. |
| `third-parties.csv` | Dependencies of each input root, including its subdomains. For `spf`, domains named in a record nyx asked for directly have depth 0, and those reached only through an include or redirect have depth 1 or more. [Reading dependency rows](#reading-dependency-rows) |
| `code-mentions.csv` | Public GitHub files that mention an in-scope root. Each match identifies the repository, path, URL, root searched and matching hostnames (separated by `;`). A match that falls out of date keeps its URL. [GitHub code search](sources.md#github-code-search) |

Engagements created before nyx limited GitHub searches to public repositories keep their
earlier matches until `--redo github`. The `.nyx` database retains those records after the redo.
Share the output files and keep `.nyx/` private.

### Findings and changes

Use `nyx help findings` to look up finding types and severities.

| File | How to read it |
| --- | --- |
| `risk-takeover.csv` | Subdomain takeover findings. A medium `dangling-alias` means an external CNAME leads to no address. It identifies a stale record to remove. Whether someone can claim the target is unverified. |
| `risk-storage.csv` | Cloud-storage buckets with evidence of existence, public access or listable contents. |
| `storage-unattributed.csv` | Guessed cloud-storage buckets with no reference from an in-scope asset. |
| `risk-sensitive-paths.csv` | Paths whose responses matched the expected signature. nyx skips third-party hosts. If HTTP only redirects to HTTPS on the same host, nyx checks the HTTPS service once. |
| `risk-email.csv` | SPF, DMARC and MTA-STS weaknesses. A low `mta-sts-missing` finding means a root with a mail host lacks exactly one matching MTA-STS policy record. |
| `risk-ports.csv` | Open ports on the risky-port list. A Shodan-only report has `confirmed=no` and is one severity level lower. |
| `risk-certificates.csv` | Expired, expiring or self-signed certificates, hostname mismatches, and services that negotiate only TLS 1.0 or 1.1. |
| `risk-web-posture.csv` | Low-severity findings for missing HSTS, cookies without `Secure`, directory listings and version disclosure. nyx ignores the constant server identifiers `awselb/2.0` and `Microsoft-HTTPAPI/2.0` when checking for disclosed versions. |
| `risk-eol-software.csv` | Software past security support (`eol`, medium) or within `eol_warn_days` of that date (`eol-approaching`, low). Rows give the product, version, end date, evidence source (`seen` is `web` or `banner`) and confirmation status. Distribution builds and versions reported only by Shodan are one level lower. |
| `risk-origin-exposure.csv` | Possible origin addresses for hosts behind a CDN or WAF, one row per hostname and address. `found_by` lists the evidence (`historical`, `sibling-certificate`, `sibling-title`), separated by `;`. Possible origins are low severity. Confirmed origins are medium, with `confirmed=yes` and `confirmed_by` set to `title` or `status-body-certificate`. |
| `risk-abusive-network.csv` | One row per address matched by Spamhaus (`drop_networks`, `drop_asn`) or ipapi.is (`networks`, `asn`). The row includes in-scope hostnames and list update dates. The strongest match sets the type and severity, from `drop-network` (high) through `drop-asn` and `network` (medium) to `asn` (low). [List entries and column formats](abusive-networks.md#findings) |
| `changes.csv` | One row per new, returned or gone result in the latest run. [What changed since the last run](#what-changed-since-the-last-run) |

### Reading DNS and address evidence

In `resolutions.csv`, read `type` and `source` together. The source tells you who observed the
record. A delegated zone is a name below a root with NS records of its own. Only root NS lookups
check the addresses of name servers. [Records of every name](sources.md#records-of-every-name)

| DNS source | Meaning |
| --- | --- |
| `resolve` | nyx looked up the record. |
| `shodan` | Only Shodan reported it. This alone cannot mark a name resolved or trigger contact, port checks or probes. |
| `resolve;shodan` | Both sources currently report the same record. If Shodan stops reporting it, a still-current nyx lookup shows `resolve`. |
| Blank | A former Shodan record retains its name, type and value. |
| `dnshistory` | An earlier address for a hostname behind a CDN or WAF. Types `A-historical` and `AAAA-historical` carry `historical_first_seen` and `historical_last_seen`. These dates are blank on other rows. nyx excludes historical addresses from probing, port checks and wildcard detection. |

In `ips.csv`, a published address range identifies the hosting provider even if the owner lookup
fails. It takes precedence over the ASN. If the provider publishes a region but no service, the
service column gives the region. The `rdap` procedure supplies `registrant`, `registrant_netblock`
and `registry`.

Port eligibility and port evidence answer different questions:

- **Is the address eligible?** Cloudflare and Fastly ranges are shared and nyx skips port checks
  on them. DigitalOcean and Linode ranges generally host customer machines. An in-scope hostname
  resolving there is eligible unless the origin AS belongs to a CDN, as with some Akamai addresses
  in Linode's ranges. Overlapping providers appear together, separated by `;`. If either classifies
  the address as shared, nyx treats it as shared. An active run can therefore check DigitalOcean
  addresses that an older run skipped before nyx used DigitalOcean's published ranges.
- **Is a port advertised?** `srv_ports` lists ports from SRV records for the address's in-scope
  hostnames. nyx reports the advertisement without connecting to the port on that basis.
- **Was a port observed open?** In `open-ports.csv`, `confirmed=yes` means nyx completed a TCP
  handshake. The `source` is `nyx`, `shodan` or `nyx;shodan`. A blank `shodan_last_seen` means
  only nyx observed the port.

### Reading dependency rows

In `third-parties.csv`, `root` is the input root that depends on the third party, even when
a subdomain supplied the evidence. Use `mechanism` to interpret `domain` and `provider`.

| Mechanism | What the row identifies |
| --- | --- |
| `ns`, `mx`, `srv` | The registrable domain of the target. External NS and MX targets of subdomains appear under their input root. A provider with several domains can have one row with a blank `domain`, as with Amazon Route 53's numbered name-server domains. |
| `txt-verification` | The platform named by a recognised TXT verification record. For an unlisted vendor, nyx uses the vendor text from `<vendor>-domain-verification=…`, `<vendor>-site-verification=…` or `<vendor>-verification=…`. |
| `spf`, `dmarc` | The domain as written in the record. |
| `cname` | The platform's name suffix, or the registrable domain of the alias target when the platform is unknown. |

`depth` counts SPF include or redirect steps. For example, if a root's SPF record includes
domain A, the row for A has depth 0. If A's record includes B, the row for B has depth 1.
If nyx also asks A for its own records directly, B has depth 0. Other mechanisms have depth 0,
as do older rows whose original depth is no longer available.

## Names a third party serves

A hostname can be in scope while a vendor operates the service behind it. For example,
`support.example.com` might point to a help-desk platform. nyx still resolves and probes the
name and lists its web service. It skips sensitive-path checks and script parsing, and suppresses
web-posture and certificate hostname-mismatch findings. A mismatched certificate can name other
customers of the vendor, so nyx also excludes those names from candidate ranking.

nyx identifies a third-party service in either of these cases:

- The CNAME chain reaches a known SaaS platform, or the address falls within that platform's ranges.
- For a name under an input root, the first CNAME target outside all input roots matches no known
  platform. nyx uses that target's registrable domain as the third party. The address remains
  eligible for port checks unless other evidence identifies it as shared.

Known cloud and CDN platforms such as CloudFront, Azure App Service, Azure Container Apps and
Heroku can run the organisation's own workload. Pointing to one of these platforms alone does
not classify a hostname as third-party served.

Review the `cname` rows in `third-parties.csv`. A blank `provider` flags an unrecognised
domain. In `provider-hosts.csv`, the same hostname lists that domain as `provider` and leaves
`service` blank. If `www.example.com` points to `lb.example-hosting.net` and the organisation
owns both domains, add `example-hosting.net` as another root so nyx recognises it as in scope.

## What changed since the last run

On a repeat run, nyx compares current results at the start and end of the invocation.
It tracks which items appear or disappear. An item that stays visible with a different title,
banner or other attribute generates no change.

| Change | At the start | At the end |
| --- | --- | --- |
| `new` | No record of this item | Visible |
| `returned` | On record but hidden or no longer current | Visible again |
| `gone` | Visible | Hidden or no longer current |

For example, excluding a previously visible hostname can produce two rows. The hostname is
`gone`, and the excluded name is `new`. A finding can also `return` when nyx derives it again.

**Where to look**

- **`changes.csv`** gives each item's `change`, `kind` (such as `hostname` or `web service`)
  and `key` (its identifier in the output). The `scope` column gives the applicable classification
  for hostnames, candidates, excluded names and netblocks. It gives `in-scope` for records visible
  only through an in-scope host or address, and is blank where scope does not apply. Findings also
  have a `severity`. A `gone` row keeps its previous scope and severity and has `current=false`.
  nyx replaces the file each run and removes it when there are no changes.
- **The console summary** ends with “Since last run”. It counts new and returned hostnames,
  addresses, web services, open ports, candidates and findings together under “new”. It also
  counts gone findings and lists the new high- and medium-severity findings.
- **The JSON run summary** has a `changes` object. Its `counts` array holds one
  `{kind, change, n}` entry per nonzero count, sorted by kind and then change. It counts
  `new` and `returned` separately. Its `findings` array lists the new high and medium findings
  in the same format as the summary's main `findings` array.

On the first run of an engagement with no existing records, there is no baseline. nyx omits
the CSV and the console change summary and sets JSON `changes` to `null`.

**What counts in a comparison**

The comparison covers hostnames, addresses, DNS records, web services, URLs, open ports, email
posture, third parties, code mentions, findings, candidates, excluded names and netblocks. It
covers one run at a time and omits internal records and supporting evidence.

An interrupted run writes changes for the work completed and exits 130. A run that reaches its
deadline also reports completed work. Resuming starts a new comparison from the last results the
interrupted run wrote.

A passive run preserves records previously observed only by procedures that contact the target.
nyx recalculates findings on every run, so a finding can appear or disappear even without
contact. For example, a certificate can expire between runs, or a change to
`--cert-expiry-days` can move it inside the warning period.

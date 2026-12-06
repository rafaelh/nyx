# Output files and export

`nyx recon` writes each engagement's results to `<output-dir>/<engagement>/`.
To browse them in a terminal, open that directory with [`nyx view`](#viewing-the-results).
To review a repeat run, start with [`changes.csv`](#what-changed-since-the-last-run).
For scripts, use the [JSON Lines export](#exporting-an-engagement).

## Output files

nyx writes a file only when it has rows and removes it when its last row disappears.
A missing `risk-*.csv` means there are no findings of that kind to report.
A file that exists can contain older results. The last three columns of every CSV describe the record's history.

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
| `resolutions.csv` | A, AAAA and CNAME records for in-scope names. Roots and queried subdomains also have NS, MX and TXT records. An in-scope domain that an SPF record includes or redirects to contributes TXT records. Roots and delegated zones have SOA, CAA and service-name SRV records. On a root's NS row from nyx, `self_hosted` is `yes` or `no`, and is blank otherwise. [Reading DNS and address evidence](#reading-dns-and-address-evidence) |
| `ips.csv` | Addresses, hostnames, ASN, owner, hosting provider, service or region, scope and port eligibility. Also includes RDAP registration details, ports advertised by SRV records, geolocation and Shodan InternetDB's tags, CPEs and CVE IDs. |
| `provider-hosts.csv` | Hostnames pointing to shared cloud or SaaS providers and the evidence for each match. [Names a third party serves](#names-a-third-party-serves) |

### Web, services and third parties

| File | What you'll find |
| --- | --- |
| `web-services.csv` | HTTP status, page title, server, technologies, redirects, TLS details, web posture evidence and web identifiers for each service. `challenge` names the provider when a bot challenge answered in place of the service's page. [Bot challenges](#bot-challenges) |
| `urls.csv` | URLs nyx fetched, found by crawling, in scripts on crawled pages or in web archives. Each row gives the source and status. An HTML page also has its first `<title>`, when available. `technologies` lists what the response showed, and `challenge` names the provider of a bot challenge that answered in place of the page. |
| `technologies.csv` | Each technology seen on each host and port, with its version, categories and CPE. [Reading technologies](#reading-technologies) |
| `unfetched-urls.csv` | URLs nyx has no response from, with the source of each. Most come from web archives, which list every variation of a page's parameters separately. nyx requests each archived page once, without its query (`archived-pages`), so the variants stay here. Others are links the crawl recorded but did not fetch, pages over `archived_pages.max_per_origin`, or URLs fetched without an answer. |
| `open-ports.csv` | Open TCP ports observed by nyx or reported by Shodan, with banner, source and confirmation status. Recognised SSH, FTP and SMTP banners can supply `product` and `version`. When Shodan recorded an HTTP response, `technologies` lists what its headers and page showed. [Shodan per address](sources.md#shodan-per-address) |
| `email-posture.csv` | SPF, DMARC and MX results per root. `mx_self_hosted` lists mail hosts the organisation runs, separated by `;`. For roots with a mail host, `mta_sts` is `present` if exactly one TXT record at `_mta-sts.<root>` begins with `v=STSv1`, and `absent` otherwise. Roots without a mail host have a blank value. |
| `third-parties.csv` | Dependencies of each input root, including its subdomains. For `spf`, domains named in a record nyx asked for directly have depth 0, and those reached only through an include or redirect have depth 1 or more. [Reading dependency rows](#reading-dependency-rows) |
| `code-mentions.csv` | Public GitHub files that mention an in-scope root. Each match identifies the repository, path, URL, root searched and matching hostnames (separated by `;`). When available, `archived` gives the repository status and `snippet` shows the matching line with up to three lines either side, separated by line breaks. A match that is no longer current keeps only its URL and history columns. [GitHub code search](sources.md#github-code-search) |

Engagements created before nyx limited GitHub searches to public repositories keep their
earlier matches until the search is [refreshed](#running-an-engagement-again) or `--redo github`
runs. The `.nyx` database retains those records after the refresh or redo.
Share the output files and keep `.nyx/` private.

### Findings and changes

Use `nyx help findings` to look up finding types and severities.

| File | How to read it |
| --- | --- |
| `risk-takeover.csv` | Subdomain takeover findings. A medium `dangling-alias` means an external CNAME leads to no address. It identifies a stale record to remove. Whether someone can claim the target is unverified. |
| `risk-storage.csv` | Cloud-storage buckets with evidence of existence, public access or listable contents. |
| `storage-unattributed.csv` | Guessed cloud-storage buckets with no reference from an in-scope asset. |
| `risk-sensitive-paths.csv` | Paths whose responses matched the expected signature. nyx skips third-party hosts. If HTTP only redirects to HTTPS on the same host, nyx checks the HTTPS service once. |
| `risk-email.csv` | SPF, DMARC and MTA-STS weaknesses. A root with a mail host gets a low `mta-sts-missing` finding if zero or multiple TXT records match the MTA-STS policy prefix. |
| `risk-ports.csv` | Open ports on the risky-port list. A Shodan-only report has `confirmed=no` and is one severity level lower. |
| `risk-certificates.csv` | Expired, expiring or self-signed certificates, hostname mismatches, and services that negotiate only TLS 1.0 or 1.1. |
| `risk-web-posture.csv` | Low-severity findings for missing HSTS, cookies without `Secure`, directory listings and version disclosure. nyx ignores the constant server identifiers `awselb/2.0` and `Microsoft-HTTPAPI/2.0` when checking for disclosed versions. |
| `risk-eol-software.csv` | Software past security support (`eol`, medium) or within `eol_warn_days` of that date (`eol-approaching`, low). Rows give the product, version, end date, evidence source (`seen` is `web` or `banner`) and confirmation status. Distribution builds and versions reported only by Shodan are one level lower. |
| `risk-origin-exposure.csv` | Possible origin addresses for hosts behind a CDN or WAF, one row per hostname and address. `found_by` lists the evidence (`historical`, `sibling-certificate`, `sibling-title`), separated by `;`. Possible origins are low severity. Confirmed origins are medium, with `confirmed=yes` and `confirmed_by` set to `title` or `status-body-certificate`. |
| `risk-abusive-network.csv` | One row per address matched by Spamhaus (`drop_networks`, `drop_asn`) or ipapi.is (`networks`, `asn`). The row includes in-scope hostnames and list update dates. The strongest match sets the type and severity, from `drop-network` (high) through `drop-asn` and `network` (medium) to `asn` (low). [List entries and column formats](abusive-networks.md#findings) |
| `changes.csv` | One row per new, returned or gone result in the latest run. [What changed since the last run](#what-changed-since-the-last-run) |

### Reading DNS and address evidence

In `resolutions.csv`, read `type` and `source` together. A delegated zone is a name below a root with NS records of its own. Only root NS lookups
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

- **Is the address eligible?** Cloudflare and Fastly ranges are shared and nyx skips port checks
  on them. DigitalOcean and Linode ranges generally host customer machines. An in-scope hostname
  resolving there is eligible unless the origin AS belongs to a CDN, as with some Akamai addresses
  in Linode's ranges. Overlapping providers appear together, separated by `;`. If either classifies
  the address as shared, nyx treats it as shared. DigitalOcean addresses that older runs skipped can now
  receive port checks because nyx uses DigitalOcean's published ranges.
- **Is a port advertised?** `srv_ports` lists ports from SRV records for the address's in-scope
  hostnames. nyx reports the advertisement without connecting to the port on that basis.
- **Where is it, and what is known of it?** `geo_country` and `geo_city` come from the
  `geolocation` procedure, and `internetdb_tags`, `internetdb_cpes` and `internetdb_vulns` (CVE
  IDs) from the `internetdb` procedure. `hostnames` also holds the address's PTR names. nyx asks
  only about public addresses that aren't shared infrastructure, so these stay blank for a CDN or
  WAF edge, a SaaS platform's address or a non-public address. Cloud machines are still asked
  about. `nyx view` leaves these five columns out of the table and shows them when you open the
  address's row. See [Address details](sources.md#address-details).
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
as do rows that are no longer current.

### Reading technologies

nyx names technologies with [Wappalyzer's fingerprints](https://github.com/projectdiscovery/wappalyzergo),
which match response headers, cookies and page content. It reads every response the HTTP probe
receives, including redirects, every page the crawl fetches, and the HTTP responses Shodan
recorded. Shodan's responses give technologies under `--passive`, without contacting the target.

`technologies.csv` has one row for each technology, version, host and port. When a page shows
a technology without its version and another response on the same host and port shows the
version, the versioned row includes both. `categories` and `cpe` come from Wappalyzer's data
for the technology, and `cpe` includes the version when nyx read one. `url` is the service's
URL when the probe saw the technology, and otherwise a page that showed it. It is blank for a
Shodan report. `found_by` lists `httpprobe`, `crawl`, `shodan` or `shodan-host`.

## Names a third party serves

A hostname can be in scope while a vendor operates the service behind it. For example,
`support.example.com` might point to a help-desk platform. nyx still resolves and probes the
name and lists its web service. It skips sensitive-path checks and script parsing, and suppresses
web-posture and certificate hostname-mismatch findings. A mismatched certificate can name other
customers of the vendor, so nyx also excludes those names from candidate ranking.

nyx uses two rules to identify a third-party service.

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

## Bot challenges

Some hosts and WAFs answer an unfamiliar client with a bot challenge rather than the page it
asked for: a short page that sends a browser to a script that proves it is one. nyx recognises
the challenges of SiteGround, Cloudflare, AWS WAF and Vercel by the headers they mark them with,
and SiteGround's also by its redirect to `/.well-known/sgcaptcha/`. A challenge says nothing
about the page it stands in for, so:

- **The first time.** A service or URL first seen through a challenge is recorded with the
  challenge's status, such as `202`, and `challenge` names the provider. The service has no
  posture evidence or favicon hash, as the challenge's cookies and icon are not the site's.
- **Later runs.** When a refresh meets a challenge, the job keeps what it found before. A page
  that answered earlier keeps its status and title, and nothing the job found before becomes
  `gone`. `jsparse` and `sensitive-paths` keep the URLs and findings they had.
- **The rest of the run.** The crawl stops at the first challenge, since the pages after it would
  get one too. For the same reason, once an origin has answered with a challenge, the run sends
  it no archived page, script or sensitive-path request. Those jobs keep their earlier results.
- **The warning.** Each procedure that met challenges says so once per run, such as
  `crawl: 4 jobs got a SiteGround bot challenge instead of an answer; their earlier results are
  kept`. Run again from another network or later to refresh the results.
- **Fewer challenges.** Providers judge mostly the source address's reputation, so a run from a
  cloud or VPN address meets more of them. On an authorised engagement, the surest fix is to ask
  the target to allowlist your address, or a User-Agent made distinct with
  `http.user_agent_suffix`. A lower `rate.per_host` or `concurrency` also helps: the rate is per
  address nyx dials, so a site served from several CDN addresses receives more than it.

## Running an engagement again

A plain re-run of an existing engagement (`nyx recon -e <name>`) refreshes it. Each procedure
performs its earlier jobs again when the run reaches it, and a result its jobs no longer find
becomes `gone` in `changes.csv` and has `current=false`.

- **A run cut short.** A run that is interrupted, reaches its `--timeout` or fails leaves its
  refresh in progress. The next run carries on from where it stopped rather than starting again,
  so repeated runs under a deadline still finish.
- **A backlog.** A procedure that deferred jobs to the next run under its per-run cap, or stopped
  on a 429 or a rejected key, is not refreshed again until a run completes its remaining jobs.
  Otherwise each run would repeat the same first part of its work.
- **Sources that take a key.** A procedure that uses an API key, such as `shodan-host`,
  `reverseip` or `dnshistory`, keeps the jobs it completed the same day (UTC), so two runs in
  one day don't spend the quota twice.
- **Procedures that don't run.** A procedure turned off by `--skip`, a target procedure under
  `--passive` or one without its key keeps its earlier results. The next run that runs it
  refreshes it.
- **Procedures not refreshed.** A procedure in the `no_refresh` setting keeps its earlier results
  and does only new work, as under `--resume`, and the console says so. By default that is
  `archived-pages`, which requests every page the web archives list and takes a long time.
  `--redo archived-pages` performs it again; `--no-refresh none` refreshes every procedure for one
  run. The Refresh column of `nyx setup`'s Skip tab edits the setting.
- **`--resume`** keeps earlier results and does only new or unfinished work: jobs not yet
  completed, failed jobs, and the jobs that new scope or a changed setting adds.
- **`--redo <procedure>`** performs every job of that one procedure again, and does only new or
  unfinished work in the rest.
- **Bot challenges.** A job answered with a bot challenge keeps its earlier results. See
  [Bot challenges](#bot-challenges).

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
`gone`, and the excluded name is `new`. A previously withdrawn finding appears as `returned` if nyx derives it again.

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

## Viewing the results

Open an engagement directory to browse its CSV and text files in a read-only terminal viewer.
You can also open the parent directory to choose an engagement.

```sh
nyx view ./output/acme
nyx view ./output
```

With no argument, `nyx view` opens the current directory. It recognises results by
`.nyx/state.db` or any known output file, so a shared copy of the CSV and text files works on
its own. If the directory contains results, the viewer opens them directly. Otherwise it checks
the immediate subdirectories. One match opens automatically. Multiple matches appear in a
chooser sorted by name. Press `enter` or click to open the selected engagement.

The viewer needs a terminal on stdin and stdout and a screen at least 80 columns wide and
16 lines tall. Without a terminal it exits 2. If the directory is missing, unreadable or contains no results, the viewer
exits 3 (`NOT_FOUND`). The `--json` flag formats errors. For a pipeline, use
[`nyx recon export`](#exporting-an-engagement).

### Finding a result

For example, to review one hostname, press `/`, type the name and press `enter`. The filter
follows you across tabs. In **Hosts**, open a matching DNS row to see its full values and
any current findings. Press `c` to narrow the view to current records or `esc` to clear the filter.

| Tab | Files in display order |
| --- | --- |
| Scope | `scope.csv`, `candidates.csv`, `excluded.csv` |
| Hosts | `subdomains.txt`, `unresolved.txt`, `wildcard-excluded.txt`, `resolutions.csv`, `ips.csv`, `provider-hosts.csv` |
| Web | `web-services.csv`, `urls.csv`, `technologies.csv`, `unfetched-urls.csv` |
| Services | `open-ports.csv`, `email-posture.csv` |
| Third parties | `third-parties.csv`, `code-mentions.csv` |
| Findings | `risk-*.csv` files, then `storage-unattributed.csv` |
| Changes | `changes.csv` |
| Other | Additional non-hidden `.csv` and `.txt` files in name order. This tab appears only when such files exist. |

The first seven tabs always appear. Each file has a heading and row count. If a file cannot
be read or parsed, its section shows the error and the other files remain available.
`unfetched-urls.csv` starts folded. Once you unfold it, it stays unfolded when you read the
files again.

The viewer reads the files again by itself when their sizes or modification times change, so
you can leave it open while `nyx recon` runs. It checks every two seconds while the terminal
has focus. In terminals that don't report focus, it keeps checking. Your folds, selection,
filter and sort stay in place. It waits while the sort list is open, because a read closes it.

### Keys and mouse controls

| To | Use |
| --- | --- |
| Switch tabs | `←` / `→`, `shift+tab` / `tab`, or click a tab |
| Move through rows | `↑` / `↓` or `k` / `j` for one line, `pgup` / `pgdn` for a page, `home` / `end` for the first or last line. The mouse wheel scrolls. |
| Jump to the previous or next file or group heading | `[` / `]` |
| Fold or unfold a heading, or show or hide a row's details or a text-file entry's findings | `enter` or click |
| Fold all files in this tab | `z` |
| Fold all groups, or reopen them if all are folded | `g` |
| Unfold all files and groups | `Z` |
| Filter all tabs, toggle current rows only, or sort the selected file | `/` to filter, `c` for current rows, `s` to sort |
| Read the files again now | `r` |
| Copy the selection | `y` copies a file heading's path, a group heading's value, a row's values separated by tabs (without `current`, `first_seen` and `last_seen`), a detail line's whole value or a text-file line. It uses the terminal's clipboard sequence (OSC 52), which some terminals turn off. In tmux, set `set-clipboard on`. |
| Copy visible text | Press `F2`, drag to select and use your terminal's Copy shortcut. Press `F2` again to resume mouse controls. |
| Show all keys | `?` opens the list. Press `?` or `esc` to close it. |
| Switch to `nyx setup` | `S`, or click Setup at the right of the tabs. `V` or View there switches back. Each keeps its place. `nyx setup` reads the config file only when it is first shown. |
| Quit | `q` or `ctrl+c` exits with status 0. In the filter field, `q` enters text. With unsaved changes in `nyx setup`, it switches there and asks whether to save them. |

`esc` first closes an open filter field, sort list or key list. Outside those controls it clears
an active filter, then returns to the directory chooser if you used one. With neither a filter
nor a chooser, it quits. Folding a file preserves its groups' fold states. The bulk fold and
unfold keys also preserve open row details.

### Reading rows and related findings

A `▸` marks a collapsed heading or row and `▾` marks an expanded one. A row whose line already
shows everything about it has no marker and does not open. Tables dim older rows
except in `changes.csv`. With `NO_COLOR` or `TERM=dumb`, markers identify the selection, older
rows and folds. Text files show one value per line.

If a value exceeds a third of the screen width, the table shortens it with `…`. When columns
still do not fit, the viewer drops the timestamps first and reports how many columns are hidden.
Open a row to see the non-empty values its line does not show in full, such as shortened text
and hidden columns like the timestamps. The details leave out the grouping column, which the
group heading already shows. The table omits `current`, and dims older rows instead.

| Files | Grouped by |
| --- | --- |
| `risk-*.csv`, `storage-unattributed.csv` | `severity`, in high, medium, low order, followed by other values |
| `resolutions.csv` | `name` |
| `open-ports.csv` | `ip` |
| `urls.csv`, `unfetched-urls.csv`, `web-services.csv` | `host` |
| `technologies.csv` | `technology` |
| `third-parties.csv` | `root` |
| `code-mentions.csv` | `repository` |
| `scope.csv` | `type` |
| `changes.csv` | `change` |

Most groups appear in the order their values first occur in the file. Empty values appear last,
under `(none)` for current rows and `(no longer current)` for older rows. Older web and URL
rows fall back to the host in their URL when possible. Their stored `host` stays blank.
Older code mentions group under `(no longer current)`. Files without a grouping column appear
as a single table.

In `unfetched-urls.csv`, the viewer shows URLs by page: the URL without its query, on its
host whatever the scheme. A URL with a query, or with another scheme, is a variant of its page.
When `urls.csv` has a current row for the page, such as one `archived-pages` fetched, the page's
variants move under that row. Otherwise they become one row for the page, with every source, the
earliest `first_seen` and the latest `last_seen`. Open the row to see its `variants`, one a line:
a query such as `?date=20080404` when it has the row's scheme, and else the whole URL. The filter
matches them too. The files keep one row per URL, and rows no longer current are not folded.

In `technologies.csv`, each technology's heading also shows its categories, which its rows and
their details leave out. Rows start with the host and port, then the version. The viewer joins
rows that differ only in `port`, `url` and `found_by` into one row, such as `80, 443`. The
joined row shows the earliest `first_seen` and the latest `last_seen`. The file keeps one row
per port.

In **Hosts**, a `(finding)` or `(2 findings)` tag beside a DNS group or text-file entry means
that current findings reference that host or address. The tag takes the highest severity's
colour. Open a row in the group, or the text-file entry itself, to read each finding's severity,
category, type and detail (or other available columns). The details list the findings under one
`findings:` label, one bullet each, highest severity first. A text-file entry lists every finding
that references its host. A DNS record's details list only the findings that fit its type:

| Record type | Findings in its details |
| --- | --- |
| `A`, `AAAA`, and their `-historical` forms | Every category except email and takeover. |
| `CNAME` | Takeover. |
| `MX`, `TXT` | Email, such as a missing DMARC record. |
| Any other, such as `NS`, `SOA`, `CAA` or `SRV` | None. |

The following files link individual records to findings in their row details.

| Open a row in | Related findings |
| --- | --- |
| `ips.csv` | Abusive-network or origin-exposure findings for the address. |
| `provider-hosts.csv` | Takeover findings for the hostname. |
| `web-services.csv` | Web posture, certificate or end-of-support findings for that URL, and sensitive-path findings on the service. |
| `open-ports.csv` | Risky-port and end-of-support findings for that IP and port. |
| `email-posture.csv` | Email findings for the root, such as a missing DMARC record. |

In every tab, a row's details end with the technologies seen on the hosts and addresses it
names, under `technologies:`, one a line with its version and categories. A row with a `port`
column lists only the technologies seen on that port. A row of `unfetched-urls.csv` lists none,
because nyx has no response from it. In `resolutions.csv`, only address records (`A`, `AAAA`
and their `-historical` forms) list everything seen on their name and address. An `MX` record
lists only the mail technologies (Wappalyzer's Email and Webmail categories) seen on its name
and mail server. Other records list none. These come from `technologies.csv`, so
results written before it existed show none until `nyx recon` writes the files again. When
they list any, the details leave out the row's own `technologies` column, which they cover.

### Filtering, sorting and refreshing

**Filter.** The `/` field matches substrings, ignoring case. It searches full cell values,
including hidden columns, and each line of a text file. It skips `current`, `first_seen` and
`last_seen`. Use the left and right arrows to edit. Press `enter` to keep the filter, `/` to edit
it again or `esc` to clear it. The viewer initially shows all rows. The current-only toggle
applies to CSV files except `changes.csv`.

When either filter is active, headings show counts such as `3 of 120 rows`. Empty groups
disappear and empty tabs show `∅`. If the selected row disappears, the selection moves to the
nearest visible line. Your folds stay in place.

**Sort.** Press `s` and select a column, including one hidden from view. Select it once for
ascending order and again for descending order. Choose `file order` to restore the original
order or `esc` to dismiss the list. Each file keeps its own sort. In grouped files the sort
applies within each group. Text files offer ascending or descending value order.

The heading shows the active sort, for example `sorted by status ↑`. Numbers, dates and IP
addresses sort by value when every non-empty cell has that type. Severity and confidence sort
by level, with high first in ascending order. Other values sort as case-insensitive text.
Empty cells come last in either direction, and ties retain their file order.

**Refresh.** The viewer reads local output files when it opens and when you press `r`. You can
leave it open during a recon run. It takes no lock, opens no database or config file, and makes
no network requests. It strips terminal control sequences before displaying file contents.

During a refresh, `Working…` appears while the previous results remain usable. The viewer
preserves your tab, filters, sorts, folds and selected row where possible. If that row
disappears, the selection stays at the same position. If **Other** disappears, the viewer
opens **Changes**. The notice shows the local time of the last read. If a refresh fails, the
previous results stay on screen and the notice gives the error until the next keypress.

## Exporting an engagement

Use `nyx recon export -e <name>` to read an engagement from a script. It writes one JSON object
per line to stdout. The export's field names, kind names and stored attribute names are stable.
CSV columns and the derived attributes of a `finding` can change.

The first command exports the whole engagement. The second selects current hostnames and web services.

```sh
nyx recon export -e acme > acme.jsonl
nyx recon export -e acme --current --kind hostname --kind web_service --output hosts.jsonl
```

| Option | Effect |
| --- | --- |
| `--current` | Include only current records. By default the export includes earlier records too. |
| `--kind <kind>` | Select a kind. Repeat the flag to select several, and combine it with `--current` as needed. `nyx recon export --help` lists the kinds, including `input` and `exclusion`. |
| `--output <file>` | Write to a temporary file beside the destination and rename it into place on success. A failed write leaves an existing destination intact. |
| `--output-dir`, `--config` | Locate the engagement using the same settings as a recon run. |
| `--json` | Format errors as JSON. Successful output is always JSON Lines, with no envelope, cap or pagination. |

### Reading an export line

Inputs appear first. Each has `kind` set to `input`, a `type` (`root`, `org`, `asn` or `cidr`),
a `value` and an `added` timestamp. Exclusions follow, with `kind` set to `exclusion`, a `value`
and an `added` timestamp. The remaining lines are records, sorted by kind and then key.

| Record field | Meaning |
| --- | --- |
| `kind`, `key` | The record type and its identifier within that type. |
| `attrs` | Attributes from current observations and analyses. A record that is no longer current has `{}`. |
| `current`, `first_seen`, `last_seen` | Whether the record is current and when it was first and last recorded. |
| `procedures` | Sorted list of procedures that currently observe the record. The field is always present. An empty list (`[]`) means no procedure currently observes it. |
| `analysis` | Present when nyx currently derives the record. The value identifies the analysis that produced it. |
| `scope` or `shown` | The record's scope classification, or a boolean indicating whether the engagement's scope makes the record visible in the output. |

**Scope.** Hostnames, roots, netblocks, autonomous systems, organisations and excluded items
can have `scope` set to `in-scope`, `candidate` or `excluded`. A value of `candidate` corresponds
to a row in `candidates.csv`. An organisation that matches neither an organisation input nor
a candidate has `shown: false`. Other kinds use `shown`. nyx calculates these fields at export
time, using the engagement inputs and configuration, so they reflect later exclusions.

**Provenance.** A procedure observes a record. An analysis derives one from evidence.
For example, a `finding` has `procedures: []` and `analysis` set to `findings`. A third party
can have both an observing procedure and a CNAME analysis. A record that is no longer current
has an empty `procedures` list and no `analysis` field.

| Analysis | Records it produces |
| --- | --- |
| `findings` | Findings derived from visible evidence. |
| `candidate-rank` | A `candidate_rank` record for each candidate. |
| `thirdparty-cname` | Third-party dependencies inferred from CNAMEs. |
| `guard` | Exclusions for addresses the egress guard refused to contact. |

nyx merges analysis attributes first, then procedure attributes in registry order. If two
producers set the same field, the later value wins. The CSV files use the same rule.
The `--redo` option applies only to procedures.

### Code mentions from older engagements

Use `--kind code_mention` to select all exported GitHub matches. A `code_mention` recorded
before the public-repository check is exported only while current and until a later search
finds the same URL again. A match found again appears once, with its earliest `first_seen`.
The first `--redo github` after upgrading drops an earlier match whose repository has disappeared
without reporting a `gone` change. If a repository recorded as public later turns private,
its record stays in the export with `current` set to `false`.

### Snapshot and errors

Export reads one consistent snapshot, including during a run. It takes no lock, leaves the
engagement untouched and makes no network requests, so it takes no `--timeout`. It omits
settings and netblock approval, sanitises target-supplied text such as titles and banners,
and replaces configured API key values with `****`.

| Exit | Cause |
| --- | --- |
| 1 | Writing the export failed. |
| 2 | Invalid arguments or destination, such as a missing `-e`, an unknown kind or a missing parent directory for `--output`. Argument errors are reported together. An existing directory that is not a nyx engagement also exits 2. |
| 3 (`NOT_FOUND`) | The engagement does not exist. The error lists up to ten engagements in the output directory as a hint. |

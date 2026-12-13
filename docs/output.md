# Output files and export

`nyx recon` writes each engagement's results to `<output-dir>/<engagement>/`.
To browse them in a terminal, open that directory with [`nyx view`](#viewing-the-results).
To review a repeat run, start with [`changes.csv`](#what-changed-since-the-last-run).
For scripts, use the [JSON Lines export](#exporting-an-engagement). To follow a run from a
program, use [`--progress=jsonl`](#following-a-run-from-a-program).
To ask what an engagement may contact, what it records about an asset or what it found, use the
[query commands](#querying-an-engagement).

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
and the run locks. Leave it intact.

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

### Describing the files

`nyx help files` prints this file map from the program itself: every file a run can write, in
the order `nyx view` shows them, with each column on one line and the separator of each list
column. It also lists the columns of different files that describe the same asset, as join
groups. It needs no config file, engagement or network. It describes the files this version of
nyx writes, so an engagement from an older version can lack a column. `nyx help agent` is the
guide for an AI agent that reads these results.

With `--json`, each of the two topics prints one object, `{"data": ..., "meta": {"version": ...}}`,
where `version` is the nyx that wrote it. The field names stay stable across releases.

`nyx help files --json` has these fields in `data`:

| Field | Meaning |
| --- | --- |
| `files` | Every file, in order. |
| `files[].name`, `.format`, `.doc` | The file name, `csv` or `txt`, and a one-line description. |
| `files[].columns[]` | A CSV's columns in order, ending with `current`, `first_seen` and `last_seen`; empty for a text file. |
| `files[].columns[].name`, `.doc` | The column and a one-line description. |
| `files[].columns[].separator` | The separator that joins the values of a list column, and `null` for a column that is not a list. |
| `joins` | The join groups. |
| `joins[].key` | The asset key: `hostname`, `address`, `address:port`, `origin` or `url`. |
| `joins[].members[]` | The columns of each file that make that key. |
| `joins[].members[].file`, `.columns` | The file, and the columns its key is made from, the one that names the asset first. |
| `joins[].members[].how` | How a value becomes the key. |

To join two files, make each value into the key as its member says, then compare the keys
exactly. A key is compared ignoring case. For `address:port` the address and the port are joined
with `:`, and an IPv6 address goes in brackets, as in `[2001:db8::1]:443`. The `origin` is the
scheme, host and port of a web service, and `risk-sensitive-paths.csv` makes it by cutting its
`path` from its `url`.

`nyx help agent --json` has `data.sections`, a list of `{"id", "title", "text"}` in the order of
the text guide. The ids are `overview`, `engagements`, `scope`, `contact`, `changing-scope`,
`recorded-data` and `commands`.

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

## Following a run from a program

`nyx recon --progress=jsonl` writes the run's events to stderr as JSON Lines in place of its log
lines, one object per event, so a program can tell a slow run from a stuck one without parsing
text. Stdout is unchanged: the text summary, or the envelope under `--json`. `--quiet` and
`--debug` choose events as they choose log lines. Every line starts with `event` and `time` (UTC,
RFC 3339), followed by the event's fields:

| `event` | Fields | Written |
|---|---|---|
| `run_start` | `engagement`, `scope`, `passive`, and `relay` when a relay is set | Once the inputs are read. |
| `procedure` | `name`, `state`, `reason` for some states, and `jobs` and `failed` when `done` or `failed` | When a procedure starts (`running`), ends (`done` or `failed`), or is passed over (`done-previously` or `not-configured`). A procedure with new work in a later pass starts and ends again; `jobs` and `failed` count the whole run. |
| `progress` | `name`, `unit`, `done`, `total`, `listed` | Every 30 seconds while a procedure with work runs. `done` of `total` units are finished; `total` can still grow until `listed` is `true`. |
| `found` | `category`, `value`, and `text` or `severity` for some | For each new result. |
| `count` | `category`, `n` | The run's totals, after each pass. |
| `note` | `name`, `text` | A note, such as the github procedure using gh's sign-in. |
| `warning` | `message` | Each warning, also in the envelope's `meta.warnings` under `--json`. |
| `debug` | `message` | Under `--debug`: each failed job, and the stack of an unexpected failure. |
| `error` | `error`, `code`, `hint`, `input`, `transient` | When the command fails, with the fields of the `--json` error line. |
| `run_end` | `exit_code` | Always, and always last. |

A usage error found once `--progress=jsonl` has been read is an `error` event too, followed by
`run_end`. An unknown `--progress` value is reported as an ordinary usage error. A procedure
whose jobs are quick shows no `progress` events, only its `procedure` events.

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
  completed, failed jobs, and the jobs that new scope or a changed setting adds. A completed
  lookup or search is not repeated when the scope changes: an exclusion added later hides what it
  found, and a root added later gets jobs of its own, but a name it passed over before the scope
  took it in waits for a plain run or `--redo` of that procedure.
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

Open an engagement directory to browse its CSV and text files in a terminal viewer. The viewer
writes only the notes file, `notes.md`, which holds the notes you write with `+`
(see [Notes](#notes)). You can also open the parent directory to choose an engagement.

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
| Notes | Every note in `notes.md`, last of all. This tab appears only when `notes.md` holds an entry or can't be read cleanly. See [The Notes tab](#the-notes-tab). |

The first seven tabs always appear. When the tabs don't fit the window, they're drawn closer
together, separated by `|`, so every tab can still be seen and clicked. Each file has a heading and row count. If a file cannot
be read or parsed, its section shows the error and the other files remain available.
`unfetched-urls.csv` starts folded. Once you unfold it, it stays unfolded when you read the
files again.

The viewer reads the files again by itself when their sizes or modification times change, so
you can leave it open while `nyx recon` runs. It checks every two seconds while the terminal
has focus. In terminals that don't report focus, it keeps checking. Your folds, selection,
filter and sort stay in place. It waits while the sort list or the list of values to note is
open, because a read closes it.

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
| Write a note about the selection | `+` offers the values the selected row, heading, text-file line or detail line names, and opens a sidebar for the note. It opens the note the selection shows, if there is one. See [Notes](#notes). |
| Copy the selection | `y` copies a file heading's path, a group heading's value, a row's values separated by tabs (without `current`, `first_seen` and `last_seen`), a detail line's whole value or a text-file line. It uses the terminal's clipboard sequence (OSC 52), which some terminals turn off. In tmux, set `set-clipboard on`. |
| Copy visible text | Press `F2`, drag to select and use your terminal's Copy shortcut. Press `F2` again to resume mouse controls. |
| Show all keys | `?` opens the list. Press `?` or `esc` to close it. |
| Use a footer hint | Click it to do what its key does. Each half of a two-key hint presses its own key: in `↑/↓ Move`, `↑` moves up and `↓ Move` moves down. The one-character first key of a two-key hint after an arrow, such as `←` in `←/→ Tabs` or `q` in the chooser's `q/esc Quit`, can't be clicked, as terminals draw arrows at different widths; click the other half or the tab instead. |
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
`last_seen`. A row also matches when the text of a note it shows does (see [Notes](#notes)),
so `/` finds the rows you wrote about. Use the left and right arrows to edit. Press `enter` to keep the filter, `/` to edit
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

**Refresh.** The viewer reads local output files and `notes.md` when it opens and when you
press `r`. You can leave it open during a recon run, and save notes while the run goes on. It
opens no state database or config file, and makes no network requests. Its only write is
`notes.md`. It strips terminal control sequences before displaying file contents.

During a refresh, `Working…` appears while the previous results remain usable. The viewer
preserves your tab, filters, sorts, folds and selected row where possible. If that row
disappears, the selection stays at the same position. If the tab you're on disappears, such as
**Other** or **Notes**, the viewer opens the tab to its left. The notice shows the local time of the last read. If a refresh fails, the
previous results stay on screen and the notice gives the error until the next keypress.

## Notes

Press `+` in the viewer to write a note about a value. The selected row, group heading,
text-file line or detail line offers the values it names, each with its kind: `hostname`, `IP`,
`IP:port`, `URL`, `finding`, `technology`, `ASN` or `netblock`. With more than one value, you
pick one from a list. If the selection already shows a note, `+` opens that note instead, or
lists the noted values when there are several. You can still write a note about another of its
values from a detail line that names it, or from another line that offers it. The note opens in
a sidebar on the right.
`ctrl+s` saves it and closes the sidebar, and saving an empty note deletes it. `esc` closes it,
first asking whether to save any changes. If the note changed in `notes.md` since you opened it, a
save shows the note on disk and asks whether to overwrite it.

Anything with a note shows a `✎` marker in its gutter, and the details of a row list its notes.
When a row or text-file line names more than one value, a second `✎` follows the value the note
is on: the cell on the row's line, or the line of its details that names it, such as a column,
a technology or a finding. A note on a value the row only implies, such as the host of its URL,
has no second marker.

A note is Markdown. The sidebar and a row's details highlight it in Dracula colours as you type,
but show it as written, markers included. A fenced block that names its language, such as
` ```bash `, is coloured as that language.

A note shows wherever its value appears:

- on every row, heading and text-file line that names the value, the ones that offer it with `+`;
- a hostname or IP note also shows on rows with a URL on that host, and an IP note on rows for
  an IP:port on that address. `+` on those rows doesn't offer the host: note it from a row that
  names it. An IP:port note doesn't show on URLs, and a URL note doesn't show on other paths;
- a finding note shows under that finding wherever a row's details list it, once for each
  category and asset, and the row shows a marker. `+` on a listed finding offers it;
- a **Changes** row shows the notes for the values its key names, as a row of the file its kind
  describes would. A finding change shows the note for its category and asset. A code mention
  shows none. `+` on a Changes row offers the values its key names.

### The Notes tab

The **Notes** tab lists every note in `notes.md` with its kind, value, time last changed and
text, most recently changed first. Notes with no time come last, in file order. The time is in
your local time zone. A note's text is shown on one line; the filter searches all of it. Press
`enter` or click a note to open it in the sidebar, which says it came `from Notes`. A save
updates the tab straight away.

Each note has a status:

| Status | Meaning |
| --- | --- |
| `found` | Some row, heading or text-file line in the results shows the note, whether or not it is current. |
| `not found` | Nothing in the results shows the note. |
| `not checked` | Nothing that was read shows the note, but a results file failed to read, so it can't be ruled out. |

Problems reading `notes.md` are listed first, each with its line, and the notes that could be
read follow. An entry whose kind this nyx doesn't know is listed with the kind `unknown`; it can
be changed only in `notes.md`. The tab goes away when the last entry is deleted, and the viewer
then opens the tab to its left.

nyx keeps every note in one plain Markdown file, `notes.md`, in the engagement directory. The
first save creates it, with the same permissions as the results files, and a later save keeps
the permissions of the file it replaces. You can read and edit
it in any editor without nyx, and the viewer shows your edits when it reads the files again.
It is not a results file: no results tab lists it as a file, and a directory with
only a `notes.md` isn't opened as results. A recon run never changes or removes it, and a copy
of the engagement directory carries its notes with it. During a save, nyx writes a hidden
temporary file, `.notes.md.*.tmp`, in the same directory and then replaces `notes.md` with it. A
save changes only the note being saved, and keeps every other note as it is on disk.

### Notes from the command line

`nyx recon notes` reads and writes the same `notes.md`, for an agent with no terminal for `nyx view`,
and a note it writes shows in the viewer as one you wrote yourself. See [Querying an engagement](#querying-an-engagement)
for its output and exit codes.

```sh
nyx recon notes list -e acme
nyx recon notes list -e acme ip 203.0.113.7
nyx recon notes add -e acme ip 203.0.113.7 "RDP is open to the internet"
nyx recon notes replace -e acme finding "ports 203.0.113.7:3389" "Reported to the client"
nyx recon notes delete -e acme hostname www.acme.com
echo "Seen again on 2 December" | nyx recon notes add -e acme ip 203.0.113.7
nyx recon notes add -e acme technology nginx:1.25 -- "- end of life"
```

- **Kind and value.** The kind is always named, never guessed: `hostname`, `IP`, `IP:port`, `URL`,
  `finding`, `technology`, `ASN` or `netblock`, in any case. The value is the next argument, quoted
  where it holds a space, as a finding's does: `"ports 203.0.113.7:443"`. The `note_value` that
  `nyx recon findings` gives for each finding is accepted as it is. The value need not appear in the
  results. It matches an existing note as the viewer matches values, so `WWW.Example.com` finds the
  note on `www.example.com`. A new note records the value in nyx's usual form, such as the lower-case
  hostname; a note that exists keeps its heading as written.
- **`add`** puts the text after the note's text, separated by a blank line, and leaves that text
  as it is, so it keeps what other people and agents wrote. It creates the note when there is none.
  **`replace`** discards the text for the new text, and writes nothing when the note already has it.
  **`delete`** removes the note, and succeeds, saying there was none, when there is no note.
- **Text.** The text is one more argument, which you quote, or stdin when there is none (up to 1 MiB;
  a terminal is refused rather than waited on). `delete` takes no text. Text that starts with `-` is
  read as flags: put `--` before it, or pipe it on stdin. The text is stored as the viewer's editor
  stores it: line endings and the Unicode line and paragraph separators become line breaks, a tab
  becomes four spaces, and other control and bidi characters are dropped. Text that is empty or only
  white space, before or after that cleaning, or is not valid UTF-8, is refused.
- **URLs.** A new note on a URL needs one that nyx can normalise: it has an `http` or `https` scheme
  and a host. A URL written by hand that does not normalise can still be listed, added to,
  replaced and deleted, because the viewer keys it as written.
- **Safe alongside others.** A write takes the same short lock as a save in the viewer, and changes
  only the note it names: every other note keeps its text, order and layout, and entries of unknown
  kinds are kept. It works while `nyx recon` runs or `nyx view` has the engagement open. Two writes
  that add to the same note at once both keep their text. An interrupted write leaves the old file or
  the new one. A write waits a few seconds for another save, then exits 1 with `LOCKED`.
- **Problems in `notes.md`.** A write refuses a file with a problem that the viewer refuses to save
  over, exits 2 and names the problem and its line; `nyx recon notes list -e <name>` shows every
  problem. `list`, `asset` and `findings` still show the notes they can read, with each problem, and
  exit 7.
- **Notes are context.** A note can quote data from a target, so it never widens scope.

The first line of a new `notes.md` still says that `nyx view` writes the file. Existing files keep
their first lines.

### The format of `notes.md`

```markdown
# Notes

`nyx view` writes this file. You can edit it by hand.

## hostname www.example.com
changed: 2026-12-07T10:15:00+11:00

Owned by the web team. Ask before testing.

## technology nginx:1.18.0
changed: 2026-12-07T10:20:31+11:00

Past end of support.
```

- **Preamble.** Any text before the first entry is kept as it is. A new file starts with
  `# Notes` and a line saying that `nyx view` writes the file and that you can edit it by hand.
- **Entries.** An entry starts at a line `## <kind> <value>` and runs to the next such line or
  the end of the file. The kind is read ignoring case, and nyx writes it as the viewer shows it.
- **Values.** The value depends on the kind:

  | Kind | Value |
  | --- | --- |
  | `hostname` | A hostname or domain. |
  | `IP` | An IPv4 or IPv6 address. |
  | `IP:port` | An address and port, with an IPv6 address in brackets: `[2001:db8::1]:443`. |
  | `URL` | A URL. Its path and query keep their case. |
  | `finding` | `<category> <asset>`, such as `takeover www.example.com`. For `origin-exposure`, the asset is `<hostname> <address>`. |
  | `technology` | `<name>` or `<name>:<version>`, the form the CSV files use. |
  | `ASN` | An autonomous system number, such as `AS64496`. |
  | `netblock` | A CIDR range, such as `203.0.113.0/24`. |

  A finding note covers every finding of that category on that asset, so it stays attached when
  the finding's type or severity changes. A technology note with no version applies only where
  no version is known.
- **Changed.** An optional `changed: <time>` line may follow the heading, with the time in
  RFC 3339 with its UTC offset, such as `2026-12-07T10:15:00+11:00`. nyx writes the time of the
  last save. A note you write by hand may leave it out.
- **Text.** The text is the rest of the entry, without its leading blank lines and trailing white
  space. A text line that starts with `##` is written with a leading backslash
  (`\## not a heading`), so it isn't read as a new entry. A line that already starts with
  backslashes before the `##` gets one more. nyx removes one when it reads the text, so any text
  survives a save. nyx reads CRLF line endings as LF.
- **Unknown kinds.** An entry whose kind this version of nyx doesn't know is kept exactly as it
  is by every save, and so is a `finding` whose category it doesn't know. Notes written by a
  newer nyx never block saving. The Notes tab lists them as `unknown`, with their time when
  their `changed:` line holds one.

**Errors.** The viewer, and `nyx recon notes add`, `replace` and `delete`, refuse every write until `notes.md` is fixed when:

- a known kind's value isn't valid for that kind;
- a `changed:` line isn't RFC 3339;
- the heading, `changed:` line or text of an entry of a known kind isn't valid UTF-8;
- two entries are for the same value, compared as the viewer matches notes to rows. The second
  is the one reported;
- the file exists but can't be opened.

The message names the line of a problem in the file. The viewer still shows every note it could
read, and carries on reading at the next heading after a problem. Edit the file to fix it, or
remove the file, and save again.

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
| `references`, `unreferenced` | On a current `finding` only: the requests behind its evidence, and a marker when some have none. [References to the requests behind a finding](#references-to-the-requests-behind-a-finding) |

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

### References to the requests behind a finding

Each current `finding` line ends with `references`, an array of the requests nyx made to gather
the evidence the finding rests on. Use it to find those requests in the logs of your relay,
resolver or source broker, or, with `http.request_id_header` set, in the target's own logs. The
fields before it keep their names, types and order, and lines of other kinds are unchanged. A
finding that is no longer current has neither `references` nor `unreferenced`.

A request is any request nyx made through its egress: a connection to the target (an HTTP
request, a TLS handshake or a TCP port check), a DNS query nyx sent to a resolver, or a request to
a third-party source. A finding lists every request of the attempt that produced each piece of
its evidence, including each redirect hop, each page, each query of a chain, each request that was
retried or failed, and the DNS queries nyx made to reach the attempt's other requests. A request
behind several pieces of evidence is listed once. References are ordered by `sent_at`, then by
destination, and the same engagement gives the same order each time. An attempt that a later
attempt replaced is not kept: a finding lists the requests of the attempt behind the evidence it
holds now.

Each reference is an object. A field that has no value for a request is left out.

| Field | Meaning |
| --- | --- |
| `type` | `http` (a target HTTP or HTTPS request), `tcp` (a port check), `dns` (a query nyx sent to a resolver) or `source` (a request to a third party). |
| `address`, `port` | For `http` and `tcp`, the target's address and port. For `dns`, the resolver's address and port. |
| `host`, `port` | For `source`, the hostname and port as nyx asked for them. |
| `url` | The URL requested, for `http` and `source`. |
| `server_name` | The server name an HTTPS target request sent in its TLS handshake. Left out when the host is an IP address. |
| `transport`, `name`, `record_type` | For `dns`, `udp` or `tcp`, and the name and record type queried. |
| `route` | `direct`, `relay` (through the SOCKS5 relay), `broker` (through the source broker) or `relay-broker` (an https broker reached through the relay). |
| `broker_url` | Through a broker, the URL the broker received. |
| `local` | The `ip:port` that nyx's connection came from. Through a relay or broker, this is nyx's connection to it. |
| `opened_at`, `sent_at` | When the connection was established and when the request left nyx, in UTC as RFC 3339 with milliseconds and a `Z`, such as `2026-03-02T01:02:03.456Z`. |
| `outcome` | Left out when the request succeeded. Otherwise one of the outcomes below. |
| `request_id` | The value of the request-ID header the request carried, when `http.request_id_header` was set. An address that refused the connection, or a request that ended before it was written, still has a value of its own, which the target never received. |

Every request has `sent_at`: the moment nyx wrote it, or, for a port check or a connection that
failed before anything was written, the moment the connection started. `opened_at` is left out for
a UDP query and for a connection that never opened. A DNS reply of any response code is a reply and
has no outcome. A failure inside nyx that sends nothing, such as a refusal by the passive policy or
an exclusion, makes no request and leaves no reference.

| `outcome` | Meaning |
| --- | --- |
| `refused` | The destination refused the connection, or the relay reported that it was refused. |
| `timeout` | The connection timed out, or the relay reported a timeout or gave no reply in time. |
| `unreachable` | The host or network was unreachable, or the relay said so. |
| `no-answer` | nyx sent the request but got no reply before the deadline, or the connection closed without one. This includes an unanswered UDP query. |
| `failed` | Any other failure after nyx sent something, such as a TLS handshake failure, a reset, another relay failure or a malformed reply. |

**Unreferenced findings.** `unreferenced` is `"all"` or `"some"`, and is left out when every piece
of the finding's evidence has a recorded request. `"all"` means none has one, and `"some"` means
the finding lists the requests it has and others are missing. It appears when the evidence was
gathered by a version of nyx that did not record requests. A finding also shows `"all"` when none
of its evidence has a request on record for any other reason, for example while a run that was
cut short has not yet observed the evidence again.

A finding gains references when the procedures behind its evidence perform that work again: in a
plain re-run that refreshes them, or in a run with `--redo` naming them. Work that a run keeps
instead of repeating keeps its marker. That covers `--resume`, a procedure turned off by
`--skip` or listed in `no_refresh`, and a job kept for the day under a key (see
[Running an engagement again](#running-an-engagement-again)). Evidence from a procedure that
nyx no longer has stays unreferenced for as long as the finding is current. nyx does not
reconstruct references for earlier evidence without doing its work again.

Export still reads an engagement recorded by a version of nyx without references: every current
finding in it has `"references": []` and `"unreferenced": "all"`. nyx records references in a
newer version of the state database. A command that opens an engagement to write to it upgrades the
database, and an older nyx then refuses that engagement.

**What a reference never holds.** Your API keys, tokens and relay credentials are not in a
reference, whether or not the key is still configured, and the engagement does not store them.
Each configured key that appears in a recorded URL is replaced by `****`. So is the value of any
query parameter whose name, ignoring case, is one of these, and any password in the URL's user
information:

`key`, `apikey`, `api_key`, `api-key`, `token`, `access_token`, `refresh_token`, `id_token`,
`auth`, `authorization`, `password`, `passwd`, `pwd`, `secret`, `client_secret`, `sig`,
`signature`, `session`, `sessionid`, `session_id`, `sid`, `jsessionid`, `phpsessid`,
`x-amz-signature`, `x-amz-credential`, `x-amz-security-token`, `x-goog-signature` and
`x-goog-credential`.

This holds for every recorded URL, whether of the target, a third-party source or a broker. A
relay shows as `"route": "relay"`, and `local` is nyx's own socket. Target-supplied text in a
reference, such as a URL path, is sanitised as it is elsewhere in the export.

**DNS lookups.** A reference names a DNS query only when nyx sent it. With none of `dns.resolvers`,
`dns.tcp_only` or a relay set, nyx resolves a third party's hostname through the machine's own
resolver, which it cannot see, so that lookup is not referenced. Under a relay, the relay resolves
the hostname and nyx makes no query. Setting `dns.resolvers` makes nyx send those lookups itself,
and they are referenced.

**The target's logs.** `http.request_id_header` (or `--request-id-header`) names a header that
every HTTP request of `nyx recon` to the target carries, each with a value of its own, recorded
in that request's `request_id`. Search the target's logs for the value to find the request.
See [the passive boundary](passive-boundary.md) for what the header may not name and where it is
sent.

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
and replaces configured API key values with `****`. A reference's URLs are masked as described in
[References to the requests behind a finding](#references-to-the-requests-behind-a-finding).

| Exit | Cause |
| --- | --- |
| 1 | Writing the export failed. |
| 2 | Invalid arguments or destination, such as a missing `-e`, an unknown kind or a missing parent directory for `--output`. Argument errors are reported together. An existing directory that is not a nyx engagement also exits 2. |
| 3 (`NOT_FOUND`) | The engagement does not exist. The error lists up to ten engagements in the output directory as a hint. |

## Querying an engagement

Four `nyx recon` subcommands answer questions about an engagement from its stored results, for a
person or an agent. They sit beside `nyx recon export` and read the engagement the same way: one
consistent snapshot of its state database, during a run as well as after one. They take no lock,
write nothing, create nothing (no `.nyx/running`, `-wal` or `-shm` file), make no network requests,
take no `--timeout` and do not cap their output. Because they read the state database, a shared
copy of the CSV files alone is not enough. Target-supplied text such as titles and banners is
cleaned and configured API key values are replaced with `****`, as in the export. `nyx help agent`
explains how an agent should use them, and `nyx help files` says which files describe the same
asset (see [Describing the files](#describing-the-files)).

`nyx recon notes` lists, adds to, replaces and deletes the notes of an engagement, so an agent can
read and write notes without `nyx view`. It takes the same flags and gives the same kind of answer,
but its four verbs differ from the queries in what they touch: `list` reads only `notes.md`, with
no lock, and opens no state database; `add`, `replace` and `delete` take a short lock on the
engagement directory and write `notes.md`, and nothing else, whether or not a run is in progress
(see [Notes from the command line](#notes-from-the-command-line)). The queries read `notes.md`
too, to show the notes on what they list.

| Command | Answers |
| --- | --- |
| `nyx recon list` | Which engagements exist, their inputs, when they last ran and what they found. |
| `nyx recon scope -e <name> <item>...` | Whether items are in scope, and how nyx may [contact](#the-contact-verdict) a hostname, address or URL. |
| `nyx recon asset -e <name> <item>` | What the engagement records about one hostname, address or URL, and the assets one link away. |
| `nyx recon findings -e <name>` | The current findings, resolved to the assets they concern. |
| `nyx recon notes list -e <name> [<kind> <value>]` | Every note of the engagement, or the note on one value. |
| `nyx recon notes add -e <name> <kind> <value> [<text>]` | Adds text to the note on a value, after what it already says, creating the note if there is none. Writes `notes.md`. |
| `nyx recon notes replace -e <name> <kind> <value> [<text>]` | Replaces the text of the note on a value. Writes `notes.md`. |
| `nyx recon notes delete -e <name> <kind> <value>` | Deletes the note on a value. Writes `notes.md`. |

```sh
nyx recon list --output-dir ~/engagements
nyx recon scope -e acme www.acme.com 203.0.113.7 https://acme.com:8443/ AS64500 --org "Acme Pty Ltd"
nyx recon asset -e acme www.acme.com --json
nyx recon findings -e acme --min-severity medium --contactable --json
nyx recon notes list -e acme --json
nyx recon notes add -e acme ip 203.0.113.7 "RDP is open to the internet" --json
```

| Option | Effect |
| --- | --- |
| `-e, --engagement <name>` | The engagement to read. Required by `scope`, `asset`, `findings` and every `notes` verb; `list` takes none. |
| `--output-dir`, `--config` | Locate the engagement using the same settings as a recon run. |
| `--org <name>` | `scope` only. An organisation to check. Repeat it for several. Organisations come only from this flag, because free text is ambiguous. |
| `--min-severity <severity>` | `findings` only. Only findings at or above `high`, `medium` or `low`. |
| `--asset <item>` | `findings` only. Only the findings that `asset` shows for that hostname, address or URL. |
| `--contactable` | `findings` only. Only findings on a hostname, address or URL for which the verdict allows at least one HTTP request or port check. A finding with no such asset is left out. |
| `--json` | Print one `{"data", "meta"}` object on stdout, and an error as one JSON line on stderr. |

Without `--json`, each command prints text. A query over one engagement starts with its name, the
last run and its status, a line saying whether a run is in progress or the last run did not
finish, when the data was recorded, and where the contact settings came from. Errors go to stderr
and stdout stays empty.

| Exit | Cause |
| --- | --- |
| 0 | The query was answered. An empty or missing output directory gives an empty `list`. |
| 1 | The state could not be read, or `nyx recon notes list` could not read `notes.md` (a permission error, or a `notes.md` that is not a regular file), so it has nothing to list. A notes write that fails, or that waits more than a few seconds for another save (`LOCKED`), exits 1 too. |
| 2 | Invalid arguments, such as a missing `-e`, no item to check, an unknown `--min-severity`, an asset that is not a hostname, address or URL, or every item of `scope` unparseable. For `notes`, a kind that is none of the eight, a value that is not a value of its kind, more than one text argument, or text that is empty, only white space or not valid UTF-8. Argument errors are reported together. An existing directory that is not a nyx engagement also exits 2, as for the export. A notes write also exits 2 when `notes.md` has a problem, naming its line, and changes nothing. |
| 3 (`NOT_FOUND`) | The engagement does not exist, or a `.nyx` directory has no state database. The error gives export's hint, listing up to ten engagements in the output directory. |
| 7 (`PARTIAL`) | `scope` answered some items and could not parse others, or `list` could not read some engagements' state. The answers are still printed. `notes list`, `asset` and `findings` exit 7 when `notes.md` has a problem, or, for `asset` and `findings`, cannot be read: the notes that could be read are still shown, and each problem is an entry of `meta.errors` with the code `INVALID_INPUT` and a message that starts `notes.md line N:`. A `notes.md` that `asset` or `findings` cannot read is one entry with the code `UNEXPECTED_ERROR` and a message that starts `cannot read notes.md:`. A missing `notes.md` is no notes and no problem. `scope` does not read notes. |

### Query envelopes

Every query prints `{"data": ..., "meta": {...}}`. The field names are stable, and a field
that has no value is `null` or an empty list, never absent. The exceptions are `roles`,
`setting`, `note`, `dns_history_only` and `never_contacted`, which are omitted unless they apply.

`meta` of `scope`, `asset` and `findings`:

| Field | Meaning |
| --- | --- |
| `engagement` | The engagement's name. |
| `run` | The last run: `started` and `ended` (RFC 3339, UTC, or `null`) and `status`. See [Run information](#run-information). |
| `recorded_through` | The latest `last_seen` among the current records, or `null` when there are none. It says how recent the data is, including for an engagement that never recorded its run times. |
| `settings` | `recorded` when the verdict answers from the settings the last run recorded, or `current` when the engagement recorded none and nyx used the config file and `--config` instead. |
| `count` | The entries in `data`: the items answered for `scope`, the entries and findings for `asset`, and every finding in both groups for `findings`. |
| `errors` | The items that failed, each `{"error", "code", "hint", "input", "transient"}`. Empty unless some items of `scope` could not be parsed, or `notes.md` has a problem. |

`nyx recon list` has no single engagement, so its `meta` holds only `count` and `errors`. Each
engagement's run is in its own entry.

#### nyx recon list

`data` is a list ordered by name:

| Field | Meaning |
| --- | --- |
| `name` | The engagement's directory name. |
| `inputs` | `[{"type", "value"}]`, where `type` is `root`, `org`, `asn` or `cidr`. |
| `exclusions` | The excluded values. |
| `run` | The last run, as in `meta.run` above. |
| `findings` | The current findings by severity: `{"high", "medium", "low"}`, each present even at zero. The counts include guessed storage buckets, so they sum to the unfiltered total of `nyx recon findings`. |
| `error` | Why the state could not be read, or `""`. An unreadable engagement has only `name` and `error` (its other fields are `null`), appears in `meta.errors` and makes the call exit 7. |

Text shows one block for each engagement: inputs, exclusions, the last run and the finding counts.

#### nyx recon scope

`data` has one entry for each item that parsed, in the order given and then the `--org` values. An
item is read as a URL if it has a scheme, then as a netblock if it has a prefix length, then as an
address, then as an ASN (`AS` and digits), and otherwise as a hostname. An item that cannot be
parsed does not fail the others: it is reported in `meta.errors` and the call exits 7, or 2 when
none parses.

Every entry has these fields:

| Field | Meaning |
| --- | --- |
| `item` | The item as given. |
| `type` | `hostname`, `address`, `url`, `netblock`, `asn` or `organisation`. |
| `recorded` | Whether the engagement holds a record of the item. When it does not, the answer rests on the inputs alone. |
| `class` | See the table below. |
| `reason` | Why, in one sentence: the root it is under, the in-scope address and netblock (and the ASN it came from) that brought it in, the exclusion, or the candidate row. |

| Type | `class` values |
| --- | --- |
| `hostname` | `in-scope`, `candidate`, `excluded` or `outside-scope`. A name nyx has no record of, and that is not under an input root, is `outside-scope`, not a candidate. The host of a recorded cloud-storage reference counts as recorded, so it is a `candidate`. |
| `address` | `in-scope` (inside an in-scope netblock), `excluded` or `outside-scope`. |
| `url` | The class of its host, as for a hostname or an address. |
| `netblock` | `in-scope` (wholly), `partly-in-scope`, `excluded` (wholly) or `outside-scope`. |
| `asn`, `organisation` | `input`, `candidate` or `neither`. An organisation matches the way nyx matches an `--org` input when it builds scope. |

A hostname, address or URL entry also has a `verdict` (see [the contact verdict](#the-contact-verdict)).
A hostname entry has `roles`, a list of `{"role", "class", "reason"}` with one entry for each way
nyx places it, because a name can be in scope as a hostname but a candidate as a root. `role` is
`hostname` or `root`, and the entry's own `class` is the hostname's. Other types have no `roles`. A netblock entry has `parts`,
`{"in_scope", "excluded", "outside"}`, each a list of CIDR prefixes that together make up the
netblock, and `candidate`, the narrowest candidate netblock that is it or contains it, or `null`.
The parts follow the excluded netblocks and addresses only. An exclusion by hostname follows DNS, so the
addresses of an excluded name are not carved out of `parts`, although the scope check of such an address
gives `excluded`.

An item nyx has no record of is answered from the inputs alone. An unrecorded hostname under an
input root that is not excluded is `in-scope` and resolved by DNS only, until a run resolves it;
any other unrecorded hostname is reported by its class and is not contacted. Where an engagement
recorded no run settings, `meta.settings` is `current`.

Text prints each item with its type and whether it is recorded, then its class and reason, roles
where there is more than one, and the verdict or parts.

#### nyx recon asset

`data` describes one hostname, address or URL, and the records one link away from it:

| Field | Meaning |
| --- | --- |
| `item`, `type`, `recorded` | As for `scope`. An asset the engagement has no record of, and no row names, is `recorded: false` and has empty lists. |
| `resolutions` | The addresses or names it resolves to, from `resolutions.csv` and `ips.csv`. |
| `open_ports` | `open-ports.csv`. |
| `web_services` | `web-services.csv` and `urls.csv`. |
| `technologies` | `technologies.csv`. |
| `providers` | The provider that hosts an address, or the vendor that serves a name, from `ips.csv` and `provider-hosts.csv`. |
| `findings` | The findings `nyx view` shows for it, as in [`nyx recon findings`](#nyx-recon-findings). |
| `notes` | The notes on the asset's own value, as a list of [notes](#notes-in-the-queries). |
| `assets` | The class and verdict of the item and of every hostname, address and URL the view names, keyed by value. |

Each entry of a list is `{"file", "row", "assets", "notes"}`: the output file the row is in, the row's
non-empty columns as an object in the file's column order (without `current`, `first_seen` and
`last_seen`), the other hostnames, addresses and URLs the row names, and the notes on the entry's own values. Only current rows appear,
and a record that no output file shows is not shown. Each value of `assets` has `type`,
`recorded`, `class`, `reason` and `verdict`, as `scope` gives them, so the two commands never
disagree. An address also has `dns_history_only`, true when every procedure that observed it
looks only at DNS history, and `never_contacted`, true when, besides, the engagement holds no
port check, open port or HTTP response for it. An address inside an in-scope netblock is
port-checked, so its record usually shows contact.

#### nyx recon findings

`data` has two groups and the assets they name:

| Field | Meaning |
| --- | --- |
| `findings` | The current findings of every `risk-*.csv`, sorted by severity (high first), then category, then asset. A finding's asset is its first known hostname, else its address, else its URL; hostnames sort before addresses and addresses before URLs, then by value. |
| `storage_unattributed` | Guessed storage buckets that no in-scope asset references, reported as findings but not known to be the organisation's. `--min-severity` applies to the group; `--asset` and `--contactable` leave it out. |
| `assets` | The class and verdict of every hostname, address and URL the findings name, as for `asset`. |

Each finding has these fields:

| Field | Meaning |
| --- | --- |
| `severity`, `category`, `type` | The severity (`high`, `medium` or `low`), the `risk-<category>.csv` it is a row of, and the finding type that `nyx help findings` lists. |
| `file` | The output file the finding is a row of. |
| `hostname`, `hostnames` | The first hostname the finding names, or `null`, and every one. A URL's host is a hostname. |
| `address`, `port`, `url` | The address, port and URL it concerns, each `null` where unknown. |
| `unconfirmed` | True when only a third party reports it (its `confirmed` column is `no`). |
| `detail` | The finding's detail text. |
| `note_value` | The value that names the finding for a note, `{"kind": "finding", "value": "<category> <asset>"}`, which `nyx recon notes add` takes as it is; or `null` when the finding has no asset with a key. |
| `notes` | The finding's own note: a list of none or one [note](#notes-in-the-queries). |

Text lists the findings one a line, marks an unconfirmed one, lists the storage group apart, and
ends with the class and contact of the assets named. A finding with a note value also prints
`note value: finding <category> <asset>` under its line.

#### Notes in the queries

`asset` and `findings` show notes inline, so an agent reads what the user and other agents wrote
beside the records. The key is `notes` in each place, and it is always a list, empty when there is no
note. These `notes` are not the procedure `notes` of the [recon envelope](#following-a-run-from-a-program),
and not the verdict's `note`: each `notes` list holds notes from `notes.md`, the verdict's `note`
is a sentence about a contact decision, and the recon envelope's `notes` hold what a procedure
reported. `note_value` is a third, separate field of a finding.

A note is `{"kind", "value", "changed", "text"}`:

| Field | Meaning |
| --- | --- |
| `kind` | The note's kind as `nyx view` shows it: `hostname`, `IP`, `IP:port`, `URL`, `finding`, `technology`, `ASN` or `netblock`. |
| `value` | The value as written in `notes.md`. |
| `changed` | When the note was last changed, as RFC 3339 in the zone it was written with, or `null` when its entry has no time. |
| `text` | The note's text. Its line breaks are kept: in JSON, only a note's `text` keeps them. |

A note appears where its own value does, matched as `nyx view` matches values, so `WWW.Example.com`
finds the note on `www.example.com`. The list of `asset` has the notes on the asset's own value. Each
entry has the notes on the entry's own values: each resolved name or address, each IP:port, each URL,
each technology (by name and version, or by name alone where no version is known) and each
finding (by category and asset). A provider entry has none. A value the entry only implies, such
as the host of a URL, does not add its note to the entry. Text prints each item's notes indented
under its line, as `note on <kind> <value> (changed <time>):` followed by the text.

A configured API key value in a note's text is replaced with `****`, and control characters are
removed, as for every other text.

#### nyx recon notes

`nyx recon notes list` has `data` of `{"notes": [...]}`, each a [note](#notes-in-the-queries), in the
order of the Notes tab: most recently changed first, then those with no time. An entry of a kind this
nyx does not know is `{"kind": "unknown", "value": <its heading>, "changed", "text": ""}`. Its `meta` is
`{"engagement", "count", "errors"}`, where `count` is the notes listed and `errors` holds a problem
in `notes.md` as for the queries. With a kind and a value, `list` gives that value's note: none or
one. A value with no note gives an empty list and exits 0. In text, the list starts with
`Engagement: <name>`, then any problems, then each note as `<kind> <value> (changed <time>)` with
its text indented, or `No notes.` or `No note on <kind> <value>.`.

`add`, `replace` and `delete` have `data` of `{"action", "kind", "value", "note"}` and `meta` of
`{"engagement"}`. `action` is `created`, `appended`, `replaced`, `deleted`, `unchanged` (`replace`
with the text the note already had, which writes nothing) or `none` (`delete` of a value with no
note, which succeeds and writes nothing). `kind` and `value` are the note's value as stored: as
written in `notes.md` for an existing note, else the value in nyx's usual form. `note` is the note
as it now is, or `null` after a delete. In text, a write prints one sentence, such as `Added to the
note on IP 203.0.113.7.`, then the note.

### The contact verdict

For each hostname, address and URL, `scope`, `asset` and `findings` give the same `verdict`: what
a run **without `--passive`**, under the engagement's last recorded run settings, would contact.
It is the decision the egress policy itself would make, so it does not differ from what a run
does. It says what nyx would do, not whether doing it is authorised. The verdict leaves out
budgets such as crawl depth, per-origin caps and the one name probed per wildcard zone.

| Field | Meaning |
| --- | --- |
| `dns` | For a hostname, whether nyx resolves it through the configured resolvers, which is not contact with the target. In-scope and excluded names are resolved (an excluded name's addresses are needed to apply address exclusions); a candidate is resolved only while promotion by address is on with a netblock in scope. `null` for an address or URL. |
| `http` | The decision for HTTP requests. A hostname's is the decision by name, with the addresses nyx would dial. An address's is the decision for that address as an IP literal, which needs an in-scope netblock. A URL's is the decision for its own scheme, host and port. |
| `ports` | One port-check decision for each address: a hostname lists each of its current addresses, an address lists itself, and a URL lists the addresses of its host. |
| `third_party` | The service, when nyx contacts the item only as a third party, apart from the target. In practice this is a candidate cloud-storage host that a recorded storage reference names, and the value is its provider. Otherwise `null`. |

A decision is `{"allowed", "rule", "reason", "addresses"}`. When it is allowed, `rule` and `reason`
are `null`, and `addresses` lists the addresses an HTTP request would dial. When it is refused,
`rule` is one of the codes below and `reason` is the egress policy's wording. A decision also has
`setting`, present and true only when a run setting refuses it, and `note`, present only when an
allowed decision needs qualifying: HTTP to a name matched only by a wildcard is allowed, but
`httpprobe` probes one name per wildcard zone. A port decision adds `address`.

| Rule | Refused because |
| --- | --- |
| `excluded` | The name or address is excluded. |
| `outside-scope` | It is outside scope, or nyx holds no record of it and it has no address to contact. |
| `candidate` | It is a candidate: found, but not in scope. |
| `shared-infrastructure` | CNAME evidence shows a shared provider (a CDN, load balancer or app frontend), or the address belongs to a shared class other than a hyperscaler's. |
| `cloud-not-dedicated` | A hyperscaler address with no CNAME evidence and nothing showing it to be dedicated, such as any Azure address or an AWS address outside the EC2 ranges. To check one that is the organisation's, add it with `--cidr`. |
| `unknown-owner` | The address's owner is not known. |
| `non-public` | The name's addresses are not public and not inside an in-scope netblock. |
| `dns-history-only` | The address is known only from DNS history. |
| `wildcard-only` | The name using the address is matched only by a wildcard. |
| `outside-netblock` | The name is in scope by address, but this address lies outside its netblock. |
| `skipped-by-settings` | The recorded `--skip` list holds every procedure that makes that kind of contact: `ports` for port checks, the HTTP-sending procedures for HTTP. A setting refuses it, not a scope rule, and `setting` is true. |
| `scheme-not-requested` | A URL's scheme is not `http` or `https`. |
| `port-not-requested` | A URL's port is not 80, 443 or in the configured port list, or, for a port check, the port list is empty. An empty port list is a setting, and `setting` is true. |

`unknown-owner`, `shared-infrastructure` and `cloud-not-dedicated` are the three ways a port check
is refused for an address outside an in-scope netblock that `nyx recon` logs as one. What a run
contacts is unchanged.

### Run information

Each run records when it started, when it ended and the settings that change what it contacts
(the `ports` list and the `--skip` list), in the engagement's state database. The queries report
these as `run`, and `list` as `run` in each entry. A start rewrites the times and settings, and
clears the end time, so a re-run and `--resume` report their own run.

| `status` | Meaning |
| --- | --- |
| `in-progress` | A run holds the engagement now. |
| `did-not-finish` | No run holds it, and the last run was interrupted, stopped at its `--timeout`, failed or crashed. An interrupt, deadline or failure records `ended`; a crash leaves it `null`. |
| `completed` | No run holds it, the last run finished and recorded its start. |
| `unknown` | The engagement recorded no run, as when it was made by an earlier nyx. `started` and `ended` are `null`, and `recorded_through` still says how recent the data is. |

A run is in progress while it holds a POSIX record lock on `.nyx/running`. A query tests that lock
read-only, without taking it, so a query never delays or stops a run, and a missing file means no
run. The `.nyx/lock` file still keeps a second run off the engagement, and exit `LOCKED` is
unchanged.

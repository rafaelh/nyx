# Output files and export

## Output files

Everything is in `<output-dir>/<engagement>/`:

| File | Contents |
|---|---|
| `scope.csv` | Inputs and the netblocks and roots in scope, and where each came from, and each hostname in scope by its address, with the address and in-scope netblock that brought it in (see [Names on in-scope addresses](sources.md#names-on-in-scope-addresses)) |
| `candidates.csv` | Related domains, hostnames, netblocks, autonomous systems and organisations found but not in scope, ranked by how many independent sources support each (see [Ranked candidates](candidates.md)); pass one as an input to promote it |
| `excluded.csv` | Excluded items and the reason |
| `subdomains.txt` | In-scope hostnames |
| `resolutions.csv` | DNS records for in-scope names: A, AAAA and CNAME; the NS, SOA, TXT, CAA and MX records of each root; the NS, MX and TXT records of each in-scope name below a root that is asked (see [Records of every name](sources.md#records-of-every-name)), and the TXT records of an in-scope domain an SPF record includes or redirects to; the SOA and CAA records of a delegated zone (a name below a root with NS records of its own); and the SRV records of the listed service names under each root and delegated zone (see below). A `source` column says `resolve` (nyx's own lookup), `shodan` (reported by Shodan only) or `resolve;shodan`, then `self_hosted`: `yes` or `no` on a root's NS row of nyx's own lookup and blank otherwise (the addresses of a subdomain's name servers are never looked up). Records only Shodan reports decide nothing: they never make a name resolved or an address contacted, port-checked or probed. A Shodan record that is no longer current keeps its name, type and value but has a blank `source`, and is left out of a row of nyx's own lookup that is still current. Historical addresses of a hostname behind a CDN or WAF are rows of type `A-historical` or `AAAA-historical`, source `dnshistory`, with the `historical_first_seen` and `historical_last_seen` columns (the last two before `current`; blank on every other row). A historical address is never a current one: it is not probed, port-checked or used to detect wildcards. |
| `unresolved.txt` | In-scope names that did not resolve |
| `wildcard-excluded.txt` | Names dropped because their domain answers every name (wildcard DNS) |
| `ips.csv` | Addresses with ASN, owner, hosting provider, service (or, where the provider publishes no service, region), scope, port eligibility and hostnames, then the `registrant`, `registrant_netblock` and `registry` the `rdap` procedure found, then `srv_ports`, the ports SRV records advertise for the address's in-scope hostnames (reported only; never connected to). A published range names the provider even when the owner lookup failed, and takes precedence over the ASN. Cloudflare and Fastly addresses are shared infrastructure and are not port-checked. DigitalOcean addresses and Linode addresses are customers' own machines, except that an address whose origin AS is a CDN's (Linode's list holds some of Akamai's edge space) stays shared, so an in-scope hostname that resolves to one of the others is port-checked: DigitalOcean addresses were skipped as shared hosting before its list was fetched, so the next active run may handshake addresses it previously skipped. An address two providers' lists cover shows both, joined with `;`, and is shared if either is. |
| `provider-hosts.csv` | Names that point at shared cloud or SaaS providers, with the evidence. A name whose alias leaves the input roots for a domain nyx has no entry for is listed with that domain as the `provider` and no `service` (see [Names a third party serves](#names-a-third-party-serves)) |
| `web-services.csv` | Web services found: status, title, server, technologies, redirects, TLS details, web posture evidence and web identifiers |
| `urls.csv` | URLs from crawling, the scripts of crawled pages and web archives, with status, `title` (the first `<title>` of an HTML page the crawl fetched, empty otherwise) and source |
| `open-ports.csv` | TCP ports that nyx found open, and ports Shodan reports (see [Shodan per address](sources.md#shodan-per-address)), with the banner, the `source` (`nyx`, `shodan` or `nyx;shodan`), `confirmed` (`yes` when nyx completed a handshake), `shodan_last_seen` (empty on a row only nyx saw), and `product` and `version` where the banner is a recognised SSH, FTP or SMTP banner |
| `email-posture.csv` | SPF, DMARC and MX results per root domain, then `mta_sts`: `present` when exactly one TXT record at `_mta-sts.<root>` begins `v=STSv1`, `absent` otherwise, and empty for a root without a mail host, then `mx_self_hosted`, the mail hosts the organisation runs itself, joined with `;` |
| `third-parties.csv` | Organisations a root depends on, with the `root`, the `mechanism` (`ns`, `txt-verification`, `spf`, `dmarc`, `mx`, `cname` or `srv`), the `domain` (as written for `spf` and `dmarc`, the registrable domain for `ns`, `mx` and `srv`, the platform's name suffix for `cname`, or the registrable domain of the alias target for a platform nyx has no entry for), the `provider` (when known) and the `depth` (0 for a domain the root's own records name, 1 for one named by a record that one includes, and so on; always 0 for the other mechanisms, and 0 on a row that is no longer current, whose depth is not kept). A subdomain's dependencies are listed under its input root: the `ns` and `mx` targets outside scope of a name below a root, its `txt-verification` platforms, and the domains its SPF record names (`spf`, at depth 0 in the record of any name that is asked for its own records, and 1 or more in the record of an in-scope domain reached only through an include or redirect; an included domain whose name is also written in the record is asked as a name, so its domains are at depth 0). A provider that serves from many registrable domains is one row with the `provider` and no `domain`: Amazon Route 53's numbered name-server domains are one `ns` row. A `txt-verification` row names the platform of a listed record, or, for a record shaped `<vendor>-domain-verification=…` (or `-site-verification`, or `-verification`) that is not listed, the vendor as the record writes it |
| `code-mentions.csv` | Files in public GitHub repositories that mention an in-scope root, from the `github` procedure: `repository`, `path`, `url`, the in-scope `hostnames` the match names (`;`-joined) and the `root` searched for. A match that is no longer current keeps only its `url` (see [GitHub code search](sources.md#github-code-search)). Only public repositories are listed |
| `storage-unattributed.csv` | Guessed cloud-storage buckets that nothing in scope references |
| `risk-takeover.csv` | Subdomain takeover findings, and `dangling-alias` (medium): an in-scope name whose alias (CNAME) leaves the input roots and leads to no address. Nothing shows such a target can be claimed, so it is a stale record to remove, not a takeover |
| `risk-storage.csv` | Cloud-storage findings: buckets that exist, are public or are listable |
| `risk-sensitive-paths.csv` | Sensitive paths that answered with their expected signature. A name a third party serves is not asked, and an HTTP service that only redirects to the HTTPS service of the same host is not asked as well as that one |
| `risk-email.csv` | SPF, DMARC and MTA-STS weaknesses (`mta-sts-missing`, low: a root with a mail host that does not publish exactly one MTA-STS policy record) |
| `risk-ports.csv` | Open ports on the risky-port list, with `confirmed` (`no` for a port only Shodan reports, which is one severity step lower) |
| `risk-certificates.csv` | Expired, soon-to-expire and self-signed certificates, certificates that do not name the host, and services that negotiate only TLS 1.0 or 1.1 |
| `risk-web-posture.csv` | Low findings from web responses: missing HSTS, cookies without `Secure`, directory listings and disclosed versions. `awselb/2.0` and `Microsoft-HTTPAPI/2.0` are the same on every installation and are not disclosed versions |
| `risk-eol-software.csv` | Web technologies and banners whose version is past the end of security support (`eol`, medium) or within `eol_warn_days` of it (`eol-approaching`, low), with `product`, `version`, `end_date`, `seen` (`web` or `banner`) and `confirmed`; a distribution build or a version only Shodan reports is one step lower |
| `risk-origin-exposure.csv` | One row per hostname behind a CDN or WAF and address that may be its origin server: the `provider`, the `address`, `found_by` (`historical`, `sibling-certificate`, `sibling-title`, joined with `;`), `confirmed_by` (`title` or `status-body-certificate`) and `confirmed` (`yes` or `no`). Confirmed rows are medium and possible origins low |
| `risk-abusive-network.csv` | One row per checked address that Spamhaus's DROP lists or ipapi.is's most-abusive lists hold: `ip`, its in-scope `hostnames`, `type` (`drop-network`, high; `drop-asn`, medium; `network`, medium; or `asn`, low, whichever is strongest), the `drop_networks` and `drop_asn` entries (Spamhaus: CIDR, SBL ID and RIR, or AS number, name, country, domain and RIR), the `networks` and `asn` entries with their score tag, abuse score, organisation and type, and the `drop_networks_updated`, `drop_asn_updated`, `networks_updated` and `asns_updated` dates of the lists (see [Abusive networks](abusive-networks.md)) |
| `changes.csv` | What is new, returned or gone since the run started (see [What changed since the last run](#what-changed-since-the-last-run)): `change`, `kind`, `key`, `scope` and, for a finding, `severity` |

An engagement recorded before nyx recorded public repositories only keeps its earlier code-search
rows until `--redo github`. After the redo, the engagement's `.nyx` database still holds the earlier
records, so share the output files, not the `.nyx` directory.

A file is only written when it has rows, so a missing `risk-*.csv` means no findings of that kind
(a file that later has no rows is removed). Files are sorted, except `candidates.csv`, which is
sorted by confidence. Every CSV ends with `current`, `first_seen` and `last_seen` columns, and records
that were not found by a later run are kept and marked not current. The `.nyx/` directory holds
the state database and the run lock. Don't edit it. Finding severities are listed by
`nyx help findings`.

## Names a third party serves

An in-scope name can be handed to somebody else: `support.example.com` is an alias of a help-desk
vendor, `status.example.com` of a status-page vendor. What answers for such a name is the vendor's
system, which the organisation cannot fix and which your authorisation may not cover. nyx takes a
name to be served by a third party when:

- its alias (CNAME) chain reaches a platform nyx lists as SaaS, or its address is in such a
  platform's ranges; or
- the name is under an input root, and the first name of its alias chain that is under no input
  root matches no entry nyx has. The registrable domain of that name is the third party.

A cloud or CDN platform nyx lists (CloudFront, Azure App Service, Azure Container Apps, Heroku and
the like) runs the organisation's own workload, so a name that points at one is not a third
party's.

For a name a third party serves, nyx still resolves it, probes it and lists its web service, and:

- asks it for no sensitive paths and parses none of its scripts;
- reports no web-posture finding and no certificate that does not name the host;
- lists the third party in `third-parties.csv` (mechanism `cname`) and the name in
  `provider-hosts.csv`;
- takes no candidate from a certificate that does not name the host, since the other names on it
  are the vendor's other customers (see [Ranked candidates](candidates.md)).

The second rule cannot tell a vendor from a domain of the organisation's own that is not in scope:
`www.example.com` as an alias of `lb.example-hosting.net`. Check the `cname` rows of
`third-parties.csv` that have no `provider`, and give any domain that is the organisation's as
another root. Its names are then in scope and nothing above applies to them. The address of a
name the second rule matched stays port-eligible, as nothing says the address is shared.

## What changed since the last run

After a re-run, `changes.csv`, the end of the console summary and the envelope's `changes` key say
what is new and what has disappeared, so you need not diff the CSV files. A change is a difference between what the output
files showed when the run started and what they show when it ends, for the things the files list
(hostnames, addresses, DNS records, web services, URLs, open ports, email posture, third parties, code
mentions, findings, candidates, excluded names and netblocks). Evidence and internal records are not
listed.

- **`new`** is shown at the end and was not on record at the start, **`returned`** is shown at the end
  and was on record but not shown at the start (a finding that stopped being derived and is derived
  again, a host a scope change had hidden), and **`gone`** was shown at the start and is not shown at
  the end. A hostname that an exclusion hides is `gone` as a hostname and `new` as an excluded name.
- **`changes.csv`** has one row per change: `change`, `kind` (the label above, such as `hostname`,
  `web service`, `open port` or `finding`), `key` (what the other files call it), `scope`
  (`in-scope`, `candidate` or `excluded` for hostnames, candidates, excluded names and netblocks,
  `in-scope` for records shown only while their host or address is, and blank otherwise) and, for a
  finding, `severity`, then `current`, `first_seen` and `last_seen`. A `gone` row has the scope and
  severity the thing had when it was last shown, and is not current. The file is replaced on each
  run, and removed when a run has no changes.
- **A first run** (an engagement with no records when the run starts) writes no `changes.csv`,
  prints no block and has `null` for `changes` in the envelope.
- **The console summary** ends with a "Since last run" block: the number of new (including returned)
  hostnames, addresses, web services, open ports, candidates and findings, and of gone findings,
  then the new high and medium findings as a list.
- **The envelope's `changes`** is `null` on a first run, and otherwise an object with two keys.
  `counts` is a list of `{kind, change, n}`, one for each kind and change (`new`, `returned` or
  `gone`) whose `n` is above zero, sorted by kind and then change; `kind` is the label above. The
  summary's block adds `returned` to `new`; the envelope keeps them apart. `findings` is the list of
  new high and medium findings, in the shape of the envelope's `findings`. Each row of a change is
  in `changes.csv` and in `nyx recon export`, not in the envelope.
- **Resuming.** The comparison is with the state when this invocation started, which nyx saved
  each time it wrote the files, so a run that resumes an interrupted one compares against where the
  interrupted run stopped. An interrupted run writes `changes.csv` for the work it completed, then
  exits 130. A run that the deadline ended does the same, and its `changes` count what it completed.
- **With no contact.** Findings can become new or gone when nothing was contacted: a certificate
  passes its expiry date, a setting such as `--cert-expiry-days` changes, or the binary does. A
  `--passive` run never reports a record gone when every procedure that observed it made contact with
  the target, because those procedures did not run; findings are the exception, since they are worked
  out again on every run.

Only the last two states are compared: nyx keeps no history across more than one run, and does not
report a change in the attributes of something that stayed shown.

## Viewing the results

`nyx view [directory]` opens a full-screen, read-only viewer on the files `nyx recon` wrote, so you can
read them as aligned, coloured tables in tabs instead of opening each CSV and text file in turn. It
needs a terminal on stdin and stdout; without one it exits 2, and `nyx recon export` is the form to
use in a pipe. `nyx view --help` describes it, and `?` in the viewer lists every key.

```sh
nyx view ./acme
nyx view ./output
```

- **Which directory.** With no argument it opens the current directory. A directory is a results
  directory when it holds `.nyx/state.db` or at least one of the files listed above, so a copy of
  the output files without `.nyx` opens too. When the directory you give is itself a results directory
  the viewer opens on it, whatever its subdirectories hold. Otherwise it looks one level down: when
  one subdirectory is a results directory it opens on that, and when several are it first shows a
  chooser that lists their names in name order. `enter` opens the one selected, and `q` quits. A
  directory that does not exist, cannot be read or holds no results exits 3 (`NOT_FOUND`) with
  nothing drawn. With `--json`, an error is written as the JSON error, and `--json` has no other effect.
- **Tabs.** The first seven tabs always show, and each holds the files below that exist, in this order.
  A tab with no files is still shown, marked, and says that no files were written for it.
  - **Scope:** `scope.csv`, `candidates.csv`, `excluded.csv`
  - **Hosts:** `subdomains.txt`, `unresolved.txt`, `wildcard-excluded.txt`, `resolutions.csv`,
    `ips.csv`, `provider-hosts.csv`
  - **Web:** `web-services.csv`, `urls.csv`
  - **Services:** `open-ports.csv`, `email-posture.csv`
  - **Third parties:** `third-parties.csv`, `code-mentions.csv`
  - **Findings:** the `risk-*.csv` files, then `storage-unattributed.csv`
  - **Changes:** `changes.csv`
  - **Other:** any other `.csv` or `.txt` file in the directory whose name does not start with `.`,
    in name order. The tab is shown only when there is such a file.
- **Content.** Each file is a section with a heading that gives the file's name and its row count
  (`3 of 120 rows` while a filter or current-only can hide some of them), then its rows. A CSV is a
  table with the file's own header, and a text file is one value per line. A line that `enter` or
  a click can open starts with a marker: `▾` on an unfolded file or group heading and `▸` on a
  folded one, and a faint `▸` on a CSV row, `▾` while its details are shown. The `current` column is
  not drawn, and a row that is not current is dimmed (except in `changes.csv`). A column is cut with
  `…` when it is wider than a third of the screen, and when the columns do not fit, the last ones
  are left out (`first_seen` and `last_seen` first) and the header row says how many. Values are
  coloured by what their column holds; with `NO_COLOR` or `TERM=dumb` nothing is coloured, and
  markers show the selected line, the dimmed rows and the folds instead. A file that cannot be read
  or parsed shows why in its section, and the others still work.
- **Groups.** These files show their rows in groups, each under a heading that gives the shared
  value and its row count: the `risk-*.csv` files and `storage-unattributed.csv` by `severity`,
  `resolutions.csv` by `name`, `open-ports.csv` by `ip`, `urls.csv` and `web-services.csv` by
  `host`, `third-parties.csv` by `root`, `code-mentions.csv` by `repository`, `scope.csv` by `type`
  and `changes.csv` by `change`. No other file is grouped, and a file whose header lacks its column
  is shown as one table. Severity groups come in the order high, medium, low, then any other value;
  other groups in the order their values first appear in the file. Rows with an empty value come
  last: current ones under `(none)`, then those no longer current under `(no longer current)`. A
  row that is no longer current loses its `host`, so in `urls.csv` and `web-services.csv` it is
  grouped under the host of its URL instead (when that is a valid host name or address), though
  its details still show no `host`. Old code mentions keep only their URL and are not regrouped,
  so they all appear under `(no longer current)`. The header row is drawn once, above the first group, the columns line up
  across the groups, and the grouping column is left out of the rows but shown in a row's details.
- **Findings in Hosts.** In the Hosts tab, a `resolutions.csv` group heading or a line of a text
  file whose host or address a current row of a `risk-*.csv` file names is tagged `(finding)`, or
  `(2 findings)` and so on, in the colour of the highest severity among them. A risk row names the
  values of its host and address columns (such as `target`, `hostname`, `hostnames`, `ip` and the
  `root` of `risk-email.csv`) and the host of its URL columns. A row's details in a tagged group end
  with each finding: `finding:`, then its severity, category and type (`low takeover
  dangling-alias`) in the severity's colour, then its `detail` (or, in a file without one, its
  other columns).
- **Findings with their records.** In any tab, a row's details also end with the current
  findings about that record, shown the same way:

  | File | Findings shown |
  | --- | --- |
  | `ips.csv` | `risk-abusive-network.csv` for its `ip`, and `risk-origin-exposure.csv` whose `address` it is |
  | `provider-hosts.csv` | `risk-takeover.csv` whose `target` is its `hostname` |
  | `web-services.csv` | `risk-web-posture.csv` and `risk-certificates.csv` for its `url`, `risk-eol-software.csv` whose `target` it is, and `risk-sensitive-paths.csv` for a path on it |
  | `open-ports.csv` | `risk-ports.csv` for its `ip` and `port`, and `risk-eol-software.csv` whose `target` is that address and port |
  | `email-posture.csv` | `risk-email.csv` for its `root`, such as a missing DMARC record |

  Only the Hosts tab tags group headings and lines.
- **Mouse.** Scroll the body with the wheel. Click a tab to switch to it, a file or group heading
  to fold or unfold it, or a CSV row to show or hide its details. Click an entry in the directory
  chooser to open it or in the sort list to apply it. To copy visible text, press `F2`, drag over
  the text and use your terminal’s Copy shortcut. Press `F2` again to resume mouse controls.
- **Keys.** `←` and `→`, or `tab` and `shift+tab`, switch tabs. `↑` and `↓`, or `k` and `j`, move
  the selection by a line, `pgup` and `pgdn` by a page, and `home` and `end` to the first and last
  line of the tab. `]` and `[` go to the next and previous file or group heading. `enter` on a file's
  or group's heading folds it to its heading, and `enter` again unfolds it; folding a file and
  unfolding it again leaves its groups as they were. `z` folds every file of the tab, `g` folds
  every group of the tab (or unfolds them all when all are already folded), and `Z` unfolds every
  file and group of the tab; none of the three opens or closes a row's details. `enter` on a CSV row shows every non-empty column of that row beneath it (including
  `first_seen`, `last_seen` and any column left out for width, and `current: false` for a row no
  longer current, though not `current: true`), and `enter` again folds it. `?` lists
  every key, and `?` or `esc` closes the list. `esc` closes the filter field (clearing the filter), the
  sort list or the key list; otherwise it clears a filter in force, then returns to the chooser when
  the viewer was opened from one, and quits when it was not. It never folds anything. `q` and
  `ctrl+c` quit, with exit 0, from anywhere except that `q` typed into the filter field is text. The
  screen needs at least 80 columns by 16 lines. While the files are being read the frame is drawn at
  once and the notice row says `Working…`. Otherwise the notice row says `current rows only` when
  that is on, and gives the local time the files were last read (`read 14:05:09`) at its right.
- **Finding a thing.** `/` opens a one-line filter field in the notice row. As you type, every tab
  shows only the rows with a cell that contains the text, ignoring case. Every column is matched,
  whether it is drawn or not, on its whole value (never on a value cut with `…`), except `current`,
  `first_seen` and `last_seen`, which nearly every row would match; a text file's line is matched on
  its value. In the field every printable key is text, `←` and `→` move within it, and `↑` and `↓`
  do nothing. `enter` closes the field and keeps the filter, which the header then shows, and `esc`
  closes it and clears the filter; `/` reopens it on the filter in force. `c` switches between every
  row and only the rows that are current (it starts on every row); text files and `changes.csv` are
  not affected. While a filter or current-only is in force, headings count the rows shown out of
  all of them, a group with no row shown is hidden, a tab that shows no row is marked `∅`, and a
  selected row that is hidden moves to the nearest line still shown. Folds are kept.
- **Sorting.** `s` lists the columns of the file the selection is in, every column whether drawn or
  not, after a first entry `file order`. Choosing a column sorts that file's rows by it, ascending;
  choosing it again sorts descending, and `file order` restores the order of the file. A column
  sorts by number, by date or by IP address only when every non-empty cell in it is one; `severity`
  and `confidence` sort by level (ascending is high, medium, low, then any other value); anything
  else sorts as text, ignoring case. Empty cells come last either way, and rows that tie keep the
  file's order. The file's heading names the column and the direction (`sorted by status ↑`). A
  grouped file is sorted within its groups, which keep their order. Each file keeps its own sort.
  For a text file the list offers its values ascending or descending. `esc` closes the list and
  changes nothing.
- **Reading again.** `r` reads the files again, for example after another `nyx recon` run: files and
  rows that have appeared or gone are shown or removed, and the tab, the filter, current-only, the
  sorts and the folds are kept. The selection stays on the same row when the row is still there
  (`current`, `first_seen` and `last_seen` may differ), and otherwise at the same place. While it
  reads, the notice row says `Working…` and the files last read stay usable. When the directory
  cannot be read, what was last read stays and the notice row names the problem until the next key.
  When the tab in view has gone (only Other can), Changes is shown. The viewer never reads again on
  its own.
- **Read-only.** The viewer reads only the `.csv` and `.txt` files directly in the results directory,
  when it opens and when you press `r`. It never opens the state database, creates,
  changes or deletes anything, takes no lock, sends nothing over the network and does not read the
  config file. It can be open while `nyx recon` runs on the same engagement. Anything a file holds
  that would act on your terminal is removed before it is drawn.

## Exporting an engagement

`nyx recon export -e <name>` writes everything recorded about an engagement to stdout as JSON lines, for
other tooling. The CSV columns are for people and may change; the export is the form to read from
a program. `--output-dir` and `--config` find the engagement as they do for a run.

```sh
nyx recon export -e acme > acme.jsonl
nyx recon export -e acme --current --kind hostname --kind web_service --output hosts.jsonl
```

- **Lines.** There is one line for each input (`kind` `input`, with `type` of `root`, `org`, `asn` or
  `cidr`, `value` and `added`) and each exclusion (`kind` `exclusion`, with `value` and `added`),
  then one line for each record of the engagement, current or not, in kind order and then key order.
  A record line has `kind`, `key`, `attrs`, `current`, `first_seen`, `last_seen`, `procedures`, `analysis` and
  then either `scope` or `shown`, in that order. `procedures` is the sorted list of the procedures that
  observe the record now. It is always present, and is `[]` when no procedure observes the record now
  (so for every record that is not current). `analysis` is written only when an analysis produces the
  record now. An *analysis* is a record nyx produces itself rather than one a procedure observes. It
  is a string, one of these:
  - `findings`: the `finding` records, derived from the evidence that is shown.
  - `candidate-rank`: the `candidate_rank` record of each candidate.
  - `thirdparty-cname`: the third parties derived from CNAMEs.
  - `guard`: the addresses egress refused to dial, which are excluded.

  A record both observed and produced by an analysis has both: a third party a procedure saw and a
  CNAME implies has `procedures` and `analysis` `thirdparty-cname`. A `finding` has `procedures` of
  `[]` and `analysis` `findings`. A record that is not current has neither filled: `procedures` is
  `[]` and it has no `analysis`.
  `scope` is `in-scope`, `candidate` or `excluded`, for hostnames, roots, netblocks, autonomous
  systems, organisations and excluded items, and is `candidate` exactly when `candidates.csv` lists
  the record. An organisation that matches no `--org` input and is not an organisation candidate
  is listed in no file, so it has `shown` `false` instead. `shown` is `true` or `false` for every
  other kind, as the files and summary decide it: whether the record is shown for the engagement's
  scope. Both are worked out when you export,
  from the engagement's inputs and your current configuration, the same way a run does, so an
  exclusion added since a record was found is reflected.
- **Attributes.** `attrs` are the record's attributes merged from the procedures that observe it,
  later procedures in the registry winning a field, as in the CSV files. The attributes of an
  analysis merge first (a producer that is not in the registry list sorts first), so a procedure wins
  a field it also sets. The store keeps attributes only from current observations, so a record that
  is not current has `attrs` of `{}`. `finding` and `candidate_rank` records are produced by an
  analysis from the others: they are exported like any other record, with `analysis` naming it
  (`findings`, `candidate-rank`). An analysis is not a procedure, so you cannot `--redo` it.
- **Code mentions.** Code mentions are exported under the kind `code_mention`, and
  `--kind code_mention` selects them all. A `code_mention` recorded before nyx recorded public
  repositories only is exported only while it is current and no later search has found it again; one
  found again is one line, with the earliest `first_seen`. The first `--redo github` after the upgrade
  drops, with no `gone` change, such a match whose repository has since gone. A repository recorded as
  public that later turns private stays, as not current.
- **`--current`** keeps only current records. **`--kind`** (repeatable) keeps only the kinds
  named; `nyx recon export --help` lists them, including `input` and `exclusion`. The two combine.
  A missing `-e`, an unknown kind and an `--output` whose directory does not exist exit 2, all
  reported together. `--json` changes only the format of an error, not one
  line of the export, and there is no envelope, cap or paging: the lines are the whole export.
- **`--output <file>`** writes to the file instead, replacing it atomically: the lines go to a
  temporary file beside it, which is renamed into place, so a failed write leaves an existing
  file as it was. A write failure exits 1.
- **Left out.** The netblock approval and the settings are not exported, and an API key never is: any configured key value in the text is replaced with `****`.
  Text a target supplied (titles, banners) is sanitised as for console output.
- **Reading only.** `export` takes no lock, so it works while a run is in progress and shows the
  state as of one moment, writes nothing to the engagement and makes no network requests, so it
  takes no `--timeout`. An engagement that does not exist exits 3 (`NOT_FOUND`, creating nothing),
  with a hint listing up to ten of the engagements in the output directory. A directory that is not
  a nyx engagement exits 2, naming it, and a failure to write the export exits 1.

**What stays stable.** The names of the stored attributes (they are what the state database keeps,
so renaming one would break resuming an engagement) and the export's own field names and kind
names. The attributes of a `finding` record are derived and may change, and so may anything in the
CSV files.

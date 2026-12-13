# Third-party sources

Recon collects evidence from registries, public services, DNS and responses it already has.
`nyx help procedures` lists each procedure's contact type and key requirements. Third-party
requests and DNS lookups through the configured resolvers can run under `--passive`.
[Passive boundary](passive-boundary.md)

A plain re-run refreshes eligible procedures. Procedures with a key setting keep jobs completed
that day. Interrupted runs continue, and procedures with deferred work finish their backlog
before refreshing. `--resume` processes new or unfinished work. Use `--redo <procedure>` to
repeat a particular procedure, including one listed in `no_refresh`.

## RDAP netblocks and registrants

`rdap` uses IANA's bootstrap file at `data.iana.org` and the five registry servers
(`rdap.arin.net`, `rdap.db.ripe.net`, `rdap.apnic.net`, `rdap.lacnic.net` and
`rdap.afrinic.net`). RDAP evidence alone never adds anything to scope.

| Input | Lookup and result |
|---|---|
| An organisation supplied with `--org` | Search ARIN and APNIC. Keep names matching every input word after removing legal suffixes. Each registry contributes up to 50 netblocks and ASNs in total. Ranges are split into CIDRs. Results are candidates until supplied as `--cidr` or `--asn`. |
| A port-eligible address outside in-scope netblocks | Look up its allocation, reusing it for other addresses it covers. In `ips.csv`, `registrant`, `registrant_netblock` and `registry` describe registration. The `owner` column identifies who announces the address. |
| A registrant with at least three distinct registered netblocks among these addresses | Record an `organisation` candidate with the netblock count as `evidence_count`, provided the registrant matches no input organisation and the netblocks have no recorded shared infrastructure. |

RIPE, LACNIC and AFRINIC do not return an organisation's networks via RDAP. nyx warns and
skips those organisation searches. `org-asn` covers RIPE via RIPEstat. nyx also warns when
it truncates registry results. Address lookups follow up to three referrals within the five
registries. An external referral produces a warning and an empty result. nyx fetches the
bootstrap file once per run. HTTP 429 stops RDAP and leaves unfinished jobs for the next run.

## Shodan per address

With `keys.shodan`, `shodan-host` looks up port-eligible addresses outside in-scope netblocks.
Inside a netblock, it looks up only addresses missed by a `shodan` netblock search that reached
its page cap. The netblock search already records the ports it receives. The summary identifies
truncated searches. Shodan lookups contact Shodan only.

`shodan.max_hosts` limits host lookups per run (default 500), in address order. Excess addresses
appear under `Deferred to the next run`. For large runs, check your plan's rate limits and
query credits, especially for additional netblock search pages. A 404 completes the job with
no data. On refresh or `--redo shodan-host`, nyx can reclassify names under newly added roots.

- **Hostnames.** Names under an input root become hostnames. Excluded names stay excluded.
  Other names contribute candidate registrable domains, except generic names containing the
  address and other customers' names on a platform serving all the in-scope hosts there.
- **Ports and banners.** Recon records TCP services only. It trims Shodan banners to one line
  or 256 characters, whichever is shorter, and prefers a banner nyx read itself. A reported
  port outside the configured port list stays unconfirmed.
- **Confirmation.** A successful nyx handshake confirms a port. A refusal removes it from
  current ports, counts and findings. A timeout leaves a reported port unconfirmed. An eligible
  port checked before Shodan reported it gets one further check if nyx did not find it open.
- **Findings.** A risky port reported only by Shodan appears in `risk-ports.csv` at low severity
  with `confirmed=no`. Confirmation raises it to medium, sets `confirmed=yes` and announces
  the increase. The summary separates confirmed and third-party port counts. JSON also gives
  `data.unconfirmed_risky_ports` and procedure notes in `data.notes`.

## Reverse IP

`reverseip` asks which names point to a recorded, port-eligible address. HackerTarget covers
IPv4 without a key. With `keys.securitytrails`, SecurityTrails adds current A and AAAA data.
This procedure does not enumerate every address in a netblock.

An in-scope name becomes a hostname. An excluded name stays excluded. Other names contribute
their registrable domain as a candidate root. If the address is inside an in-scope netblock,
nyx also keeps the full candidate hostname for address-based scope checks. A root seen on two
or more addresses earns medium confidence from `reverseip`. [Names on in-scope addresses](#names-on-in-scope-addresses)

An empty answer completes the job. More than `reverseip.max_domains` distinct registrable
domains (default 100) indicates shared hosting. nyx warns and discards that address's results.
HackerTarget quota exhaustion, including a quota message with HTTP 200, or a rejected
SecurityTrails key stops the procedure for the run.

Changing the domain cap or bringing an address's netblock into scope triggers a fresh lookup.
Adding a SecurityTrails key enables IPv6 immediately. Previously checked IPv4 addresses and
names under newly promoted roots get updated on refresh or `--redo reverseip`.

## Address details

Three keyless procedures enrich `ips.csv` without contacting the address. For public addresses
outside shared infrastructure, they collect the following details. Dedicated cloud machines
qualify. Shared CDN, WAF, SaaS and hosting addresses are skipped for enrichment.

| Procedure | Source | Columns |
|---|---|---|
| `geolocation` | RIPEstat (`stat.ripe.net`), using MaxMind GeoLite | `geo_country`, `geo_city` |
| `internetdb` | Shodan InternetDB (`internetdb.shodan.io`) | `internetdb_tags`, `internetdb_cpes`, `internetdb_vulns` |
| `rdns` | PTR lookup through configured DNS resolvers | `hostnames` |

Unknown locations and InternetDB 404s leave columns blank. Recon ignores InternetDB's ports
and hostnames. A 429 stops the affected API procedure until the next run. In `nyx view`,
open the address row to see the five location and InternetDB fields.

`rdns` also looks up addresses inside in-scope netblocks. Outside those blocks, PTR names
describe an address in `ips.csv` and supply no hostname or candidate of their own. These jobs
use a separate key so an address is checked again if its netblock enters scope.

## GitHub code search

For each input root, `github` sends the quoted domain to GitHub code search and retains only
public repository matches. `github.max_results` defaults to 500 recorded matches per root.
GitHub can return at most ten pages of 100 results, including private matches visible to the
account. Private matches can therefore reduce the available public results.

**Authentication.** Set `keys.github` to a personal access token. Code search requires
authentication, but the token needs no scopes. Otherwise nyx reads the active github.com
token from the `gh` on its PATH once per run. This can include `GH_TOKEN` or `GITHUB_TOKEN`
supplied through `gh`. Searches use the account's quota. nyx never asks `gh` to sign in or
refresh credentials. A missing login leaves the procedure unconfigured. A rejected token
stops it. `--skip github`, export and standalone lookups skip `gh`. A SOCKS5 relay requires
an explicit `keys.github`. [SOCKS5 relay](passive-boundary.md#socks5-relay)

**Results.** Each `code-mentions.csv` row gives `repository`, `path`, `url`, `hostnames`,
`archived` and `snippet`. Hostnames below an input root enter normal resolution. The root
itself and names outside the roots are omitted. After the search, GraphQL supplies archive
status in batches of 100 repositories. A repository that disappears or becomes private has a
blank status. An unreadable reply fails that root's job. nyx uses search fragments only. It
does not fetch files, clone repositories or produce findings from a mention.

A snippet contains the first matching line and up to three surrounding lines on either side.
nyx trims blank edges and common indentation, expands tabs to four spaces, and limits lines to
160 characters with up to 40 before the match. A path-only match has no snippet. GitHub supplies
no line numbers. The CSV preserves line breaks and the viewer displays the snippet in detail.

**Limits and refresh.** For a rate limit that resets within 60 seconds, nyx waits and retries
the page up to five times. A longer wait, a sixth refusal, a 401 or another 403/429 stops the
procedure. Unfinished roots retry on the next run. Changing `github.max_results` triggers a
new search. Refresh or `--redo github` updates older records, including snippets, archive
status and public-only filtering, and picks up names under newly added roots. A vanished
public match becomes historical with only its URL. Private repository details are removed.
A file matching two roots has one row from the last search.

## Name guessing

Each guess sends one A lookup through the configured resolvers. An A record or CNAME counts
as a discovery, including a CNAME whose target no longer exists. Empty replies, NXDOMAIN and
SERVFAIL yield no name. Guessing misses names with only AAAA or other record types. Discovered
names enter normal resolution.

| Procedure | What it tries | Run budget |
|---|---|---|
| `permutations` | The configured `wordlist` and common labels directly under each input root (about 103,000 lookups per root with defaults). It also varies the first label of resolved names from other procedures, up to `permutations.max_per_seed` each. | `permutations.max_names` across wordlist and variants |
| `learned-names` | Labels found under one input root or zone, tried in other eligible zones. For example, finding `staging.a.example.com` and `api.b.example.com` supplies labels for `staging.b.example.com` and `api.a.example.com`. | `learned_names.max_names` or `--learned-names-max-names` (default 50,000) |

Both procedures wait for the zone's wildcard check and skip guesses directly under wildcard
zones. Excess guesses carry over to later runs. Learning draws labels from resolved,
non-wildcard names below input roots. It splits hyphenated labels as well as keeping them
whole, except for `xn--` labels, and ignores all-digit labels. Each round favours first labels
seen in the most zones, with alphabetical ties and zone order. Rounds continue until nothing
new appears or the budget runs out.

Learning skips known names, parents, excluded names and their descendants. It leaves root
wordlist entries to `permutations` while that procedure is enabled. A completed guess is kept
until refresh or redo. Skip either procedure with `--skip`. Setting `permutations.enabled`
to false (`--no-permutations`) disables both.

`resolve` independently checks parents between a found name and its input root, even with
guessing disabled. A parent with an address or CNAME is listed. An unresolved parent found
only this way can supply its own DNS records and a zone for learning, but stays out of the
hostname and unresolved lists. Parents are checked again when the zone's wildcard answer changes.

## Names on in-scope addresses

When a `--cidr` or expanded `--asn` puts a netblock in scope, `in-netblock` checks current
candidate hostnames and roots in `candidates.csv` order. It asks the configured resolvers for
A and AAAA records, up to `in_netblock.max_lookups` names per run (default 1,000). Remaining
lookups are deferred. This lookup can run under `--passive`.

A name qualifies if an independent source found it and an answer falls inside an in-scope
netblock. Recon rejects excluded names, answers containing any excluded address, and generic
names encoding their own IPv4 address forwards or backwards with dots or hyphens. More than
`in_netblock.max_names_per_address` names on one address (default 100) indicates shared
hosting. nyx warns and withdraws any names that relied on that address.

**What enters scope.** Only the hostname qualifies. Its registrable domain remains a candidate
root, including when the candidate root's own name resolves into scope. `scope.csv` records
the qualifying address and netblock. The name also appears in `subdomains.txt`. Its lookup
supplies `resolutions.csv` and `ips.csv` without a second resolution. The summary counts
qualifying hosts and JSON gives `data.hosts_in_scope_by_address`, including zero.

Active runs may probe and crawl the host and check eligible ports only at addresses inside
in-scope netblocks. Other addresses can appear in `ips.csv`. Passive runs list the host without
direct contact. This route into scope does not trigger origin checks, identifier searches from
its pages alone, root searches, name guessing, parent resolution, NS/MX/TXT collection or
third-party rows for the name. Wildcard checks still apply.

**When scope changes.** Refresh or `--redo in-netblock` rechecks qualifying names and
candidates. Adding a netblock can qualify a cached answer immediately. A rediscovered
candidate is looked up again. If a name loses its qualifying address or independent evidence,
or becomes excluded, `changes.csv` records the change. Names learned only by probing another
address-qualified host cannot keep one another in scope.

Set `in_netblock.enabled` to false (`--no-in-netblock`) to disable lookups and return
address-qualified names to candidate status. Cached lookups survive unless you also run
`--redo in-netblock` while the procedure is disabled.

## Records of every name

`dnsroot` requests NS, SOA, TXT, CAA, MX and a fixed list of SRV names for each input root.
Below those roots, `dnsrecords` asks for each eligible name's NS, MX and TXT through the
configured resolvers. It waits for the wildcard check and skips NXDOMAIN, wildcard-only names,
CNAME aliases, candidates, exclusions and names in scope only by address.

An unresolved parent can have records of its own. A name with its own NS records is a delegated
zone and gets 16 additional SOA, CAA and SRV lookups. Mail posture is assessed only for roots.
An in-scope SPF include or redirect triggers a TXT lookup, repeated if the include depth
changes. nyx records only records owned by the queried name.

- **`resolutions.csv`** holds the DNS answers. In-scope NS, MX, SRV and CNAME targets and
  hostnames in TXT values enter discovery in the same run. Labels beginning with `_` are
  service labels and cannot supply a hostname.
- **`third-parties.csv`** records external targets, verification TXT and SPF domains under
  the input root. The `email` procedure supplies a root's own MX and SPF rows. SPF addresses
  become candidates. Subdomain name servers and mail hosts do not trigger infrastructure searches.

A timeout retries only the affected name and record type on the next run. SERVFAIL, NXDOMAIN
and empty answers complete the lookup. There is no per-run cap. `--skip dnsrecords` leaves
root lookups enabled. `--redo dnsrecords` repeats the lookups below roots.

## Hostnames in responses

nyx reads hostnames from headers, bodies and unsolicited TCP banners it already has. A name
below an input root enters normal discovery, whether it came from a link, comment, script,
JSON value or header. For example, `*.cdn.example.com` yields `cdn.example.com`. Excluded
names stay excluded. The root itself, the responding hostname and names with underscores are
ignored. A text mention outside the roots supplies no candidate.

**Inputs.** nyx examines responses from `httpprobe`, `crawl`, `archived-pages`, `jsparse` and
`origincheck`, including the redirect hops each reads. It skips favicon and sensitive-path
responses and Shodan-only banners. Body limits are 1 MiB, or 4 MiB for scripts. A port banner
ends at connection close, 250 ms of silence, the banner deadline or 1,024 bytes. A name touching
a truncation boundary is discarded.

**Parsing.** nyx matches whole names case-insensitively. Web text supports percent encoding,
script escapes and HTML character references. Windows paths use backslashes as separators.
Banners keep backslashes literal and TXT values decode DNS escapes. Non-ASCII Latin, Greek
and Cyrillic names use their ASCII form, such as `xn--bcher-kva.example.com` for
`bücher.example.com`. Letters in other scripts act as separators. Ambiguous backslashes and
unterminated HTML references follow the web parser's rules.
[Parser examples](../internal/knowledge/dnsname/escapes_test.go)

**Limits.** A web service contributes up to 1,000 distinct names across its probe, crawl and
scripts over the engagement. Each script counts against its serving origin. Already known names
take a slot when read from that service. Crawl and script URLs whose host exceeds the cap are
omitted. Probe redirect targets and certificate names do not consume slots. Each origin-check
response has its own 1,000-name cap. A warning gives the number omitted per service for the
run, up to “more than 10,000”.

**Stored evidence.** `nyx recon export --kind text_hostname` shows names taken from each
service. A `text_names` record per probe, crawl, script or origin check also retains up to
2,000 names below registrable domains with public top-level domains for future roots.
`nyx recon export --kind text_names` shows them. nyx does not store the response bodies.

When a root is added, `banner-names` and `text-names` check stored evidence on the next run,
even under `--passive`. The original service caps apply. Refreshing the original response or
banner replaces the earlier evidence. Recovering names beyond the retention limit, or under
a private suffix such as `.local`, requires refreshing or redoing the collecting procedure.

## Sending source requests through a broker

Set `sources.base_urls` in the config file to route specific source hostnames through a broker.
Set `sources.ca_file` to trust additional PEM certificate authorities for third-party requests,
including direct ones. These settings apply to recon, IP and CVE lookups, setup key tests and
threat-data updates. They are available only in the file. Target TLS uses its normal trust roots.

```yaml
sources:
  base_urls:
    api.shodan.io: https://shodan.broker.internal
    s3.eu-west-1.amazonaws.com: https://s3-eu-west-1.broker.internal:8443
  ca_file: ~/broker-ca.pem
keys:
  shodan: NYX-PLACEHOLDER-SHODAN
```

- **Map an exact source hostname.** Case and a trailing dot are ignored. For a source with
  patterned hostnames, enter each concrete hostname separately. Unknown names and wildcard
  keys are invalid. Unmapped hosts use their normal destination.
- **Use a base URL of the form `https://host[:port]`.** A trailing slash is allowed. Paths,
  query strings, fragments and credentials are invalid. HTTP is permitted only on loopback
  (`localhost`, `127.0.0.0/8`, `::1`) without a SOCKS5 relay. `localhost` maps to
  `127.0.0.1` directly. Recon refuses an in-scope or excluded broker hostname, or a broker
  address in an in-scope netblock or excluded range.
- **The broker receives the full request**, including the API key. The scheme, endpoint, Host
  header and TLS server name identify the broker. Path, query, method, body, other headers,
  timeout and rate limit follow the original request. If the broker supplies the real key,
  configure a distinctive placeholder. nyx masks every occurrence of it in output.
- **Preserve absolute URLs in replies.** Pagination and referral links must name a recognised
  source. nyx applies the mapping for each link's hostname. Results and exports credit the
  original source. Request failures identify both source and broker. Certificate failures
  point to `sources.ca_file`.

Invalid settings stop recon, export, CVE and IP lookups, and threat-data updates before network
use. The setup editor still opens, but key tests and updates require valid settings. Changing
a broker or CA does not invalidate completed jobs under `--resume`.

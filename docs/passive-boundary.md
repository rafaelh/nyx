# Passive boundary

`nyx recon --passive` makes no direct connection to a target. It can still send names and
addresses to DNS resolvers and third-party sources. A recursive resolver may query the target's
authoritative DNS servers. A default recon run also permits the limited target contact below.

## Passive-only mode

`--passive` applies to this run. It skips `httpprobe`, `crawl`, `archived-pages`, `jsparse`,
`sensitive-paths`, `origincheck`, `ports` and takeover's HTTP fingerprinting. DNS evidence can
still produce takeover findings. The local `banner-names` and `text-names` procedures can use
data from an earlier active run. A later run without `--passive` can perform skipped work.
[Hostnames in responses](sources.md#hostnames-in-responses)

## What a target can receive

| Contact | Limits in a recon run |
|---|---|
| DNS | Lookups through the configured resolvers. nyx never attempts a zone transfer. |
| TCP port check | A handshake on a configured port of an eligible address. nyx reads an unsolicited banner and sends no application data. |
| HTTP or HTTPS | GET or HEAD to an in-scope, non-excluded host. Requests cover the service probe, same-host crawl links, robots and sitemap entries, archived pages, configured sensitive paths, same-site scripts and one favicon per service. |
| Origin check | A GET of `/` to an already port-eligible address, with the in-scope hostname in TLS SNI and the HTTP Host header. HTTPS on 443 is tried first. Only if it gets no answer does nyx try HTTP on 80. It does not follow redirects. |

The crawler reads `/robots.txt` for URLs and does not enforce its directives. Archived pages
are requested once per path, without a query, up to `archived_pages.max_per_origin`. URLs found
inside scripts are recorded only. The favicon is the page's same-host icon or `/favicon.ico`.
Target requests exclude credentials, form submissions and injected payloads. Port checks use
TCP only.

**Address eligibility.** Outside an in-scope netblock, port checks require a known, dedicated
address of an in-scope hostname. For hostname requests, redirects and origin checks, nyx
rejects non-public destinations, including loopback, private and link-local addresses, unless
the address belongs to an in-scope netblock (`--cidr` or an `--asn` expansion). Exclusions
still apply. This keeps a target-controlled DNS answer from directing requests into your network.

**Candidates.** A candidate can receive a DNS lookup through the configured resolvers. If it
qualifies as in scope by address, nyx may contact that hostname only at its addresses inside
in-scope netblocks. A candidate that is itself a recognised third-party endpoint can receive
a source request in that role. Excluded hosts cannot. `nyx recon scope` reports the active
contact policy for an engagement without making a request.
[Names on in-scope addresses](sources.md#names-on-in-scope-addresses)

### Identifying HTTP requests

The default User-Agent is `nyx/<version>`. For `nyx recon` and `nyx cve`, set
`http.user_agent` (`--user-agent`) to replace it or `http.user_agent_suffix`
(`--user-agent-suffix`) to append a run ID or contact. The replacement must be a valid HTTP
User-Agent. `nyx ip` uses its default. Target requests also carry `Accept` and `Accept-Language`.

Set `http.request_id_header` (`--request-id-header`) to correlate recon evidence with target
HTTP logs. Each address attempt and redirect hop gets a fresh 32-digit hexadecimal value in
the named header. The export includes the ID in the request reference. The header is off by
default and applies only to target HTTP requests.

nyx validates the header name before sending requests. It rejects invalid field names,
`User-Agent`, `Accept`, `Accept-Language`, `Host`, `Connection`, `Content-Length`,
`Transfer-Encoding`, `TE`, `Upgrade`, `Cookie`, `Authorization` and all `Proxy-` names,
case-insensitively.

## What third parties receive

| Destination | Data or request |
|---|---|
| Configured DNS resolvers | Hostnames, candidate lookups and PTR queries. Team Cymru origin lookups also use these resolvers. |
| CT logs, archives, passive DNS, code search and keyed APIs | Queries for names or other identifiers within each procedure's scope. SecurityTrails also receives hostnames behind a CDN or WAF for DNS history. |
| IANA and the five regional registries | RDAP bootstrap, organisation searches and eligible address lookups. [RDAP](sources.md#rdap-netblocks-and-registrants) |
| HackerTarget and, with a key, SecurityTrails | Eligible recorded addresses for reverse IP. [Reverse IP](sources.md#reverse-ip) |
| RIPEstat and Shodan InternetDB | Public addresses in `ips.csv` outside shared infrastructure. [Address details](sources.md#address-details) |
| Shodan's keyed API | Eligible addresses up to `shodan.max_hosts`, and configured netblock searches. A reported port does not expand recon's port list. [Shodan per address](sources.md#shodan-per-address) |
| Cloud providers | Published address-range requests and supported cloud-storage endpoint checks. |
| Spamhaus and ipapi.is | Only an explicit threat-data update fetches the lists. Recon's local check can use an origin AS obtained from Team Cymru. [Abusive networks](abusive-networks.md) |

With `dns.resolvers` or `dns.tcp_only` set and no relay, source hostnames also resolve through
the configured resolvers. A brokered request resolves the broker's hostname.
[Sending source requests through a broker](sources.md#sending-source-requests-through-a-broker)

**Limits and failures.** The Cert Spotter, HackerTarget and urlscan.io hostname procedures
record names only. An exhausted free quota stops the affected procedure. Unfinished jobs make
the run partial (exit 7) and retry next run. Common Crawl reads up to 30 index pages per root.
On HTTP 502, 503 or 504 it retries up to three times, honouring `Retry-After` up to 60 seconds
or waiting 1, 2 and 4 seconds. A fourth failure leaves the job for the next run.

**Provider ranges.** `providerranges` fetches separate lists from AWS, GCP, Cloudflare (IPv4
and IPv6), Fastly, DigitalOcean, Oracle Cloud and Linode. Refresh or `--redo providerranges`
fetches them again. A failed or empty list leaves its previous ranges in use. Azure uses ASN
classification. Older engagements retain records from the retired `otx` and `anubis` procedures.
Their names are invalid in `skip`.

## Standalone IP lookups

`nyx ip` has no engagement scope. By default it sends nothing to the input address. For public
addresses it can query InternetDB, RIPEstat, HackerTarget, IANA, the regional RDAP servers and
DNS resolvers (Team Cymru TXT, PTR, and A/AAAA for hostname inputs). It processes a CIDR one
address at a time. It keeps non-public addresses out of third-party and public DNS lookups.

`nyx ip --active` adds TCP handshakes on its built-in ports and ports reported by InternetDB,
TLS handshakes on selected TLS ports, and a GET of `/` on selected web ports. TCP banner reads
and TLS checks send no application data. TLS checks inspect the certificate without validating
trust. HTTP requests carry no credentials and follow no redirects.

- **Public addresses** qualify if the ownership lookup succeeds and nyx finds no shared provider
  infrastructure, such as a CDN, SaaS, WAF or shared-hosting network. A cloud provider's ASN
  alone does not prevent contact.
- **Non-public addresses** qualify when supplied as an IP or CIDR, or obtained from the local
  resolver. A non-public answer from the configured public-facing DNS lookup alone cannot
  authorise contact. Unspecified, this-network, multicast, broadcast and IPv6 link-local
  addresses are ineligible.

Without a relay, `--active` uses the local resolver for single-label names, a second attempt
at names the configured resolvers could not resolve, and PTR queries for non-public addresses.
`dns.local_resolver` overrides the machine resolver for these lookups while preserving hosts-file
and search-domain handling. The local resolver can forward queries. If the same server is also
listed in `dns.resolvers`, it can receive private PTRs in its local-resolver role. Passive IP
lookups skip all three local lookups.

## Setup and local programs

A requested key test sends one authenticated request to the selected source. It can spend quota.
The endpoints are `api.securitytrails.com`, `api.shodan.io`, `www.virustotal.com`,
`user.whoisxmlapi.com`, `api.platform.censys.io`, `dns.projectdiscovery.io`, `api.github.com`,
`api.certspotter.com` and `services.nvd.nist.gov`. The other setup network action is a
keyless threat-data update. Source broker settings apply to both.
[Updating the threat data](abusive-networks.md#updating-the-threat-data)

Production network access goes through `internal/egress`. Boundary tests check imports on
supported platforms and restrict external command execution to the package that reads the
GitHub CLI's saved token. nyx invokes `gh` only to read an existing token when `keys.github` is
empty and no relay is set. [GitHub code search](sources.md#github-code-search)

## SOCKS5 relay

Set `egress.socks5` or pass `--socks5 host:port` to route all nyx connections through a relay.
This includes DNS, third-party requests, permitted target connections, setup key tests and
threat-data updates. The same scope and passive-mode rules apply.

### What the relay receives

The relay receives target IPs and ports, source hostnames (or broker hostnames), DNS queries
in readable form, and any relay username and password in cleartext. The destination hostname
still appears in HTTP Host and TLS SNI where applicable. HTTPS encrypts the request contents.
A broker named `localhost` is sent as `127.0.0.1`. Broker URLs must use HTTPS under a relay.

### What the relay must allow

DNS uses TCP port 53 through the relay to the configured resolvers (defaults `1.1.1.1`,
`8.8.8.8`, `9.9.9.9`). Loopback and private destinations refer to the relay's network.
`dns.tcp_only` adds no restriction here. Refusal of every resolver stops further requests
and reports a transient DNS failure.

### How nyx reads the relay's replies

The connect timeout starts when nyx sends the SOCKS5 connect request, after relay setup and
authentication. Port results reflect what the relay reports.

| Reply | Effect |
|---|---|
| `0x00` success | Port open. Read the banner or continue the HTTP/TLS exchange. |
| `0x05` connection refused | Port closed. HTTP/TLS receives a refusal. |
| `0x03` network unreachable, `0x04` host unreachable, `0x06` TTL expired, or connect timeout | Port filtered (`no-answer` in `nyx ip`). HTTP/TLS receives the corresponding unreachable or timeout error. |
| `0x02` ruleset refusal | HTTP can try the next address. Refused recon jobs remain pending (exit 7). Active IP lookups report `not-probed` and a transient failure. |
| `0x08` for an IPv6 target | Warn once and stop IPv6 target connections for this run. Recon leaves work pending (exit 7). Active IP lookups mark remaining IPv6 entries `not-probed`. |
| `0x01`, `0x07`, unexpected reply or disconnect during connect | The connection fails with a relay error. Recon retries the job on the next run. |

An unreachable relay, failed SOCKS5 negotiation, missing required credentials, or `0x08` for a
source hostname stops further requests. Recon exits 7, IP and CVE lookups mark remaining inputs
as transient network failures, threat-data updates report `NETWORK_ERROR`, and key tests show
`could not check`. Rejected credentials give a non-transient `AUTH_FAILED`.

A relay that acknowledges connections early can make every port appear open. A relay that
returns general failure for refusals leaves jobs pending. Lost routes or slow replies can
make ports appear filtered. Check a new relay against known open and closed ports.

### Other effects

With a relay, `nyx ip` disables local resolution, including `dns.local_resolver`. It rejects
single-label names, skips local retries and omits private PTR lookups. GitHub searches require
`keys.github` because nyx skips `gh`. Changing the relay alone does not repeat completed jobs.
Invalid relay, DNS or source settings stop IP lookups and threat-data updates before network use.

### Seeing the relay

Recon shows the relay's `host:port` in its header and summary. IP and CVE lookups and threat-data
updates write a relay note to stderr unless `--quiet` or `--json` is set. Their JSON envelopes
and recon's always include `meta.relay`, either `host:port` or `null`. Credentials are omitted.

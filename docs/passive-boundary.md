# Passive boundary

## Passive boundary

nyx limits what target-owned systems can receive. It sends only:

- **DNS lookups.** Zone transfers are never attempted.
- **TCP handshakes** to the configured port list. It reads only what the service sends
  unprompted and sends nothing.
- **HTTP(S) GET and HEAD requests** to in-scope, non-excluded hosts, to same-host links found
  while crawling, to each service's `/robots.txt` and `/sitemap.xml` and the same-host URLs they
  list (robots.txt is read, not obeyed), to the pages web archives list on a current service
  (each once, without its query, up to `archived_pages.max_per_origin` per origin), to the paths on
  the sensitive-path list, to same-site
  script files referenced by crawled pages (the URLs found inside a script are recorded, never
  requested), and to one favicon per web
  service: the same-host `<link rel="icon">` URL of its page, or `/favicon.ico`.

- **One GET of `/` to an address it is already allowed to contact, with an in-scope hostname as
  the server name and the Host header.** The `origincheck` procedure sends it to see whether a
  hostname behind a CDN or WAF is also served directly by its origin server. The address is one that may be port-checked: inside an
  in-scope netblock, or dedicated to the organisation, known, not excluded, and the current address
  of an in-scope hostname. It is asked in place of the CDN, so that the answer says what that address
  serves for the hostname; it is never an address nyx would not already handshake. One GET goes over
  HTTPS on 443 and, only if nothing answers there, one over HTTP on 80; a redirect is not followed.

In-scope hostnames are read from the responses and banners already received, and reading them
sends nothing (see [Hostnames in responses](sources.md#hostnames-in-responses)).

Candidate hostnames and roots are looked up through the configured resolvers (the public ones by
default) and never contacted. A
candidate whose lookup gives an address inside an in-scope netblock enters scope by that address
(see [Names on in-scope addresses](sources.md#names-on-in-scope-addresses)), and is contacted only
at its addresses inside the in-scope netblocks, under the same rules as any in-scope hostname.

A hostname is contacted only at its public addresses. A target can point one of its names at any
address, and can redirect an in-scope page to that name, so an address the configured resolvers gave
that is not public (loopback such as 127.0.0.1, link-local such as a cloud metadata service at
169.254.169.254, or a private range such as 10.0.0.0/8) is never dialled for a hostname, a redirect
or an `origincheck` request: otherwise a hostile target could aim requests at your own machine, your
cloud's metadata service or your internal network. An address inside a netblock that is in scope
(given with `--cidr`, or one of an `--asn`'s netblocks) is contacted whatever its kind.

`nyx recon scope` reports these rules for an engagement's items and never widens them: it asks the
same policy a run would, makes no network request, and its verdict is what a run without `--passive`
may contact, not permission to contact anything else (see [the contact verdict](output.md#the-contact-verdict)).

Every HTTP request, to a target or a third party, carries the User-Agent `nyx/<version>`, or
`http.user_agent` (or `--user-agent`) in its place when it is set. nyx refuses a `http.user_agent`
that is not a valid User-Agent: products such as `name/1.0`, then comments in parentheses, each
separated by a space. `http.user_agent_suffix` (or `--user-agent-suffix`) follows it after a space
when it is set. Use the suffix to give a run ID or contact that the target can allowlist or find in
its logs. `nyx recon` and `nyx cve` read both; `nyx ip` reads neither. A target request also carries a browser's `Accept` and `Accept-Language`.

`http.request_id_header` (or `--request-id-header`) names a header that `nyx recon` adds to every
HTTP request it makes to a target, each with a value of its own: 32 random hexadecimal digits,
new for every address tried and every redirect hop. The export records the value in the reference
to that request, so a target can find in its own logs the request that a finding's evidence came
from (see [Exporting an engagement](output.md#exporting-an-engagement)). It is off by default, and
nyx sends no extra header until it is set. Requests to third parties, DNS queries, TCP port checks
and TLS-only handshakes never carry it, and neither does anything `nyx cve` or `nyx ip` sends. nyx
refuses, before it makes any request, a name that is not a valid HTTP header field name or that
matches, whatever the case, a header it already sets on a target request (`User-Agent`, `Accept`
and `Accept-Language`), `Host`, `Connection`, `Content-Length`, `Transfer-Encoding`, `TE`,
`Upgrade`, `Cookie`, `Authorization` or any `Proxy-` header. Under `--passive` nyx makes no target
request, so none carries it.

It never sends credentials, submits forms, uses other HTTP methods, puts payloads in parameters or
headers, or requests paths beyond those listed. UDP is not used. Candidate hosts (found but not in
scope) and excluded hosts are never contacted, except that a candidate that is the host of one of
the third parties below (a cloud-storage account an in-scope page redirected to, say) is still asked
as that third party; an excluded host never is. Everything else comes from third parties: CT logs
(crt.sh and Cert Spotter), web archives, passive DNS and search (HackerTarget and urlscan.io),
GitHub's code search, the configured DNS resolvers (the public ones by default), RDAP/WHOIS, BGP data, geolocation
(RIPEstat), Shodan's InternetDB, keyed APIs and cloud-storage provider endpoints. Only hostnames are recorded from Cert Spotter, HackerTarget and urlscan.io. When one of these three
reports that its free quota is spent, its procedure alone stops, the jobs it did not do are failed (the
run exits 7), and they are retried on the next run. HackerTarget (and SecurityTrails, with its key) also receives the engagement's dedicated
addresses, for its reverse IP lookup (see [Reverse IP](sources.md#reverse-ip)); RIPEstat and InternetDB receive
every public address in `ips.csv` that is not shared infrastructure, and the configured resolvers its PTR query
(see [Address details](sources.md#address-details)); SecurityTrails also receives
the hostnames behind a CDN or WAF, for their DNS history; the
target never does. The
`otx` and `anubis` procedures no longer exist, because neither service answers an unkeyed client any
more. An engagement that already holds their results keeps them, and a `skip` setting
that names either is rejected as an unknown procedure.

Common Crawl's index is often overloaded, and its gateway gives up on a slow query with a 502, 503
or 504. The `commoncrawl` procedure sends such a request again, up to three times, after the wait a
`Retry-After` of at most 60 seconds asks for, or else after 1, 2 and then 4 seconds; an interrupt
during a wait ends the run promptly. A fourth such answer fails the root's job, which is retried
on the next run. Pages of the index are read in turn until it answers that a page is past the last,
up to 30 pages per root.

The `rdap` procedure contacts only IANA (`data.iana.org`, for the bootstrap file) and the five regional
registries' RDAP servers; see [RDAP](sources.md#rdap-netblocks-and-registrants).

The `providerranges` procedure fetches the address ranges that seven providers publish: AWS, GCP,
Cloudflare (IPv4 and IPv6), Fastly, DigitalOcean, Oracle Cloud and Linode. Each list is its own
job, fetched once and refreshed when a re-run
[refreshes the engagement](output.md#running-an-engagement-again) or by `--redo providerranges`. A list that fails
to download, or has no ranges in it, is a failed job (named by `--debug`): the ranges fetched
before keep applying. Azure is classified by ASN only, because Microsoft publishes its ranges at a
changing URL.

Shodan is queried per dedicated in-scope address, up to `shodan.max_hosts` a run, and each lookup
is a request to Shodan, never to the address. Shodan's host lookup is rate-limited rather than
credited, as far as its documentation says: it lists query credits only for filtered searches and for
result pages after the first, and does not list the host lookup among them. That was not confirmed
against Shodan's current terms when this was written, so check your plan before a large run. The
netblock search pages past the first still cost query credits as before. What Shodan reports is
shown, never acted on: a port only Shodan names is never connected to, and widens nothing.

Team Cymru, through the configured resolvers (the public ones by default), also receives one query for each /24 (IPv4) or /48 (IPv6)
that holds an in-scope netblock address nyx knows, or for an in-scope netblock that is smaller. The
query names the first address of that /24, /48 or netblock, and its answer is the origin AS the
abusive-network check uses (see [Abusive networks](abusive-networks.md)). It is a third-party lookup,
so it runs under `--passive`, and the target never receives it.

With `dns.resolvers` set or `dns.tcp_only` true, and no relay, nyx also resolves the hostname of every
third-party request through the configured resolvers instead of this machine's resolver. That sends
nothing to a target: the only contact it adds is DNS to the configured resolvers. For a request that
`sources.base_urls` sends to a broker, the resolvers are asked for the broker's hostname, not the
source's (see [Sending source requests through a broker](sources.md#sending-source-requests-through-a-broker)).

nyx contacts Spamhaus and ipapi.is only when you ask it for a threat-data update with
`nyx setup --update-threat-data` (or `u` or enter on the Threat data tab of `nyx setup`). The lists the
abusive-network check reads (Spamhaus's DROP, DROPv6 and ASN-DROP, and ipapi.is's most-abusive
networks and ASNs) are built into nyx, and a copy an update downloaded replaces one only when it is
newer, so recon, `nyx ip`, `nyx cve` and a key test never send either source a request. An update
sends at most one request per list and no retry, and nothing to any target: a GET to
`www.spamhaus.org` for each of `/drop/drop_v4.json`, `/drop/drop_v6.json` and `/drop/asndrop.json`,
and one to `ipapi.is` for each of its most-abusive networks and ASNs pages. It follows no redirect,
gives up on a request after 30 seconds and sends a source nothing more within an hour of its last
answer (see [Abusive networks](abusive-networks.md#updating-the-threat-data)).

**`nyx ip`** keeps no engagement and has no scope, so the list above is for recon and is unchanged.
By default `nyx ip` sends nothing to the address it looks up. It contacts only third parties and DNS
resolvers: Shodan's InternetDB (`internetdb.shodan.io`), RIPEstat (`stat.ripe.net`), HackerTarget
(`api.hackertarget.com`), IANA (`data.iana.org`, for the RDAP bootstrap file), the five regional
registries' RDAP servers (`rdap.arin.net`, `rdap.db.ripe.net`, `rdap.apnic.net`, `rdap.lacnic.net` and
`rdap.afrinic.net`), and the configured DNS resolvers (the public ones by default), for the Team
Cymru TXT lookups, PTR names and the A and AAAA records of a hostname. A hostname you give is sent to
the configured resolvers, except a single-label name, which is never sent to one. An address that is
not public is never sent to any third party or configured resolver, and a CIDR is looked
up one address at a time.

`nyx ip --active` also sends the address, and only the address, these requests: a TCP handshake to
each port on its list, which reads what the service sends unprompted and sends nothing; a TLS
handshake on each of a few TLS ports, which completes the handshake, sends no application data and
neither trusts nor rejects the certificate; and one HTTP or HTTPS GET of `/` on each of a few web
ports, with no redirect followed. It never sends
credentials, uses another method, or requests another path. It sends them to:

- every public address that is not shared provider infrastructure (a CDN, SaaS, WAF or
  shared-hosting provider, or an address in a provider range nyx has built in; a cloud provider's
  address is not shared and is contacted);
- every non-public address, except an unspecified, this-network, multicast or broadcast address, an
  IPv6 link-local address (which needs a zone to be dialled), and a non-public address that only the
  configured resolvers (`dns.resolvers`, the public ones by default) gave for a hostname: a hostile
  name could otherwise aim the connections at your own machine or your cloud's metadata service. One
  you gave as an address or in a CIDR, or that this machine's resolver or `dns.local_resolver` gave,
  is contacted.

`nyx ip` contacts the addresses you gave it only with `--active`. Unlike recon, `nyx ip --active`
connects to the ports that InternetDB reports for the address, as well as its built-in list.

Under `--active`, three lookups go to this machine's own resolver rather than the configured
resolvers (the public ones by default): a single-label name, a name the configured resolvers do not
know (tried again there), and the PTR name of a non-public address. They go wherever that resolver
sends them, which may be a public resolver that nyx cannot see; nyx never sends a non-public address
to a configured resolver itself, but your resolver may forward it. When `dns.local_resolver` is set,
these three lookups go to it instead of this machine's resolver, and they still honour this
machine's hosts file and search domains. A non-public address's PTR is never asked through
`dns.resolvers`, only through `dns.local_resolver`, so when `dns.local_resolver` is also in
`dns.resolvers`, that server receives the PTR queries for private addresses. Without `--active`,
none of these lookups is made.

`nyx setup` contacts a source only to test a key you ask it to test, with one authenticated request
to that source alone and never to a target: `api.securitytrails.com`, `api.shodan.io`,
`www.virustotal.com`, `user.whoisxmlapi.com`, `api.platform.censys.io`, `dns.projectdiscovery.io`,
`api.github.com`, `api.certspotter.com` and `services.nvd.nist.gov`. A key test may spend a query
from the source's quota (VirusTotal and Censys do).

The threat-data update is the one other thing `nyx setup` sends: the requests above to
`www.spamhaus.org` and `ipapi.is`, which carry no key, and never to a target.

When `sources.base_urls` maps one of these hostnames, a key test or update request for it goes to
that broker instead, as every other third-party request does (see
[Sending source requests through a broker](sources.md#sending-source-requests-through-a-broker)).

nyx runs one local program, gh, only to read the token it holds for github.com, and only when
`keys.github` is empty and no SOCKS5 relay is set. gh sends nothing for that, and it is not asked to sign in, refresh a token or
contact GitHub. The `dns` settings do not apply to gh. Nothing else is run.

All network access goes through one package. On every supported platform, a test fails if any other
package imports a network package or `syscall`, or uses `golang.org/x/sys/unix` for anything other
than signals and file locking, and if any package other than the one that runs gh imports `os/exec`.

## SOCKS5 relay

When `egress.socks5` is set in the config file, or `--socks5 host:port` is given, every connection
nyx opens goes to that SOCKS5 relay, and nothing else leaves the machine. This holds for
`nyx recon`, `nyx ip`, `nyx cve`, the key tests in `nyx setup` and the threat-data update. What nyx
contacts, and the passive boundary above, do not change: the relay only carries the same traffic.
`--passive`, and `nyx ip` without `--active`, still make no target connections, so in those runs the
relay carries only DNS and third-party traffic.

### What the relay receives

The relay's operator sees all of these:

- every target address and port, for the port checks, the HTTP requests and the TLS handshakes of `nyx ip --active`;
- every DNS query, in a form the relay can read: the names asked for, including candidate names, and the addresses asked for PTR;
- every source hostname, though the content of those calls stays encrypted;
- the username and password, unencrypted, when you set them.

nyx sends the relay a target's IP address, never its hostname, and a third-party source's hostname.
For a request that `sources.base_urls` sends to a broker, the relay receives the broker's hostname
instead (`127.0.0.1` for `localhost`), and an `http` broker isn't allowed while a relay is set, as
the relay would carry the request unencrypted.
The HTTP Host header and the TLS server name still carry the hostname, inside the connection. DNS
goes to the configured resolvers (the public ones by default), over TCP through the relay. Run a relay you trust with
all of this. nyx sends the username and password only to the relay the config file names.

### How nyx reads the relay's replies

Port results come only from the relay's replies to nyx's connect requests. This machine's own routes
to the target play no part, so the result is only as honest as the relay.

| Reply | Port check | HTTP and TLS |
|---|---|---|
| `0x00` success | open, and its banner is still read | the request or handshake goes ahead |
| `0x05` connection refused | closed | a refused connection |
| `0x06` TTL expired, or no reply within the connect timeout | filtered (`no-answer` in `nyx ip`) | what a direct connect timeout gives |
| `0x03` network unreachable, `0x04` host unreachable | filtered (`no-answer` in `nyx ip`) | what a direct host-unreachable gives |

The connect timeout counts from when nyx sends the connect request, so reaching the relay and
signing in to it use none of it. Other replies are never turned into a port state or a negative answer:

- **`0x02` (not allowed by the relay's ruleset)** is never reported as closed or filtered. In
  `nyx recon` the job fails and is retried on the next run, with a message that says the relay refused
  that address and port, and the run exits 7. In `nyx ip --active` the entry is `not-probed`, with a
  transient failure saying the relay refused it. An HTTP request to a host with several addresses tries
  the next address first.
- **`0x08` (address type not supported)** to an IPv6 target stops nyx sending IPv6 target connections
  for that run, and warns once. In `nyx recon` that work stays pending and the run exits 7. In
  `nyx ip --active` the remaining IPv6 entries are `not-probed`.
- **`0x01` (general failure), `0x07` (command not supported)**, a relay that closes the connection
  without replying, and any other reply fail only that connection, as a relay failure that names the
  relay and the reply. In `nyx recon` the job is retried on the next run.
- **A relay that is unusable** cannot be reached, does not accept the connection, fails the SOCKS5
  handshake, demands a username and password nyx was not given, closes the connection or does not
  answer before the connect request, or replies `0x08` to a third-party hostname. nyx then stops
  sending and reports it once, naming the relay by `host:port`. `nyx recon` exits 7 and keeps the
  remaining work for the next run, `nyx ip` and `nyx cve` report the remaining inputs as transient
  network failures, the threat-data update fails with `NETWORK_ERROR`, and a setup key test shows
  `could not check`. A relay that rejects nyx's username and password is the same, except that the
  error is `AUTH_FAILED` and is not transient.
- **A relay that refuses every resolver** makes the DNS lookups fail as a transient failure and never
  as a negative answer. nyx stops sending and says once that the relay refuses the resolvers.

Three kinds of relay give wrong answers, and nyx cannot tell:

- A relay that reports success before it has connected makes every port look open. Some tunnelling
  tools do this, because they answer the request before they have made the connection.
- A relay that answers `0x01` to a failed connect leaves those jobs failing, instead of reporting the
  port closed, as nyx cannot tell a refusal from a fault.
- A relay that has lost its own route, or is slow to answer connect requests, makes ports look
  filtered, as the connect timeout runs out.

Check a new relay against an address you know is open and one you know is closed before you trust a
sweep through it.

### What the relay must allow

- The relay must allow TCP port 53 to the configured resolvers, which are `1.1.1.1`, `8.8.8.8` and
  `9.9.9.9` by default. A relay that blocks them fails every lookup. `dns.tcp_only` has no effect
  under a relay, which already carries DNS over TCP only.
- Loopback and private addresses are those on the relay's network, not on this machine's. A
  target at `10.0.0.5` is reached from where the relay is, and `127.0.0.1` is the relay's own host.
  The rules for which addresses nyx contacts do not change.

### Other effects

- **`nyx ip` and the threat-data update read the relay, the `dns` settings and the `sources`
  settings from the config file** and fail before sending anything when it cannot be read or its
  relay, a `dns` setting or a `sources` setting is invalid.
- **`nyx ip` does not use this machine's resolver** while a relay is set. A single-label hostname is
  rejected, with a hint that says a relay is set, a public lookup that finds no address is not retried
  on this machine's resolver, and a private address's PTR shows what it shows without `--active`.
  Setting `dns.local_resolver` does not change that: under a relay these lookups stay refused.
- **nyx does not use the gh sign-in** while a relay is set, as gh's own traffic cannot go through it.
  gh is not run. With `keys.github` blank, `nyx recon` warns once that the sign-in is not used, and
  the `github` procedure is not configured. A `keys.github` key in the file is used as normal, through
  the relay. `nyx setup` does not check or test gh's sign-in on a blank `github` row, and says why.
- **Finished work stays finished.** A completed target job is not redone because the relay changed or
  was set or cleared.

### Seeing the relay

`nyx recon` names the relay by `host:port`, never with its credentials, in the run header
(`via SOCKS5 relay 127.0.0.1:1080`), in the summary and in the `--json` envelope's `meta.relay`.
`nyx ip`, `nyx cve` and `nyx setup --update-threat-data` write `note: sent through the SOCKS5 relay
<relay>` to stderr beside the hint lines, which `--quiet` and `--json` hide, and name it in
`meta.relay` of their `--json` envelopes. In every envelope `meta.relay` is a string, or `null`
without a relay, and is always present. The username and password never appear in any output.

## Passive-only mode

Without `--passive`, every recon run includes the procedures that contact target-owned systems;
nothing else turns them on. `--passive` restricts a run to third-party sources. The procedures that contact target-owned systems
(`httpprobe`, `crawl`, `archived-pages`, `jsparse`, `sensitive-paths`, `origincheck`, `ports` and `takeover`'s HTTP fingerprinting) are
shown as `not-configured (passive-only)`. Takeover findings that DNS evidence alone supports are
still reported. `banner-names` and `text-names` contact nothing and still run, reading the hostnames
below each root in the banners and web text an earlier active run kept. The restriction applies to that run only; a later run without `--passive` performs
the skipped jobs.

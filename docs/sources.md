# Third-party sources

## RDAP netblocks and registrants

The `rdap` procedure runs under `--passive`. It contacts only `data.iana.org` and the RDAP servers of
the five regional registries: `rdap.arin.net`, `rdap.db.ripe.net`, `rdap.apnic.net`,
`rdap.lacnic.net` and `rdap.afrinic.net`. Nothing it finds enters scope on its own.

- **Netblocks and ASNs of an organisation.** For each `--org` input it searches every registry that
  returns an organisation's networks and autonomous systems: ARIN and APNIC. RIPE, LACNIC and
  AFRINIC's RDAP servers return the organisation but not its networks, so those jobs complete
  with no results and a WARN line saying so (`org-asn` covers RIPE through RIPEstat). A registry's
  organisations are kept only when the name contains every word of the `--org` input, ignoring
  legal suffixes (the rule `org-asn` applies), and at most 50 netblocks and autonomous systems per
  registry are kept, with a WARN line when more were returned. Each netblock is a `netblock`
  candidate in `candidates.csv` (a range that is not one CIDR is split into CIDRs), and each
  autonomous system is an `asn` candidate. Pass one as `--cidr` or `--asn` to bring it into scope.
- **Registrants of addresses.** Each address in `ips.csv` that is port-eligible, is not shared
  provider infrastructure and is not inside an input or ASN-expanded netblock is looked up once, at
  the registry the IANA bootstrap file names. The registered netblock, its registrant and the
  registry fill the `registrant`, `registrant_netblock` and `registry` columns of `ips.csv`;
  `owner` still says who announces the address. Another address inside a registered netblock reuses
  the answer. A referral to another of the five registries is followed, up to three times; a
  referral to any other server completes the lookup with no data and a WARN line naming the address.
- **Organisation candidates.** A registrant that holds three or more registered netblocks among the
  addresses, none of whose recorded addresses is shared provider infrastructure, and whose name does
  not match an `--org` input, is an `organisation` candidate in `candidates.csv`. Its
  `evidence_count` is the number of netblocks. Pass it as `--org` to search the registries for its
  own netblocks.
- **Quota and refresh.** A 429 from any server stops the procedure for the run, with one WARN line; the
  jobs that remain are retried on the next run. Each lookup is made once and repeated when a re-run
  [refreshes the engagement](output.md#running-an-engagement-again) or by `--redo rdap`. The bootstrap file is fetched once per run. The jobs are keyed
  by address and organisation, not by the scope, so an address that becomes eligible later is looked
  up then.

## Shodan per address

With `keys.shodan`, the `shodan-host` procedure (it runs under `--passive`, and is `not-configured (no
key)` without the key) looks up each address that `ips.csv` marks port-eligible and that is either
outside every in-scope netblock, or inside one whose `shodan` search stopped at its page cap
without returning it. It records Shodan's TCP ports and banners, and its hostnames: one under an
in-scope root becomes a hostname, an excluded one is recorded as excluded, and any other becomes a
candidate root in `candidates.csv`,
with two exceptions. A name that holds the address it was listed for
(`ec2-203-0-113-7.compute.amazonaws.com`) is the reverse name its network gave the address, and
its domain is the network's. And when every in-scope name on the address is one
[a third party serves](output.md#names-a-third-party-serves), the other names there are that
party's other customers. Neither gives a candidate. UDP
services are not recorded. A 404 is an address Shodan does not know: the job completes with
nothing. The `shodan` netblock search also records the ports it returns, so the addresses it
returned need no lookup. An engagement that ran `shodan` before it recorded ports gets them on its
next refresh or after `--redo shodan`, and the summary says when a netblock search was truncated.

- **Cap.** At most `shodan.max_hosts` addresses (default 500) are looked up per run, in address
  order. The rest are deferred, which is not a failure: the procedure shows `done`, and the number of
  addresses deferred is under `Deferred to the next run` (the unit of that number is addresses).
- **Refresh.** Shodan's data for an address is refreshed when a re-run on a later day
  [refreshes the engagement](output.md#running-an-engagement-again), or by `--redo shodan-host`. The job is keyed by the address and
  not by the scope, so a hostname under a root you promote later was recorded only as a candidate
  root, and becomes a hostname after the next refresh or `--redo shodan-host`.
- **Banners.** Shodan's banner is cut to its first line or 256 characters, whichever is shorter,
  and escaped like nyx's own. When both have a banner, nyx's is shown.
- **Never connected to.** A TCP port Shodan reports outside the configured `--ports` list is shown
  as unconfirmed and nyx never connects to it. Nothing Shodan says makes nyx probe or connect
  anywhere.
- **nyx decides.** Its own handshake takes precedence, whichever came first. A port nyx finds
  closed (the connection is rejected) is no longer current in `open-ports.csv` and drops out of the
  counts and findings; a port that does not answer within the connect timeout stays unconfirmed. A
  port that was checked before Shodan reported it, and that nyx did not find open, is checked once
  more; later runs do not.
- **Findings.** A risky port only Shodan reports is the same finding in `risk-ports.csv` one severity
  step lower (low, not medium) with `confirmed` `no`. When the `ports` procedure opens it, the row becomes
  the full severity with `confirmed` `yes`, and a new `+` line is printed at the raised severity.
- **Counts.** The open-port count is split into `open ports (confirmed)` (nyx completed a
  handshake) and `open ports (third-party reported)` (all others that are shown). The summary has a
  line `N risky ports reported by Shodan, unconfirmed` when N is above zero, and the `--json`
  envelope carries it as `data.unconfirmed_risky_ports` (a number, 0 when there are none), with the
  procedures' lines as `data.notes`.

## Reverse IP

The `reverseip` procedure runs under `--passive` and needs no key. For each recorded address that may be
port-checked, so one that is in an in-scope netblock, or is dedicated to the organisation (its owner
is known and it is not shared provider infrastructure) and is not excluded, it asks HackerTarget's
reverse IP lookup (IPv4 only) which hostnames point at it, and, with `keys.securitytrails`,
SecurityTrails for the domains whose current A or AAAA record is the address. It never walks a
netblock: only an address another procedure recorded is asked. A name it finds enters scope only by
its address (see [Names on in-scope addresses](#names-on-in-scope-addresses)).

- **Names.** A name under an in-scope root is a hostname, and an excluded name is recorded as
  excluded. Any other name gives its registrable domain as a candidate root in `candidates.csv`. For
  an address inside an in-scope netblock the name itself is kept too, as a candidate hostname; for
  any other address it is not. Having no names, or HackerTarget's "no records" reply, completes
  the job with nothing. A candidate is never contacted: with a netblock in scope it is looked up
  through the configured resolvers (the public ones by default), and without one it is not looked up
  at all.
- **Shared hosting.** An address that returns more than `reverseip.max_domains` distinct
  registrable domains (default 100) is treated as unrecognised shared hosting: nothing is recorded
  for it, and a WARN line names the address. The cap is part of the job, so changing it asks
  every address again.
- **Quota.** HackerTarget's spent quota (a 429, or its text reply with a 200) stops the procedure for
  the run with one WARN line, and the jobs that remain are retried on the next run. A rejected
  SecurityTrails key also stops the procedure, HackerTarget lookups included.
- **IPv6.** HackerTarget cannot answer an IPv6 address, so one is asked only with
  `keys.securitytrails`, and gets its job when the key is added.
- **Refresh.** Each address is asked once, and asked again when a re-run on a later day
  [refreshes the engagement](output.md#running-an-engagement-again) or with `--redo reverseip`. The job is keyed by the address, the cap and whether the address is inside an
  in-scope netblock, so an address asked before its netblock came into scope is asked once more
  after, to keep the names it hosts. The rest of the scope is not in the key, so a hostname under a
  root you promote later was recorded only as a candidate root, and becomes a hostname after
  the next refresh or `--redo reverseip`. A SecurityTrails key added later is used only for the
  addresses not yet asked, so an IPv4 address HackerTarget already answered reaches SecurityTrails
  only on the next refresh or after `--redo reverseip`.
- **Candidates.** A candidate root found on two or more addresses is `medium` in `candidates.csv`,
  with `reverseip` in `sources`. It never calls Shodan: Shodan's hostnames for an address come from
  `shodan-host`.

## Address details

Three procedures add detail to each address's row in `ips.csv`. They run under `--passive`, need
no key and never contact the address. Each asks about the public addresses in `ips.csv` that aren't
shared infrastructure: an address on a CDN, WAF, SaaS or shared-hosting provider's network is skipped,
because what a source knows of it describes the provider. A cloud provider's machine is not
skipped, and a non-public address is never sent anywhere.

- **Location.** The `geolocation` procedure asks RIPEstat (`stat.ripe.net`), which uses MaxMind's
  GeoLite data, for the address's country and city. These fill `geo_country` and `geo_city`. An
  address RIPEstat cannot place leaves both blank.
- **Exposure.** The `internetdb` procedure asks Shodan's free InternetDB (`internetdb.shodan.io`)
  for the tags, CPEs and CVE IDs Shodan has for the address. These fill `internetdb_tags`,
  `internetdb_cpes` and `internetdb_vulns`. A 404 means InternetDB doesn't know the address, and
  the columns stay blank. nyx doesn't record InternetDB's ports or hostnames, and nothing
  InternetDB reports makes nyx contact anything.
- **PTR names.** The `rdns` procedure, which looks up every address in the in-scope netblocks,
  also asks the configured resolvers (the public ones by default) for the PTR names of the other
  addresses. Such a name joins the address's `hostnames` but isn't a hostname or a candidate:
  it's the name the address's owner gave it, not a name the target runs. These jobs are keyed
  `<address>|outside`, so an address that later comes into an in-scope netblock is looked up again
  as one of its addresses.
- **Quota and refresh.** A 429 from RIPEstat or InternetDB stops that procedure for the run, and
  the jobs that remain are retried on the next run. Each address is asked once, and asked again
  when a re-run [refreshes the engagement](output.md#running-an-engagement-again) or with `--redo geolocation`, `--redo internetdb`
  or `--redo rdns`. The
  jobs are keyed by the address alone, so an address is asked when it is first found unshared.
- **In `nyx view`.** These five columns are left out of the table. Open an address's row to see
  them.

## GitHub code search

The `github` procedure runs under `--passive` and needs `keys.github`, a GitHub personal access token,
or gh's sign-in (a token needs no scopes, since GitHub's code search refuses requests that carry none). For each in-scope
input root it searches GitHub's public code for the quoted root domain, reading results up to
`github.max_results` (default 500; GitHub serves at most 1,000 for a search). The procedure queries
GitHub about the domain, not the target: the target is never contacted, and GitHub receives only the
root's name.

- **gh's sign-in.** When `keys.github` is empty and gh, the GitHub CLI found on the `PATH` nyx was
  started with, has an active account signed in to github.com, the procedure uses the token gh holds,
  so no personal access token is needed. A set `keys.github` is used instead, and gh is then not run.
  nyx runs gh once per run, only to read a token it already holds: it asks gh for no sign-in and no
  refresh, and gh is not asked at all under `--skip github` or by `nyx recon export`, `nyx cve` or
  `nyx ip`. The searches are then made as the signed-in account, which `--skip github` prevents.
  gh hands over `GH_TOKEN` or `GITHUB_TOKEN` when either is set, so either can reach nyx through gh.
  gh's token shares the account's code-search rate limit with everything else that uses the account.
  If gh is missing, signed out or fails, the procedure is `not-configured (no key)` and the console
  says how to fix it. GitHub refusing gh's token stops the procedure for the run, with a warning that
  suggests `gh auth login`.
  While a SOCKS5 relay is set, gh is not run and its sign-in is not used (see
  [SOCKS5 relay](passive-boundary.md#socks5-relay)); a `keys.github` key is used as normal.
- **What is recorded.** Only public repositories are recorded, whatever the key: a match in a private
  or internal repository, which the account's own access can reveal, is dropped silently. Each match is a row in `code-mentions.csv` with its `repository`, file `path`
  and `url` on GitHub, the `hostnames` that the returned fragment names under an in-scope root,
  whether the repository is `archived`, and a `snippet`: the lines of the file around the root.
  Those hostnames are also recorded as hostnames, so a forgotten internal name can be resolved like
  any other. The root itself is not listed, since every match mentions it. A name found in a
  fragment that is under no in-scope root is ignored. Repository, path, URL and snippet are
  sanitised like any text from outside. Personal-account repositories are recorded like any other,
  including those of the signed-in account.
- **Snippet.** GitHub returns a fragment of each file around the match. nyx keeps the first line
  of the file's content that holds the root (in any case), with up to three lines either side, as
  many as the fragment holds. Blank lines at either end and the indentation every kept line shares
  are dropped, and a tab becomes four spaces. The matched line is cut to the 40 characters before
  the match and 160 in all, and any other line to 160, with `…` where a line was cut. The rest of
  the fragment is not written to a file or the engagement database. The snippet's lines are
  separated by line breaks in its CSV cell. A match only in the file's path has no snippet. GitHub's
  API gives no line numbers, so none are recorded. `nyx view` shows the snippet in a box in the
  mention's detail, coloured as the file's language.
- **Archived.** Code search does not say whether a repository is archived, so after searching a
  root the procedure asks GitHub's GraphQL API (`api.github.com/graphql`, with the same token),
  100 repositories to a query, about each repository it recorded. `archived` is `true` or `false`,
  and empty when GitHub no longer answers for the repository (gone, or turned private since the
  search). The query has the limits and failures of the search below; any other failure, or an answer
  that cannot be read, fails the root's job, which the next run retries.
- **What is not.** Nothing is inferred about secrets, credentials or tokens, the files are never
  cloned or read, and no finding is produced. Whether a match is worth opening is for you to judge.
- **Limits.** GitHub's code search allows few requests a minute. When it answers that the limit is
  reached and lifts it within 60 seconds (`Retry-After`, or `X-RateLimit-Reset` with none left), the
  procedure waits and asks the same page again, up to five times in a row for one page; an interrupt
  during the wait ends the run promptly, with the roots already searched kept. A reset further away, a
  sixth refusal of the same page, a 401, and any other 403 or 429 stop the procedure for the run, with
  the roots not yet searched retried on the next. Reading stops after GitHub's tenth page of 100
  results, the last it serves. `github.max_results` counts only recorded public matches, so nyx reads
  further pages to fill it. GitHub cannot be asked for public code only, so private matches count
  towards its 1,000-result ceiling and can hide public ones beyond it.
- **Refresh.** A root's search completes once. New mentions appear when a re-run on a later day
  [refreshes the engagement](output.md#running-an-engagement-again), after `--redo github`, or when `github.max_results` changes,
  which searches again. A root added to scope later is searched in the
  next run. The job is keyed by the root and the cap, not by the scope, so a hostname under a root
  you add later was ignored and is recorded only after the next refresh or `--redo github`.
  After a refresh or redo, a match that is
  gone is marked not current, and its row keeps only its URL (which names the repository and the path).
  A file that mentions two roots is one row, from the root searched last.
- **Earlier engagements.** A mention recorded before nyx recorded snippets and archived repositories
  has an empty `snippet` and `archived` until the search is refreshed. A snippet recorded before nyx
  kept the lines around the match is the matched line alone until then. An engagement recorded
  before nyx recorded public repositories only keeps its earlier code-search rows until then. A
  search is refreshed by a re-run on a later day or by `--redo github`. After that, `code-mentions.csv` and the
  exports list no repository, path or URL from a private repository, and a name only private code
  gave stays on record as not current, like any name a redo no longer finds.

## Name guessing

Besides the names third-party sources return, nyx guesses names and keeps those that exist. Every
guess is one A lookup through the configured resolvers (the public ones by default), so guessing runs
under `--passive`; nothing is sent to the target's own servers but DNS lookups.

- **What counts as found.** A guessed name counts only when its A lookup answers with a CNAME or an
  A address. A CNAME counts even when its target does not exist (a dangling CNAME is how a takeover
  starts). An answer with no records, SERVFAIL or NXDOMAIN is not a find, and AAAA is never asked
  when guessing, so a name that has only an IPv6 address, or only other records (MX or TXT, say),
  is not found by guessing. Many hosted zones (Cloudflare's among them) answer "no records" rather
  than NXDOMAIN for a name that does not exist, which is why such an answer is not a find. A found
  name is then resolved like any other.
- **The wordlist under each root.** The `permutations` procedure tries each word of the wordlist
  (`wordlist`; the built-in list by default), plus a few well-known labels such as `autodiscover`,
  directly under each input root. A root's list is one job of about 103,000 lookups with the
  built-in list. While it runs, the console shows every 30 seconds how many names it has asked out
  of how many, as any procedure still running does with its jobs.
- **Variants of found labels.** It also tries variants of the first label of each name another
  procedure found (digits changed, wordlist words joined with a hyphen, a dot or nothing), up to
  `permutations.max_per_seed` per name. Names it found itself are not varied again. Together the
  wordlist and the variants are capped at `permutations.max_names` lookups a run; the rest are
  deferred to the next run. A name's variants wait until it has been resolved. Neither is tried in
  a zone until its wildcard check has completed, so a zone whose check keeps failing gets no
  guessed names, and nothing is guessed directly under a wildcard zone.
- **Learned names.** The `learned-names` procedure learns the labels of the names already found and
  tries each under the other zones that have names. A name gives its labels below its input root
  (`staging.a.example.com` under `example.com` gives `staging` and `a`) when it is in scope, has
  an address or a CNAME, is not wildcard-only, and its zone's wildcard check has completed. A label
  with hyphens also gives its parts (`api-dev2` gives `api-dev2`, `api` and `dev2`), except one that
  begins `xn--`; a label of digits only is not learned. The zones it tries labels under are the
  input roots and every in-scope name between a found name and its nearest input root
  (`dev.example.com` for `api.dev.example.com`). So with `staging.a.example.com` and `api.b.example.com` found, it tries
  `staging.b.example.com` and `api.a.example.com`. Names found meanwhile, by any procedure, are
  learned from in the same run, until a round adds nothing new or the cap is spent.
  - **Once.** Each name is tried once, whatever the answer, until a re-run
    [refreshes the engagement](output.md#running-an-engagement-again) or `--redo learned-names` tries them again. A name already known is not tried, nor a parent name (below), nor a wordlist
    word directly under an input root while `permutations` is on (its wordlist job asks it). With
    `--skip permutations` learning tries those words too.
  - **Cap and order.** `learned_names.max_names` (`--learned-names-max-names`, default 50,000)
    caps the names tried in one run, separately from `permutations.max_names`. When a round has
    more, the labels that start found names (with an address or a CNAME) in the most zones go
    first, then alphabetically, and a label's zones go in alphabetical order. The rest are deferred to the next run and counted under
    `Deferred to the next run` in the summary.
  - **Wildcards and exclusions.** Nothing is tried under a zone until its wildcard check has
    completed and found no wildcard, so a zone whose check keeps failing gets no learned names. An
    excluded name is never tried, and nothing is tried under one.
  - **Turning it off.** `--skip learned-names` skips learning and leaves `permutations` running, and
    `--skip permutations` the reverse. `permutations.enabled: false` (`--no-permutations`) turns
    both off, and both show `not-configured (disabled)`.
- **Parent names.** Every name between a found name and its input root is resolved, so
  `b.example.com` is listed when `a.b.example.com` was found and `b.example.com` has an address or
  a CNAME. A parent that does not resolve, and that no source found, is listed in no file
  (`unresolved.txt` included), apart from rows of its own records in `resolutions.csv`, though learning still tries labels under it. A parent is asked once
  its zone's wildcard check has completed, and one that only the wildcard answers counts as not
  resolving. A parent is asked again when its zone's wildcard answer changes. Parent names are resolved even when learning is skipped or turned off, and they are
  reported under `resolve`.
- **Only under input roots.** Learning and parent names apply only to names under an input root: a
  candidate's labels are not learned and its parents are never asked, and the same holds for a
  name in scope by its address (see [Names on in-scope addresses](#names-on-in-scope-addresses)).

## Names on in-scope addresses

The `in-netblock` procedure runs under `--passive` and needs no key. While the engagement has an
in-scope netblock (a `--cidr` input, or a netblock of an `--asn` input), it looks up the A and AAAA
records of each current candidate hostname and candidate root in `candidates.csv`, in the file's
order, through the configured resolvers (the public ones by default). A candidate is never contacted. A hostname whose lookup gives
an address inside an in-scope netblock enters scope on its own, as bbot does, so the other names
an organisation serves from its netblocks are probed and reported without promoting each one.

- **Which names.** A candidate is looked up when a source other than `in-netblock` found it. Up to
  `in_netblock.max_lookups` are asked in one run (default 1,000); the rest are deferred to the next
  run and counted under `Deferred to the next run`. A candidate is asked once, and asked again
  when a re-run [refreshes the engagement](output.md#running-an-engagement-again), after `--redo in-netblock` (both also ask again
  each name in scope by its address), or once it has stopped being a candidate and is found again. A candidate looked up before a
  netblock came into scope is judged against it without being asked again.
- **The rule.** A name enters scope when an address of its lookup is inside an in-scope netblock,
  unless the name is excluded, an address of its lookup is in an excluded CIDR, or it is generic: a
  name that holds the four numbers of an IPv4 address it resolves to, forwards or backwards,
  joined by `.` or `-` (`203-0-113-5.static.example.net`, `5.113.0.203.example.net`), never enters
  scope this way. An address more than `in_netblock.max_names_per_address` looked-up names point at
  (default 100) is treated as shared hosting: none of its names enters scope by it, a WARN line
  names the address, and the names it had brought in leave scope. A candidate root whose own name
  meets the rule enters scope as one hostname and stays a candidate root, since passing it as a
  domain is still how its subdomains are found.
- **In scope.** Such a name is listed in `scope.csv` with the address and netblock that brought it
  in, and in `subdomains.txt`. Its rows in `resolutions.csv` and `ips.csv` come from its lookup,
  which `resolve` does not repeat. It is probed, crawled, port-checked and checked for findings like
  any in-scope hostname, except that it gets no origin check, and identifiers seen only on its
  pages are not searched for. It is contacted only at its addresses inside the in-scope netblocks:
  an address of its outside them is listed in `ips.csv` but never dialled for it. Under
  `--passive` it is listed and resolved but not contacted.
- **Only the name.** Its registrable domain does not become a root: no source is asked about it, no
  name is guessed or learned under or beside it, its parents are not resolved, its NS, MX and TXT
  records are not asked for, it gives no `third-parties.csv` row, and names under its registrable
  domain in the text of its responses are ignored. The registrable domain is a candidate root with
  the source `in-netblock`, and is not looked up on that evidence alone. A wildcard of a zone that
  is itself in scope by its address is detected as for any zone in scope.
- **Leaving.** A name stays in scope only while the rule holds. When its lookup, asked again by a refresh
  or `--redo in-netblock`, no longer gives an address inside an in-scope netblock, or the name is
  excluded, or no source but `in-netblock` finds it any more, it is a candidate (or excluded, or
  gone) again, and `changes.csv` reports it. A name found only by probing a name in scope by its
  address (in its certificate or redirects, say) does not count as found by another source, so two
  such names cannot keep each other in scope.
- **Turning it off.** `in_netblock.enabled: false` (`--no-in-netblock`) turns the lookups off, and
  the names that had entered scope this way are candidates again. The lookups already made are
  kept, unless `--redo in-netblock` is given while it is off, which discards them.
- **Reported.** The summary says `N hosts in scope by address` (`1 host` for one) when there are any, and the `--json`
  envelope carries the number as `data.hosts_in_scope_by_address` (0 when there are none).

## Records of every name

The `dnsroot` procedure asks each input root for its NS, SOA, TXT, CAA and MX records and a list of
SRV service names. The `dnsrecords` procedure asks the names below the roots, through the
configured resolvers (the public ones by default), so it runs under `--passive`.

- **Which names.** Every in-scope hostname below an input root that resolve did not answer
  NXDOMAIN, that is not wildcard-only and that is not an alias (a name with a CNAME, which can own
  no other record), once its zone's wildcard check has completed. A parent name that does not
  resolve is asked too, unless only its zone's wildcard answers it: such a name does not exist, and
  its records would be the wildcard's. A candidate, an excluded name or a name in scope by its address is never
  asked.
- **What is asked.** Each name's NS, MX and TXT records, one lookup each. A name with NS records of
  its own is a delegated zone and also gets the SOA and CAA lookups and the SRV service list a root
  gets (16 more lookups); it gets no mail posture. An in-scope domain that an SPF record includes
  or redirects to is asked for its TXT records only, and again when its include depth changes. Only records a name owns are kept: an alias's
  target's records are not the alias's, for roots too.
- **What it finds.** The records are rows of `resolutions.csv`. An in-scope target of an NS, MX or
  SRV record, the in-scope target of an in-scope name's CNAME, and an in-scope name written in a
  TXT value become hostnames, are resolved, and are asked for their own records in the same run; a
  name with a label that starts with `_` is not a hostname. A target outside scope, a verification
  TXT and the domains an SPF record names are rows of `third-parties.csv` under the name's input
  root (a root's own `mx` and `spf` rows come from `email`). An SPF record's addresses are
  [candidates](candidates.md). A subdomain's name servers and mail hosts are never searched for
  shared infrastructure.
- **Failures.** A timeout fails only that name's lookup of that type, which is asked again on the
  next run. SERVFAIL, NXDOMAIN and an empty answer are results, so a broken delegated zone never
  keeps a run partial.
- **Cost.** About 3 lookups for each name below a root that is not an alias, and 16 more for each
  delegated zone, once per refresh; there is no cap. `--skip dnsrecords` turns it off and leaves
  the roots' lookups, and `--redo dnsrecords` asks every name again.

## Hostnames in responses

nyx takes an in-scope hostname from anywhere in the responses it already receives, not only from
links: page text and comments, JSON, scripts and header values (a `Content-Security-Policy` entry
written `*.cdn.example.com` gives `cdn.example.com`). Reading a response sends nothing, and a name
found this way is resolved, probed and crawled like any other in-scope hostname.

- **What is read.** Every response that `httpprobe` (each redirect hop, the first included),
  `crawl` (pages of any type and status, same-origin redirect hops, `/robots.txt`, `/sitemap.xml`
  and sitemap indexes), `archived-pages` (each page and its same-origin redirect hops), `jsparse` (every answer to a script URL, a redirect, an error page or
  markup included) and `origincheck` receive, headers and body, and every banner `ports` reads
  from an open port, whichever hostnames its address serves. The `banner-names` procedure reads
  the banners from the records `ports` keeps, so it sends nothing at all. Only the part nyx already reads is
  searched: a body past its size limit (1 MiB, or 4 MiB for a script) is not, and a name that runs
  up to the point a limit cut, or to the end of a banner that filled its 1,024 bytes, is left
  out. A banner sent in several pieces is read whole: `ports` keeps reading until the service has
  been quiet for a quarter of a second, closes the connection or has sent 1,024 bytes, within the
  usual wait for a banner.
- **How a name is read.** A name written with escapes is read through them: percent-encoding
  (`https%3A%2F%2Fapi.example.com`), backslash-escaped slashes (`https:\/\/api.example.com`), JSON
  and script escapes (`\u002F`, `\x2F`, and octal ones such as `\057`) and HTML character
  references (`&#x2F;`, or `&#x2F` without its semicolon). Upper case is read as lower case. A
  name is read whole, so `www.example.com.evil.net` gives nothing. A backslash in a Windows path
  separates names rather than beginning an escape (`C:\sites\new.example.com` gives
  `new.example.com`). In a banner a backslash is always itself; in a TXT value it begins only the
  escapes DNS writes there (`\.`, or `\195` for a byte), and the text they give is read as a
  banner is. A name written
  with Latin, Greek or Cyrillic letters outside ASCII is read in its ASCII form, so
  `bücher.example.com` gives `xn--bcher-kva.example.com`.
- **Readings the text cannot settle.** Some text reads two ways, and nyx takes the reading that is
  more common in web pages and scripts. A backslash before `n`, `r`, `t`, `b`, `f` or `v` is read as
  a script escape unless a drive, a doubled backslash at the start of a word or a backslash that
  begins no escape shows a Windows path, so `\new.example.com` gives `ew.example.com`. A doubled
  backslash at the start of a word, written as two or as four, is read as a network path, so
  `"\\napi.example.com"` and `"\\\\napi.example.com"` give `napi.example.com`. A hex reference
  without its semicolon stops before a digit that would take it past U+00FF, so
  `&#x4E2Dapi.example.com` gives `n2dapi.example.com`; a decimal one stops there only when it ends
  on printable ASCII, so `&#47123.example.com` gives `123.example.com` and
  `&#20013api.example.com` gives `api.example.com`. A banner piece that arrives more than a
  quarter of a second after the last is not read, so a name it would have completed is taken as
  it stands.
- **What is left out.** A name under no input root (it is not a candidate and not a third party;
  names from links, redirects and certificates still give candidates), an input root itself, the
  responding host's own name, and a name with an underscore in it (`_dmarc.example.com`). A name
  written in another script, such as Chinese, is not read: its letters separate names, so a name
  written inside Chinese text is read. The responses to the sensitive-path list and the favicon
  are not searched, nor the banners only Shodan reports. An excluded name is listed as excluded
  and never contacted.
- **The cap.** At most 1,000 distinct names are taken from the responses of one web service over
  the engagement: its probe, its crawl and the scripts it serves together, a script counting
  against the origin that serves it. `crawl` and `jsparse` take hostnames only this way, so the
  hosts of links count too, and a URL whose host the cap left out is not recorded, even when nyx
  knows the host from another source. Every name read from a service uses a
  place, one nyx already knew from another source included, and a name once taken keeps its
  place. A redirect target and a certificate name that `httpprobe` records do not use one. A run
  that leaves names out ends with one warning per service, giving the number of distinct names
  left out in that run, or "more than 10,000". An `origincheck` response has a cap of 1,000 of its
  own, and a banner is too short to reach it.
- **Kept as records.** Each name taken from a web service is kept as a `text_hostname` record of
  the service, which `nyx recon export --kind text_hostname` shows; it has no output file. The
  names a web response spells that are under no input root are kept too, for a root added later:
  one `text_names` record for each probe, crawl, script and origin check, which
  `nyx recon export --kind text_names` shows. Only a name strictly below a registrable domain under
  a public top-level domain is kept (`api.other.net`, not `other.net`, `e.target.value` or
  `www.corp.local`), the first 2,000 of them for each record.
- **Passive runs.** The four web procedures and `ports` contact the target, so the responses and
  banners are not received under `--passive`. `banner-names` and
  `text-names` contact nothing and run under `--passive` too, reading the banners and names an
  earlier active run kept.
- **A root added later.** A banner already kept is read again for a new root on the next run,
  passive or not, without connecting to the port again; a banner that changes when a refresh or
  `--redo ports` reads it again replaces the names read from the old one. The `text-names` procedure does the
  same for the web responses, from the names they kept: a name below the new root is taken on the
  next run without the page or script being requested again, and counts against the cap of the
  service (or origin-check answer) that gave it, as if it had been taken when the response was
  read. A response read again that no longer names it replaces the names taken from the old one.
  A name the web responses did not keep (one past the first 2,000, or under a top-level domain
  not on the public list, such as `.local`) still takes a refresh or `--redo` of the procedure that
  read it (`--redo crawl`, say), as nyx does not keep the responses themselves.

## Sending source requests through a broker

Two settings in the config file send third-party source requests somewhere other than the source,
such as a broker that holds the real API keys and swaps them in for placeholders, a corporate API
gateway or a TLS-inspecting proxy. No flag sets them, and `nyx setup` neither shows nor changes
them.

```yaml
sources:
  base_urls:
    api.shodan.io: https://shodan.broker.internal
    s3.eu-west-1.amazonaws.com: https://s3-eu-west-1.broker.internal:8443
  ca_file: ~/broker-ca.pem
keys:
  shodan: NYX-PLACEHOLDER-SHODAN
```

- **`sources.base_urls`** maps a source's hostname to a base URL. Every request to that hostname,
  in every command (`nyx recon`, `nyx ip`, `nyx cve`, the key tests in `nyx setup` and the
  threat-data update), goes to the base URL's scheme, host and port instead. Its path, query,
  method, body, headers, API key, User-Agent, timeout and rate limit stay as they were. The Host
  header and the TLS server name are the broker's. A hostname that isn't mapped is contacted
  directly.
- **`sources.ca_file`** names a PEM file of one or more CA certificates. Every third-party request
  trusts them as well as the system's roots, whether or not `base_urls` is set. Target
  connections never trust them, so a target's certificate gets the same verdict with or without
  the setting. When a broker's certificate fails, the error names `sources.ca_file`.

**Keys.** A key is one hostname nyx contacts as a source: one a source declares (`api.shodan.io`),
or one a source's pattern matches (`s3.eu-west-1.amazonaws.com` for `s3.*.amazonaws.com`). Case and
a trailing dot don't matter. A pattern such as `*.blob.core.windows.net` isn't accepted, so a
patterned source is brokered one hostname at a time, and its other hostnames are still contacted
directly. A key no source declares is an error.

**Base URLs.** A base URL is `https://host[:port]`, with at most a trailing `/`: no path, query,
fragment, username or password. `http` is allowed only to a loopback host (`localhost`,
`127.0.0.0/8` or `::1`), and not at all while a SOCKS5 relay is set. A broker named `localhost` is
`127.0.0.1` and is never looked up. In `nyx recon`, a request is refused when its broker's hostname
is in scope or excluded, or its broker's address is inside an in-scope netblock or an excluded
range, just as a source with that classification is refused.

**What the broker sees.** The broker receives the whole request, the API key included, and its
answer is read as the source's. Results, evidence and exports name the source, never the broker.
An error about a failed request names both the source and the broker.

**Placeholders.** A placeholder in `keys.*` is sent where the real key would be, and masked
everywhere a real key is. Make it distinctive: every occurrence of it in nyx's output is masked,
even inside a hostname in an error message.

**Links in answers.** A broker must pass the absolute URLs in its answers through unchanged, such as
a pagination link or an RDAP referral. nyx follows a link only to a hostname a source declares, and
the next request is matched by that link's own hostname, so a link rewritten to the broker's
hostname is refused.

An invalid value stops `nyx recon`, `nyx recon export` and `nyx cve` with `INVALID_INPUT`. `nyx ip`
and `nyx setup --update-threat-data` stop before sending anything. `nyx setup` still opens the
file, but its key tests and threat-data update send nothing until it is fixed. Changing either
setting doesn't make `--resume` redo completed jobs.

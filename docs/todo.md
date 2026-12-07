# Features to add

- Standalone domain enumeration as `domain`. Find and print subdomains and other obtainable records,
  print DMARC with any issues.

- Add the capability to define an internal scope of assets, IPs, domains, etc to identify automatically.
  If a domain has been reconned recently, should it resolve from those files?

  - ThreatFox, a project between abuse.ch and SpamHaus, provides threat reports for ASNs. See ThreatFox. To search for an ASN, enter the ASN number in the URL: https://threatfox.abuse.ch/asn/[ASN #].

https://github.com/Bert-JanP/Open-Source-Threat-Intel-Feeds


100.58.139.121	AS14618	AMAZON-AES - Amazon.com, Inc.	aws	EC2	false	false	ec2-100-58-139-121.compute-1.amazonaws.com					US	Ashburn	cloud	cpe:/a:f5:nginx;cpe:/a:getbootstrap:bootstrap

# Refactoring opportunities

Each item is one piece of work. Several output-side items (the showing rule, the "excluded"
counting rule, source names) may change what users see, so check before treating
them as pure refactors.

# Too big for a clean-up pass (redesigns):

- **One severity rank.** `results.severityRank`, `config.SensitivePath.SeverityRank` and the
  findings' `rank` each order high, medium and low; a leaf helper in `internal/knowledge` could
  serve all three, and the viewer's `levelRole`.

- In the runner and store: caching completed jobs, writing only changed analysis rows, re-reading only changed keys, and not encoding each observation twice.
- Splitting recon/report into a shared console package.
- Applying the "confirmed port supersedes reported port" rule in one place.
- One Listed rule shared by the output files and changes.csv.
- Moving storage attribution out of findings.
- Normalising addresses in one layer.


- Trim `run.View` methods that have only one caller.
- Sources: use one quota error instead of two; one table of where each source's key goes; a per-source description for the threat-data lists.
- Scope and gh token: store scope settings generically; replace the gh token-origin plumbing.
Config: describe each integer setting in one table instead of seven places.
- Shared helpers: shared plain-text wrapping for nyx cve and nyx ip; one section list for both CVE renderers.
- Startup and per-pass cost: caching the completed jobs per procedure, loading the built-in lists lazily for commands that don't use them, and memoising where each hostname is placed.

## Architecture

- Share the `.nyx/state.db` path used by engagement storage and viewer directory detection.
- **nyx view refactors left for its tests to change.** Embed `screen.Options` in `viewer.Options`
  and `setup.Options`; rename setup's `viewCursor`/`update`/`scrub` to the `screen.Model` names;
  unexport `screen.Safe`, `Err` and `Profile` and fold `guard` into `Root`; move `roleColumns()`
  into its test; build `startView` on `startSetup` in the pty tests, use `fixture.SGR` in the
  viewer's tests, and reuse `execRootTimeout` in `viewSession.run`.

- **Some Egresses are never closed.** Under `dns.tcp_only` without a relay, each `egress.Egress`
  holds a pool of idle TCP connections to the resolvers, which `Egress.Close` closes. Recon, key
  tests and the threat update close theirs; `nyx ip` (`ipConfig`), `nyx cve` (`nvdHTTP`) and each
  `nyx ip --active` probe (`egress.NewProbe`) don't, so up to four idle connections per resolver
  stay open until the process exits. `Close` also drops rather than stops the pool, so a query
  still in flight can return a connection after it. The fuller fix is a per-command network
  session that owns the relay and the direct DNS pool, replacing the `newRelay`/`WithDNS`/
  `o.Relay` steps in each command (the DNS resolvers spec's Simplify skipped it as too wide).

- **`email` could read SPF with `internal/knowledge/spf`.** `email.go`'s `walk` and `lookupable`
  parse SPF terms by hand; the `spf` package (`Record`, `Parse`, `Term.Network`, `Term.Domain`)
  that `dnsrecords` uses now does the same, and `email` could use it. They already differ in two
  places: `email`'s `withPrefix` accepts `v=spf1;` (a `;` straight after the version) as an SPF
  record, and `spf.Record` does not, so for such a value `email` sees a record and `dnsrecords`
  none. And `email` still reads mechanisms written after `all`, which RFC 7208 section 5.1 says are
  never evaluated and `spf.Policy.Applies` leaves out.


# Code review follow-ups

Findings from the December 2026 review of `internal/` that need a decision before a fix. Line
numbers are from the review and may have moved.

## Job keys

Each of these changes stored keys, so a resumed engagement redoes the work or orphans old keys.

- **Wildcard parents in dnsrecords (important).** `procedures/dns/records.go:139` asks NS, MX and
  TXT of a parent that was dropped only because the zone's wildcard answered, so the wildcard's MX,
  TXT and SPF are written against a name that doesn't exist. It needs a marker record or a key
  change. Related: the `parent|<name>` key in `resolve.go:69` leaves out the wildcard answer, and
  the `<name>|TXT` key in `records.go:101` leaves out the SPF depth.
- **Scope in keys.** `procedures/dns/innetblock.go:78` (`rowsKey`) hashes the stored lookup but not
  the scope, so `--resume` keeps stale CNAME-target rows after the scope changes; resolve and
  dnsroot do the same. `github.go:96` (`<root>|max=<n>`) and `web/jsparse.go:90` also leave out the
  scope.
- **Port detection.** `web/probe.go:152` keys the job by `addr:port`, but the request uses
  `hosts[0]` for SNI and Host, which can change between runs.
- **Sources.** The Chaos key includes `pages=` though Chaos answers in one page
  (`subdomains/subdomains.go:90`), so raising the setting reruns every job. `dnshistory.go:83`
  fetches A and then AAAA in one job, so an AAAA failure pays for the A pages again. Shodan's
  `hostInput.tenants` is missing from its key (`shodan/host.go:83`).
- **eol findings.** The finding key includes its type (`findings/records.go:98`), so a finding that
  moves from eol-approaching to eol shows as removed and added in `changes.csv`.
- **Trailing dots.** `weburl.NormaliseURL` (`weburl/weburl.go:23`) keeps a trailing dot on the
  host, so `example.com.` and `example.com` are different keys.

## Output and meaning

- **HSTS.** `web/posture.go:74` counts `Strict-Transport-Security: max-age=0`, or a value with no
  max-age, as HSTS present, which also suppresses missing-hsts.
- **Non-current code mentions.** `kinds/visibility.go:91`: `nyx export` marks them `shown:false`
  while `code_mentions.csv` still lists them. Decide what "shown" means.
- **Unattributed buckets.** `findings/storage.go:155`: a bucket with no input guesses raises a
  storage-unattributed finding but has no row in `storage-unattributed.csv`.
- **provider-hosts.csv.** `inventory/inventory.go:646`: a name whose only provider evidence is an
  address shared through another name's CNAME gets no row, though `ProviderServed` is true.
- **Severity rank.** Should "critical" rank above "high"? `viewer/results/table.go` puts it after
  "low", and tests pin that. See also "One severity rank" above.
- **Plurals.** Procedure log lines say "(1 jobs, 0 failed)" (`report/report.go:243`, and similar
  in `cli/partial.go`); golden files pin it.
- **`nyx --json --version`** prints plain text (`cli/cli.go:433`).

## Matching and classification

- **Organisation names.** `orgname.Org.Matches` (`orgname/orgname.go:42`) matches substrings, so
  `--org ANZ` matches ROMANZA HOLDINGS (scope, rdap and orgpivot). Matching word prefixes is the
  likely fix. The RDAP search uses only the first word left after legal suffixes
  (`rdap/rdap.go:184`), so `--org "The Acme Group"` searches `the*`.
- **RDAP range reuse.** `rdap/rdap.go:339` and `RegistrationOf` reuse a found range, so a broad ISP
  block cached from one address hides a narrower customer block for another.
- **Azure containers.** `risk/storage.go:279` reads an anonymous 401 or 403 as "exists", so a
  firewalled account makes every guessed container exist.
- **Provider patterns.** Regional and website S3 CNAMEs and execute-api don't match their entries
  in `provider/providers.yaml:32,35`, so the NoSuchBucket takeover fingerprint never applies. It
  needs region-label patterns.
- **China buckets.** `cloudstorage.ParseRef` accepts `.amazonaws.com.cn`, but the lookup URLs are
  global, so China-partition buckets are reported missing (`cloudstorage/cloudstorage.go:45`).
- **CVE affected products.** `lookup/cve/record.go:136` ignores `Node.Negate`. Check against real
  NVD data.
- **Origin confirmation.** `origin/origin.go:208` confirms a candidate on a matching page title
  alone, which a single-vhost server that ignores Host passes.

## Behaviour and design

### Notes in the viewer

- **Detail lines match items by text.** `results.DetailOffers` matches a wrapped detail line to
  items by its text, so a short hard-split fragment of a long word can offer several items. Detail
  lines should carry their item's index from `itemLines` (`viewer/detail.go`, `related.go`).
- **Saving a note opens any `notes.md`.** `notes.Save` reads the file without checking that it is a
  regular file, so a named pipe there holds the directory lock until the process ends. Stat it
  first, as the reader does.
- **Format questions for the Notes tab.** A symlinked `notes.md` is replaced by a regular file on
  save, and `changed:` is matched case-sensitively while the kind word isn't.
- **A save re-reads everything.** Saving changes the results stamp, so about two seconds later the
  viewer re-reads every file. Stamping `notes.md` apart from the results files would avoid it, but
  changes how watching works and `TestStamp_ChangesWithTheNotesFile`.

- **shodan-host coverage.** `shodan/host.go:75` looks up an in-scope address only when its
  netblock has a truncated `shodan_netblock` record, so it never runs if the netblock search failed
  or was skipped. Documented in `docs/sources.md`.
- **Paid pages lost.** Shodan (`shodan/shodan.go:166`, `dns.go`) throws away pages already paid for
  when a later page fails. It needs resumable partial results.
- **archived-pages flip-flops.** `web/archived.go:82`: a page crawl or jsparse listed without
  fetching is dropped and re-requested on alternate runs. A fix needs per-producer attributes from
  the store or `run.View`.
- **gh lookup and `--timeout`.** `borrowGHToken` runs before the deadline timer
  (`cli/recon.go:158`), so gh can use up to 15 seconds beyond it.
- **RDAP bootstrap.** `ipsource/rdap.go:119` caches any failed fetch, so one 503 from
  data.iana.org fails every later lookup for that family. Perhaps cache only 429.
- **Third-party transport timeouts.** With no relay and no DNS settings, the shared transport
  ignores ConnectTimeout and has no IdleConnTimeout (`egress/egress.go:229`). `dialFirst`
  (`egress/http.go:526`) runs the HTTP timer while waiting for a later address's rate token, so an
  address never contacted reports a timeout.
- **MergeInputs.** `engagement/engagement.go:206` saves inputs one at a time with no transaction,
  so an error leaves a partial scope.
- **Engagement names.** `input/input.go:403` names the engagement from the raw CIDR, so
  `10.0.0.77/24` and `10.0.0.0/24` get different directories.
- **Symlinks.** `atomicfile/atomicfile.go:87` replaces a symlinked file with a regular one; config
  edits resolve links, export and refresh don't.
- **Numeric YAML values.** Unquoted API keys and relay credentials that look like numbers are
  changed by YAML (`config/config.go:353`, `config/relay.go:139`): `007` becomes `"7"`. Reject them
  with a hint, or document quoting.
- **Merged config blocks.** Merging blocks that differ only in case and set the same key leaves
  duplicate keys, and later edits fail with an unclear YAML error (`setup/configedit/doc.go:178`).
- **Setup's gh row.** An unreadable config file mid-setup is reported as an invalid relay setting
  (`cli/setup.go:112`); the fix belongs in `setup.GHState`.
- **Changes without a baseline.** `recon/run/changes.go:196` rebuilds starting rows from merged
  inputs for engagements with no saved baseline, so new rows from changed inputs aren't reported.
- **Dedicated cloud addresses.** An engagement's own Azure virtual machines, and AWS addresses
  known only by ASN, are not port-checked without `--cidr`, because Microsoft publishes its ranges
  at a changing URL (`recon/procedures/providerranges`). `nyx recon scope` reports them as
  `cloud-not-dedicated`. A spec must settle the source first.
- **Egress test on macOS.** `TestRemappedUnknownAuthorityPointsToCAFile` (`egress/broker_errors_test.go`)
  fails on macOS: its certificate error ends with different words.
- **Query output cap.** No test checks that `nyx recon list|scope|asset|findings` leave their
  output uncapped.
- **Setup screen test.** `TestSetup_FailedSaveKeepsTheEdits` (`cli/integration/setup`) failed once
  under full `make test` load and passed on rerun. Its screen check is timing-sensitive.
- **Other flaky or failing tests.** `TestTimeout_CutJobsAreNeitherDoneNorFailed`
  (`internal/cli/integration/recon`) fails on the base commit too. `TestUpdate_TwoAtOnce`
  (`internal/threatdata`) failed once under full `make test` load and then passed 13 of 13 runs on
  its own, so it depends on timing.

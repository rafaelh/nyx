# Features to add

- Standalone domain enumeration as `domain`. Find and print subdomains and other obtainable records,
  print DMARC with any issues.

- Add the capability to define an internal scope of assets, IPs, domains, etc to identify automatically.
  If a domain has been reconned recently, should it resolve from those files?


https://github.com/Bert-JanP/Open-Source-Threat-Intel-Feeds

When recon finishes running, it should prompt with the command to view the output.


# Triage improvements from a field review (December 2026)

An analyst reviewed a 350-host engagement's output by hand and raised four real issues. nyx had
the raw data for three of them but flagged only one, at low severity. About 90% of the 557
findings were noise: origin-exposure that was already being fixed, one EOL library repeated per
URL, and load-balancer stickiness cookies. The goal of these items is to make nyx flag what a
reviewer would act on, and make the rest quick to set aside. Keep client details out of tests and
fixtures; use example.com-style data.

## New findings nyx had the data for

- **Managed database publicly addressable.** An in-scope name CNAMEd to an RDS cluster endpoint
  (`*.cluster-*.<region>.rds.amazonaws.com` → instance endpoint → `ec2-*.compute-*.amazonaws.com`
  → public IP). AWS only returns a public address for an RDS endpoint when the instance has
  `PubliclyAccessible=true`, so the DNS chain alone is the evidence. No contact is needed. Add a
  finding (suggest category `exposure`, type `public-database`, High) when a CNAME chain from an
  in-scope name passes through a managed-database hostname and ends at a non-RFC 1918 address.
  Cover RDS/Aurora, ElastiCache (`cache.amazonaws.com`), Redshift, DocumentDB, Azure
  `database.windows.net` / `*.postgres.database.azure.com`, and Cloud SQL. Patterns probably
  belong in `internal/knowledge/provider/providers.yaml` with a "database" service class. The
  analysis would go next to `analysis/findings/takeover.go`, which already walks CNAME chains.
  Done when: a fixture with that chain yields one High finding, and a chain ending in 10.x yields
  none.

- **Admin panels identified by product.** The run recorded `Server: OpenVPN-AS` with the title
  "Access server client portal" on two hosts, but nothing checked `/admin/`, which returned the
  admin portal. `internal/config/builtin/sensitive_paths.yaml` has 268 paths sent to every
  service, but no product-gated entries. Add an optional `when:` matcher (Server header, title or
  technology) so a path is only requested where it applies. Start with OpenVPN-AS `/admin/`
  (title "Access server admin portal"), Fortinet, Citrix/NetScaler, Pulse/Ivanti, GlobalProtect,
  Jenkins `/manage`, Grafana `/login` and phpLDAPadmin. Read the "first 23 entries have pinned job
  hashes" note in that file before editing; append new entries. Done when: a fake OpenVPN-AS
  service yields a Medium sensitive-paths finding for `/admin/`, and a non-matching server gets no
  request.

- **Session cookies separate from stickiness cookies.** `insecure-cookie` (`findings/posture.go:35`)
  is Low, reports only a missing Secure flag, and lumps `AWSALB` together with the app session
  cookie. The app session cookie (CodeIgniter) lacked Secure, HttpOnly and SameSite, which
  makes any XSS a session theft. Classify likely session cookies by name (`PHPSESSID`,
  `ci_session`, `JSESSIONID`, `ASP.NET_SessionId`, `laravel_session`, `*sess*`, `*auth*`, `*token*`)
  or by a high-entropy value set on a login page. Report missing HttpOnly as well as Secure. Raise
  session cookies to Medium and leave known LB and CDN cookies (`AWSALB*`, `__cf_bm`, `incap_ses*`)
  at Low or info. The web record already stores the missing flags (`kinds/webposture.go`); the
  finding currently drops HttpOnly.

- **Wildcard DNS serving a live app.** The run detected wildcards (`wildcard-excluded.txt`) but
  raised nothing. A random label under four zones resolved to a load balancer that returned 200,
  and the origin's default vhost served one real customer tenant's sign-in page to any unknown
  Host. Add a Low finding when a wildcard zone's random-label probe returns 2xx, and a Medium one
  when its title or body hash equals a named in-scope host's page (default vhost = a real site).

- **Same page under unrelated names.** 22 hostnames that didn't share a tenant label all returned
  one customer's title. Cluster by title and favicon hash (`web-services.csv` has both). Flag a
  cluster when its names don't share a label, and show clusters in `nyx view`.

- **Possibly dangling A records and broken origins.** One name had an A record to a GCP address
  with no open ports and no HTTP response. Another returned Cloudflare 521 on every request. The
  existing takeover checks only consider CNAMEs (`dangling-alias`). Add `takeover/dangling-address`
  (Low): an in-scope A/AAAA record to a cloud-provider address (`provider.Provider` known) with no
  answering service. Add `web-posture/origin-down` (Low): a CDN 52x (Cloudflare 520–526, CloudFront
  502/504 with its error page) on every attempt.

- **Non-production hosts on a production domain.** Hostnames with qa, uat, test, dev, beta,
  staging or pentest labels were public, and one ran in development mode. Tag an environment
  (prod/non-prod) on hostnames, as a column in `subdomains`/`web-services`. Raise a Low review item
  for non-prod hosts that answer HTTP 200 from the internet.

- **EOL rows to CVEs, then group.** 220 `eol-software` rows were one library (jQuery UI) at two
  versions. Only 1.12.1 has known CVEs (CVE-2021-41182/3/4). Use `internal/lookup/cve` (or the
  bundled EOL data) to attach CVE IDs to a product/version, and rank versions with CVEs above plain
  EOL. See also "Grouping" below.

- **SPF at the limit and malformed CIDRs.** `spf-lookups` fires only above 10
  (`procedures/risk/email.go`); a record at exactly 10 broke nothing yet, but the next include
  change by any sender will. Add `spf-lookups-at-limit` (Low) at 9–10. Also flag `ip4:`/`ip6:`
  mechanisms whose address has host bits set for the prefix (e.g. `.227/27`): they're usually a
  typo, and they authorise the whole block.

- **CAA and DNSSEC.** Not checked. Add `dns/caa-missing` (Low) and `dns/dnssec-unsigned` (info or
  Low) for input roots. Both need only DNS queries (DS from the parent; CAA at the apex).

- **One certificate across unrelated systems.** A single wildcard cert was served by ALBs and by
  two VPN appliances, so one appliance compromise exposes every host. `web-services.csv` has
  `tls_subject` and `server`. Flag a wildcard subject served by more than N distinct server
  products, and list them.

- **Secrets in code-mention snippets.** A public repo snippet next to an in-scope hostname contained
  `*_DB_PASS=<value>`. `code-mentions.csv` stores the snippet but nothing scans it. Run a small
  secret-pattern set (`PASS(WORD)?=`, `SECRET`, `TOKEN`, AWS key IDs, private-key headers) over
  snippets. Raise Medium, and redact the value in output.

## Triage and workflow

- **Grouping.** `nyx recon findings` printed 557 rows (48 KB). Add `--group` (or make it the
  default human view): one row per category, type and distinguishing value (product@version,
  cookie name, title), with a count of affected assets and a few examples. Merge http and https
  rows for the same host. Keep the ungrouped form for `--json`.

- **Filter by type.** `findings` has `--min-severity`, `--asset` and `--contactable` only. Add
  `--type`/`--category` and `--exclude-type`/`--exclude-category`.

- **Acknowledge findings.** The reviewer had to filter 290 `origin-exposure` rows by hand because
  that fix was already in progress. Notes exist (`nyx recon notes`). Add an acknowledged state
  (e.g. a `status: accepted|in-progress|false-positive` line in the note, or `nyx recon notes ack
  --type origin-exposure --reason ...`) that `findings` and `nyx view` hide by default, with a flag
  to show them. It must survive re-runs, like notes do.

- **Clear run-to-run changes.** The reviewer diffed a month-old copy of the output by hand.
  `changes.csv` exists (`recon/run/changes.go`), but this engagement had none, probably because the
  earlier output lived in another directory. Add `nyx recon changes -e E [--since <run|date>]` that
  reads the store. It should list new, gone and returned hosts, ports, certificates and findings,
  and fall back to a clear message when there's no baseline. Check "Changes without a baseline" in
  Code review follow-ups first.

- **Say which files belong to which run.** While a re-run was in progress, `list` said "started
  2026-12-15" but every CSV was from the previous run, a week earlier. `findings` warns that a run
  is in progress but doesn't say the CSVs are stale. Put the run ID and date of the data in
  `findings`/`asset` headers, and add a `run` or `as_of` column (or a small `run.txt`) in the output
  directory.

- **Unambiguous cookie column.** `web-services.csv` `insecure_cookies` lists the flags a cookie
  *lacks*, as `sess(secure)(httponly)`. A reviewer (and an agent) read that as the flags it
  *has*. Rename it to `cookie_missing_flags`, or use `sess:-secure,-httponly`. Update
  `output/schema` and docs together (see CLAUDE.md on CSV columns).

- **Wildcard matches in the CSVs.** Only `nyx recon scope` said that names such as
  `ldapadmin.<root>` matched a wildcard and weren't real records. In `resolutions.csv` and
  `subdomains.txt` they look like real hosts, which invites false leads. Add an `is_wildcard_match`
  column (or a source value of `wildcard`).

- **Keep raw security headers.** To check the cookie finding, the reviewer had to re-request the
  page. Store the final response's `Set-Cookie`, `Server`, `Location`, `Strict-Transport-Security`,
  `Content-Security-Policy` and `X-Frame-Options` on the web record, viewable in `nyx recon asset`.
  Then most web-posture findings can be checked offline.

- **Re-check one finding.** Add `nyx recon verify -e E <finding value>`, which re-runs just the job
  behind one finding within the recorded contact verdict, and reports whether it still holds. This
  is useful when rechecking whether a fix landed.

- **Ownership from CNAME chains.** Port checks were refused on the database's public address
  ("shared-infrastructure / owner unknown"). But an in-scope name CNAMEd through a
  customer-specific RDS, ELB or Global Accelerator hostname is strong evidence the address is
  dedicated to the target. Treat the end of such a chain as dedicated for port checks (single
  ports, e.g. the database port). Record why in the contact verdict. This relates to "Dedicated
  cloud addresses" below.

- **Stale Shodan-only records.** Two NS records from Shodan history were listed as `current=true`
  in `resolutions.csv`, while whois and the parent zone showed only the live NS. Records seen only
  by Shodan, and not confirmed by a live resolve, should be marked historical.

- **tcp/53 open everywhere.** `open-ports.csv` showed tcp/53 open on every AWS address, including a
  third-party mail provider's. This was almost certainly a local transparent DNS proxy. Detect
  this by connecting to tcp/53 on a known-closed control address (e.g. TEST-NET) at run start. If
  it "opens", drop 53 from the sweep and warn.

- **Internal context.** The most serious issue came from the client's own security-group export,
  joined with what recon saw (public IP + port open to many sources). Consider `nyx recon import
  --aws-sg <file>` (and AWS Config / `describe-network-interfaces` output) to attach SG rules to
  recorded addresses. Then raise findings for `0.0.0.0/0` (or many public CIDRs) on database and
  admin ports at addresses recon saw. This needs a spec: it is internal data, not public contact.

- **Write a finding as a report.** Add `nyx recon findings --format record` to print a finding in
  the record-finding Markdown skeleton (front matter: VulnType, Severity, CWE, Location, Found;
  then Problem, Reproduction, Evidence). Fill in the evidence nyx holds.


# Refactoring opportunities

Each item is one piece of work. Several output-side items (the showing rule, the "excluded"
counting rule, source names) may change what users see, so check before treating
them as pure refactors.


# Code review follow-ups

Findings from the December 2026 review of `internal/` that need a decision before a fix. Line
numbers are from the review and may have moved.

## Job keys

Each of these changes stored keys, so a resumed engagement redoes the work or orphans old keys.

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
- **Plurals.** Procedure log lines say "(1 jobs, 0 failed)" (`console/console.go:244`, and similar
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

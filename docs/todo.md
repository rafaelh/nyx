# Features to add

- Standalone domain enumeration as `domain`. Find and print subdomains and other obtainable records,
  print DMARC with any issues.

- Add the capability to define an internal scope of assets, IPs, domains, etc to identify automatically.
  If a domain has been reconned recently, should it resolve from those files?

- Add a lookup of known bulletproof hosting providers - https://github.com/crimsonvector/BPH_Research and compare with the following free threat feeds:

  - ThreatFox, a project between abuse.ch and SpamHaus, provides threat reports for ASNs. See ThreatFox. To search for an ASN, enter the ASN number in the URL: https://threatfox.abuse.ch/asn/[ASN #].

# Documentation gaps

- **`docs/console-and-json.md` doesn't exist.** `README.md`, `docs/release-preparation.md` and
  `CLAUDE.md` link to it for the log, the summary, terminal layout and the `--json` envelope. So no page documents the envelope's keys, including the
  ones renamed after procedures and jobs (`failed_jobs`, `meta.jobs_completed`,
  `meta.jobs_cancelled` and the `procedure` key of its rows). The links to its
  `#terminal-layout` and `#the---json-envelope` anchors go nowhere either.

# Refactoring opportunities

Each item is one piece of work. Several output-side items (the showing rule, the "excluded"
counting rule, source names, the provider rule) may change what users see, so check before treating
them as pure refactors.

## Suspected bugs

Confirm each with `/code-review` before fixing.

- **Doc tests read removed pages.** Twenty doc tests in `internal/cli` (among them
  `TestSetup_DocsDescribeTheCommand`, `TestThreatDocs_SetupPage` and the `TestDNSDocs_*`,
  `TestRelayDocs_*` and `*_DocsSayWhatItDoes` tests) read `docs/configuration.md` and
  `docs/commands.md`, which commit e036289 removed, so they fail on every run. `README.md` and
  `nyx setup`'s no-terminal hint still point at those pages too.
- **A gh timeout under load.** `TestChildProcesses/GHTokenCrashInJobTx` can fail in a full
  `make test` when the fake gh does not answer within the 15 s token timeout; it passes alone
  (0/10 with `-race`, before and after nyx view was added).
- **Emoji with U+FE0F are measured as one cell.** `layout.Measure` counts an emoji written with a
  variation selector (such as `❤️`) as one cell, while many terminals draw two, so such a cell can
  misalign a `nyx view` table row and a console table.

## Design changes

- **`nyx view` re-decides a sort's kind on every filter key.** `results.Arrange` calls `KindOf`
  over every row of each sorted file each time it arranges, so typing a filter re-parses every cell
  of every sorted column (a regex, two `time.Parse` and a `netip.ParseAddr` per cell). Caching the
  kind per section and column in `tabView` (cleared on a re-read) would remove it; it matters only
  for very large files, which is why the design chose not to cache.
- **Inexact readings of hostnames in text** (`dnsname.HostnamesIn`) that remain, each a guess the
  text alone cannot settle: a Windows path with no drive, doubled backslash or broken escape
  before the name still reads a script escape (`\new.example.com` gives `ew.example.com`), and a
  double-escaped control escape at the start of a word reads as a UNC path (`"\\napi.example.com"`
  gives `napi.example.com`); a reference without its semicolon to a character of U+0100 or beyond
  that touches a name is read short (`&#20013api.example.com`); a name in a script other than
  Latin, Greek or Cyrillic is not read, as those letters separate names in text; and a banner piece
  that comes more than `egress.Options.BannerGap` after the last is not read, so a name it would
  have completed is taken as it stands.
- **`crawl` records `url` rows for hosts the text cap left out.** The cap on names taken from a web
  service's text keeps such a host out of `hostname`, but the crawl's URL list still has its links.
- **Banner names under a root added later need `--redo ports`,** which connects to every port
  again. The banner is stored in `open_port`, so an analysis could read it without contact; it
  would have to write `hostname`, which other analyses read, and the four web procedures have the
  same `--redo` limit.

- **Scope build.** Separate the egress Policy from the scope build, and derive `scopeKinds` from a
  table.

- **Egress HTTP.** Give each request kind its own case in `targetHTTP.do`, place API keys once per
  source instead of at every call site, and export `ErrHTTPTimeout`.

- **Crawler script allowlist.** Reconcile the script allowlist with the crawler's anchor
  workaround.

- **Cloud storage in one place.** Bucket URLs are worked out in both `cloudstorage` and the storage
  procedure, and the storage procedure reads CNAMEs the inventory already indexes (needs a new seam in
  `inventory`).

- **Shared redaction.** One redaction walker shared by `config` and `cli/export`, possibly
  reflection-based.

- **Consolidate `dnsname`.** Rename `input.NormaliseHost` to `dnsname.Normalise` (about 30 files),
  and move the SRV/MX writer next to its parser.

- **Provider "fronts a site" rule.** Give the provider data its own rule.

- **Numeric port order.** Sort httpprobe's `openPorts` with `AddrPort.Compare`. Changes the order users see
  from text to numeric.

- **Stop `learned-names` enumeration at the cap.** Its `Jobs` yields the whole backlog every pass
  and lets the runner defer what is over `learned_names.max_names`, so on a very large engagement
  (thousands of labels times hundreds of zones) a pass yields millions of jobs and fills
  `procedureRun.all`. Stopping enumeration once the budget is spent needs a runner change: a way
  for `Jobs` to learn the remaining budget, or for the runner to stop pulling jobs while still
  counting the deferred cost the summary reports. The same change would let the cap's rank order
  hold across the passes of a run; today it holds within each pass only.



# Too big for a clean-up pass (redesigns):

- In the runner and store: caching completed jobs, writing only changed analysis rows, re-reading only changed keys, and not encoding each observation twice.
- A Describer interface to generate procedure help from the procedures.
- Splitting recon/report into a shared console package.
- Applying the "confirmed port supersedes reported port" rule in one place.
- One Listed rule shared by the output files and changes.csv.
- Moving storage attribution out of findings.
- Normalising addresses in one layer.


- Procedures: move each procedure's description and key requirement from the cli map onto the procedures themselves; trim run.View's one-caller methods.
- Sources: use one quota error instead of two; one table of where each source's key goes; a per-source description for the threat-data lists.
- Scope and gh token: store scope settings generically; replace the gh token-origin plumbing.
Config: describe each integer setting in one table instead of seven places.
- Shared helpers: shared plain-text wrapping for nyx cve and nyx ip; one section list for both CVE renderers.
- Startup and per-pass cost: caching the completed jobs per procedure, loading the built-in lists lazily for commands that don't use them, and memoising where each hostname is placed.

## Architecture

- **nyx view's column knowledge is copied from the writer.** Which output columns are `;`- or
  `,`-joined lists (`results.listTable`), which hold hosts, addresses, dates or yes/no (the viewer's
  colour tables) and the inverse of `csvSafe` (`results.cleanCell`) are restated in
  `internal/viewer` instead of declared beside the writer in `internal/recon/output`; the tests
  catch a removed column but not a new list or host column. Declare each column's separator and
  kind with the column (in a leaf package both can import) and derive the viewer's tables. Also:
  move the "dim a row whose `current` is false, except in changes.csv" rule from
  `internal/viewer/frame.go` into `results` (frozen model tests build sections by hand, so change
  them together), and share the `.nyx/state.db` path with `internal/recon/engagement`.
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

internal/cli has about 4.2k lines of code and about 40k lines of tests across 93 files. That's intentional (behaviour tests drive cli.Execute), but it means one package does most of the test work and Go can't split it across packages in parallel. If make test gets slow, the option is to move the harness into an exported internal/clitest and split the tests by command (ip, cve, setup, recon). It's not worth doing until the time hurts.


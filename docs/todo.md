# Features to add

- Standalone domain enumeration as `domain`. Find and print subdomains and other obtainable records,
  print DMARC with any issues.

- Add the capability to define an internal scope of assets, IPs, domains, etc to identify automatically.
  If a domain has been reconned recently, should it resolve from those files?

- Add a lookup of known bulletproof hosting providers - https://github.com/crimsonvector/BPH_Research and compare with the following free threat feeds:

  - ThreatFox, a project between abuse.ch and SpamHaus, provides threat reports for ASNs. See ThreatFox. To search for an ASN, enter the ASN number in the URL: https://threatfox.abuse.ch/asn/[ASN #].


# Refactoring opportunities

Each item is one piece of work. Several output-side items (the showing rule, the "excluded"
counting rule, source names, the provider rule) may change what users see, so check before treating
them as pure refactors.

## Suspected bugs

Confirm each with `/code-review` before fixing.

- **The viewer groups an undone change as no longer current.** `results.groupRows` finds the old
  rows with `ColumnIndex(sec.Header, "current")`, while `results.CurrentColumn` says changes.csv's
  rows cannot be old (its `current` says whether a change still holds). A changes.csv row with an
  empty `change` and `current` false lands in "(no longer current)". One `Section` field for the
  current column, set by `Prepare`, would give one answer; renaming changes.csv's column in
  `output` would remove the file-name check.



## Design changes

- **Web text under a root added later needs `--redo`** of `httpprobe`, `crawl`, `jsparse` or
  `origincheck`, which requests every page again. Banners no longer have this limit (the
  `banner-names` procedure reads the stored `open_port` banners); the web procedures would need
  the response text stored to do the same.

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

- **One output-file schema for the writer and the viewer.** The viewer re-declares, by file name,
  what `internal/recon/output` defines: the tabs and their files (`results.tabTable`), the grouping
  column (`groupTable`), the list columns and separators (`listTable`), what each column holds
  (`viewer/colour.go`'s `columnSpecs`/`fileSpecs`), and the formula quote (`cleanCell` undoes
  `csvSafe`). Tests keep further copies and cross-check them against `output.Default()`. A leaf
  package (say `internal/recon/output/schema`, with no store or sqlite import) would hold, per
  file, its name, format and tab, and per column its type (host, address, url, date, number,
  level, yes/no, status, typed by another column) and list separator, and the group-by column.
  `output` would build its files and join lists from it; `results`, the colours, `KindOf`'s level
  rule and the severity group order would read it. Name sniffing would stay only for files the
  schema does not know (Other, older runs). This also gives one column-type rule where sort,
  grouping and colour each decide today (`confidence` is a level in every file for sorting but
  only in candidates.csv for colour).
- **Viewer modes as one state.** The viewer's modes are `inViewer`, `keyList`, `list != nil` and
  `field != nil`, and `onKey`, `bodyLines`, `footerLines`, `scrollBody`, `clickBody`, `onMouse`
  and `View` each re-derive their precedence (`bodyLines` checks the key list before the sort
  list; `onKey` the reverse). Clicks reuse key handlers through made-up key names
  (`m.viewerKey("enter")`), and each key is written three times: in the handler, the footer hint
  and the key list. A `mode()` (or a small interface per mode with key, wheel, click, body and
  hints) and one table per mode of {keys, hint, help text, action} would drive dispatch, the footer
  and the key list.
- **Shared screen helpers for setup and the viewer.** Both models right-align a trailing span by
  hand (the viewer's read stamp and "+N columns" label, setup's position; `screen.Rule` does it
  internally), pad a styled span to a width (setup's `padded`, the viewer's key list), cycle tabs
  with the same arithmetic, and define their own `bodyTop`, `chromeLines` and too-small message
  apart from their minimum size. `screen` could own `RightAlign`, `Padded`, `CycleTab`, the frame
  constants and a `TooSmallFor(minW, minH, width)`. The viewer's `cut` could become `screen.Cut`.
  The two sets of guards differ (`pad` clamps; setup skips a non-positive gap), so check frames at
  the edges.
- **Shared test helpers for the two Bubble Tea models.** The key-name table (`kp`) and
  `mustHave`/`mustNotHave` are near-identical in `internal/setup` and `internal/viewer` tests (a
  `screen/screentest` package). The viewer and results tests each build sections the same way
  (`csvFile`/`txtFile` against `csvSec`/`txtSec`), which a `results/resultstest` package or an
  exported `results.NewCell` would share.
- **Viewer colour tests as an oracle.** `colour_test.go` re-implements the colour rules (its column
  lists, `typeRole`, `contentRole`, `wantRole`) to check the drawn frame, and the copy has already
  drifted (its `typeRole` lacks A-historical, AAAA-historical and address). Checking each drawn
  cell against `styleOf(file, col, header).role(value, row)` would keep the render check without
  the second copy; `roleColumns` would then be checked only against `output.Default()`.
- **Viewer re-reads.** `results.Read` parses every file one after another, and `r` parses every
  file again even when none has changed. A small worker pool (in order, checking ctx per file)
  would shorten the read; keeping each parsed section, with its sort orders, for files whose size
  and mtime are unchanged would need `Read` to keep state. A re-read also lays out every tab
  visited at once (`carry`); carrying the selection and applying it when a tab is first shown
  would leave the others alone.
- **One severity rank.** `results.severityRank`, `config.SensitivePath.SeverityRank` and the
  findings' `rank` each order high, medium and low; a leaf helper in `internal/knowledge` could
  serve all three, and the viewer's `levelRole`.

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


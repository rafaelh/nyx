# Features to add

- Standalone domain enumeration as `domain`. Find and print subdomains and other obtainable records,
  print DMARC with any issues.

- Add the capability to define an internal scope of assets, IPs, domains, etc to identify automatically.
  If a domain has been reconned recently, should it resolve from those files?

- Add a lookup of known bulletproof hosting providers - https://github.com/crimsonvector/BPH_Research and compare with the following free threat feeds:

  - ThreatFox, a project between abuse.ch and SpamHaus, provides threat reports for ASNs. See ThreatFox. To search for an ASN, enter the ASN number in the URL: https://threatfox.abuse.ch/asn/[ASN #].


# Refactoring opportunities

Each item is one piece of work. Several output-side items (the showing rule, the "excluded"
counting rule, source names) may change what users see, so check before treating
them as pure refactors.

## Suspected bugs

Confirm each with `/code-review` before fixing.

### Propagate metadata read errors when rebuilding an engagement

`store.Reader.Meta` currently returns `("", false)` for both a missing key and a failed SQL
query. A run or export rebuilding scope can therefore apply a default after a database failure
and classify records differently from the saved engagement. Address this before the refactors.

- Change `Reader.Meta`, `Store.Meta` and `run.ScopeSource.Meta` to return
  `(value string, found bool, err error)`. A successful query with zero rows means the key is
  absent. Propagate query and scan errors through both the live `runnerSource` and the export
  `snapshotSource`. In `candidateLookups`, return read errors from either metadata lookup.
- Update `engagement.NetblockApproved` and its runner caller to propagate the same errors.
  Older engagements can legitimately lack these keys. Keep their existing scope defaults and
  the zero approval count for a missing key.
- Extend [the store tests](../internal/recon/store/store_test.go) to distinguish a present key,
  an absent key and a failed read, for example after closing a test store. In
  [the scope builder tests](../internal/recon/run/scopebuild_test.go), have the source fail each
  metadata lookup in turn and assert that `BuildScope` returns the cause. Exercise an export of
  an older engagement to check the missing-key path through the read-only adapter.

## Design changes

### Let findings and technologies contribute viewer row details

Adding technologies required edits to the reload handler, tab state, line generation and the
signature of [`detailLines`](../internal/viewer/detail.go). Both findings and technologies
already know how to look up related records. Give the viewer one way to ask for the extra items
under a row so the next relation only needs its lookup, registration and tests.

- In `internal/viewer`, use a private function type for a row-detail contributor. Give it the
  section, row and group context it needs. Have it return labelled items with text and optional
  style roles. A finding needs a severity-styled heading and a detail paragraph under one label.
- Assemble the contributors in [the viewer reload handler](../internal/viewer/viewer.go) using
  indexes built once per successful read. Register findings first and technologies second.
  Reuse `rowFindings` for group/row deduplication and `Technologies.About` for host and port
  matching. Keep the findings index available to the group and host badges.
- Let the existing renderer wrap and indent each item and assign its column and subline for
  selection. Test a row with both kinds of detail at a narrow width, then resize and reread.
  Check ordering, selection, severity styling and refreshed items. Existing code-column
  highlighting and finding badges have their own rendering tests.

### Bind CSV values to column names when a writer next changes

The shared schema defines headers, but writers such as
[`codeMentionRows`](../internal/recon/output/codementions.go) supply values positionally.
Swapping two columns in the schema can put valid values under the wrong headings even when
every row has the correct length.

- Start with one CSV writer. Add a small concrete helper in `internal/recon/output` that binds
  values by schema column name and produces `Row.Cells` in the order of `schema.File.Columns`.
  Catch unknown names, allow intentionally empty values, and leave the three run columns to
  `writeCSV`. Continue using the schema's separators for list values.
- Test the written CSV with distinct values for neighbouring fields. Reorder those columns in
  a test schema and assert that each header still names the right value. Cover an unknown name
  and an older record with an empty optional field. For the production schema, compare the
  header and row with existing output. Migrate other writers as their columns change.

### Give output publication state one owner inside the runner

[`Runner.render`](../internal/recon/run/runner.go) coordinates flushing and derivation, compares
the snapshot with the starting baseline, writes files and saves the rows shown. A change to
publication or retry behaviour currently requires reasoning about the same type that schedules
work. A private concrete type in `internal/recon/run` can own the output lifecycle.

- Move the starting baseline, latest changes, writer, render signature and cached snapshot
  together. Reuse the comparison and passive carry-forward logic in
  [changes.go](../internal/recon/run/changes.go). Let `Runner` decide when to flush, derive
  and obtain a snapshot. Keep the cache check ahead of snapshot construction so an unchanged
  pass can still reuse its result.
- Preserve the distinction between the **starting baseline**, against which every render in
  this run compares, and the **saved baseline**, which the next run reads. Write the files
  before saving shown rows. Update the successful-render cache only after both steps succeed.
  This ordering lets a retry repeat a change report after a failure without losing the change.
- Check first runs, reconstruction for older engagements, passive carry-forward and the
  summary's change counts with [the change-report tests](../internal/cli/integration/recon/changes_test.go).
  Exercise the [mid-render crash fixture](../internal/cli/integration/process/crash_test.go).
  Verify that a failed publication can be retried with the same inputs and that a second
  successful render with unchanged inputs reuses the snapshot.

### Keep procedure and storage interfaces narrow

[`run.Procedure`](../internal/recon/run/procedure.go) already supplies `Describe()` to help
and setup. Use the existing description for shared metadata. For behaviour used by a subset of
procedures, follow the existing optional capability interfaces. Adding a required method makes
every procedure and test double implement it.

Keep SQLite transactions, snapshot retries and write ordering in the concrete
[store](../internal/recon/store/store.go). When a consumer genuinely has two ways of obtaining
data, define the smallest interface it uses. `ScopeSource` already serves the live run and the
transactional export, and [`report.Emitter`](../internal/recon/report/report.go) lets redaction,
filtering and delivery compose through one method. These are the patterns to reuse.

# Too big for a clean-up pass (redesigns):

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


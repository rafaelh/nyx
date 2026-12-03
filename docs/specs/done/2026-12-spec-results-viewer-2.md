# Spec 2 of 3: Results Viewer: fold large results into groups

## Goal

A person reading a large result in `nyx view` can see its shape at a glance (how many findings of
each severity, records per host, ports per address) and move between files and groups without paging
through every row.

It depends on spec 1 (`2026-12-spec-results-viewer-1.md`).

## Behaviours

- **B1.** In these files, rows that share a value in the grouping column are shown together under a
  group heading with that value and the group's row count:
  - `risk-*.csv` and `storage-unattributed.csv`: `severity`
  - `resolutions.csv`: `name`
  - `open-ports.csv`: `ip`
  - `urls.csv` and `web-services.csv`: `host`
  - `third-parties.csv`: `root`
  - `code-mentions.csv`: `repository`
  - `scope.csv`: `type`
  - `changes.csv`: `change`

  No other file is grouped, including every file in the Other tab. In `urls.csv` and
  `web-services.csv`, a row whose `host` is empty is grouped under the host of its `url`. Rows whose
  grouping value is still empty are grouped as B2 says. (amended by D1)
- **B2.** Severity groups are in the order high, medium, low, then any other value. Other groups are
  in the order their values first appear in the file. Rows with an empty grouping value come after
  them: those that are current under the heading `(none)`, then those that are no longer current
  under the heading `(no longer current)`, last. (amended by D1)
- **B3.** A file whose header line lacks its grouping column is shown ungrouped.
- **B4.** In a grouped file the header row is drawn once, above the first group, the columns are
  aligned across all groups, and the grouping column is not drawn in the rows (it is still in row
  detail).
- **B5.** enter on a group heading folds the group to its heading alone, and enter again unfolds it.
  Groups are unfolded when the viewer opens. A group heading carries the same fold marker as a
  section heading. Folding a section hides its groups, and unfolding it shows them as they were.
- **B6.** `z` folds every section of the current tab. `g` folds every group of the current tab, or
  unfolds every group when all are already folded, leaving sections as they are. `Z` unfolds every
  section and group of the current tab. None of the three changes row details.
- **B7.** `]` moves the selection to the next section or group heading and `[` to the previous one;
  at the last or first heading the selection stays.
- **B8.** Group headings are distinct from section headings and from data, and a severity group's
  heading is in that severity's colour.
- **B9.** The `?` key list, the footer when a heading is selected, and the `## Viewing the results`
  section of `docs/output.md` include grouping and these keys.

## Out of scope

- Choosing the grouping column in the viewer, and groups within groups.
- Opening large sections folded: the heading keys make the next file reachable instead.

# Design

## External facts

- **What `nyx recon` writes in the grouping columns.** *Confirmed by reading the code*
  (`internal/recon/output`, `internal/recon/analysis/findings`):
  - Every grouping column named in B1 exists under that name in its file's header.
  - A row that is no longer current has lost its value in `severity` (every `risk-*.csv`), `host`
    (`urls.csv`, `web-services.csv`) and `repository` (`code-mentions.csv`). The value is kept in
    `resolutions.csv name`, `open-ports.csv ip`, `third-parties.csv root`, `scope.csv type` and
    `changes.csv change`.
  - Old `urls.csv` and `web-services.csv` rows keep their URL, from which the host can be recovered.
    Old `code-mentions.csv` rows keep only a URL, and are not recovered (D1).
  - `severity` is only `high`, `medium`, `low` or empty. A current `storage-unattributed.csv` row for
    a private bucket has an empty `severity`.
  - `scope.csv type` is one of `root`, `org`, `asn`, `cidr`, `netblock` and `hostname`.
    `changes.csv change` is one of `new`, `returned` and `gone`, and only `gone` rows are not
    current.
- **Bubble Tea v2 key names for the new keys.** A typed `Z` decodes to `Key{Code: 'z', Mod: Shift,
  Text: "Z"}`, and `KeyPressMsg.String()` returns the text, so the viewer sees `"Z"`. `[`, `]`, `z`
  and `g` give `"["`, `"]"`, `"z"` and `"g"`. *From source*: ultraviolet
  `v0.0.0-20261125122737-8ed499892fb4`, `decoder.go:1094-1110` (an upper-case ASCII letter becomes
  lower case plus shift, with the original as `Text`) and `key.go:391` (`String` returns `Text` when
  it is set). With Caps Lock on, `z` arrives as `Z`.
- **Go's `url.Parse` decodes non-ASCII percent escapes in a host.** `https://%E2%80%AEevil.example/`
  gives `Hostname()` `"‮evil.example"` (a bidi override), while `%1b` in a host is a parse
  error. *Confirmed live* with Go's `net/url` on 2026-12-03. `weburl.HostOfURL` lower-cases the
  result. A recovered host therefore needs the same sanitising as a cell (D1).

## Decisions

- **D1. Old rows and recovered hosts (user).**
  - In `urls.csv` and `web-services.csv`, a row whose `host` cell is empty takes the host of its
    `url` cell (`weburl.HostOfURL`). The recovered host is used only when `sanitize.Line` leaves it
    unchanged and it is a hostname (`dnsname.IsHostname`) or an address (`netip.ParseAddr`).
    Otherwise it counts as empty. This way a spoofed host such as `‮evil.example` can never join the
    real `evil.example` group.
  - A row whose grouping value is still empty goes in `(no longer current)` when its `current` cell
    is `false`, and in `(none)` otherwise. `(none)` comes before `(no longer current)`, and both come
    after every valued group.
  - Old `code-mentions.csv` rows are not recovered, so all of them land in `(no longer current)`.
    The docs say so.
  - The detail of an old row still leaves out its empty `host`: the detail shows the file's cells.
    This is a known limitation of B4's "it is still in row detail".
  - B1 and B2 are amended.
- **D2. Grouping is done in `results`, as data that never changes.**
  - **Group table.** `results` owns the group table (file → grouping column, plus the `risk-*.csv`
    rule), beside `listTable` in `table.go`. It also owns `SeverityRank` (high, medium, low, then
    anything else), which spec 3's sort will reuse.
  - **Types.** `Section` gains:
    - `Grouped bool`;
    - `GroupBy int`, the index of the grouping column in `Header`, which means something only when
      `Grouped` is true. The zero value of `Section` is therefore ungrouped, with no `-1` sentinel;
    - `Groups []Group`.

    A `Group` is `{Kind GroupKind; Value Cell; Rows []int}`. `GroupKind` is one of `GroupWhole` (an
    ungrouped file's rows, with no heading), `GroupValue`, `GroupNone` and `GroupOld`. `Rows`
    indexes into `Section.Rows`, in file order.
  - **One headingless group when ungrouped.** Every CSV section with no problem has groups. An
    ungrouped one (not in the table, its header lacks the column (B3), or in the Other tab) has a
    single `GroupWhole` group that holds every row. `flatten`, and later spec 3's filter and sort,
    then have a single code path.
  - **The pure function.** `results.GroupRows(Section) Section` fills these fields. `Read` calls it
    after parsing, and the viewer's test helper `csvFile` (`internal/viewer/helpers_test.go`) calls
    it too, so test fixtures are grouped exactly as `Read` groups them. A TXT file, a problem
    section and a 0-byte CSV get no groups.
  - **Immutability.** `Section.Rows` and `Group.Rows` are never reordered. Spec 3 keeps any sort as
    a per-section permutation in the viewer.
  - **A test ties the table to the writer.** A test checks the group table against
    `output.Default()`'s columns, as `TestListSeparator_TablesMatchTheOutputFiles` does.
- **D3. Lines, identity and fold state.**
  - **Group headings are lines.** A new selectable `kindGroup` line exists. `ref` gains `group int32`.
    `flatten` goes through each section's groups and adds a heading line only for a group that is
    not `GroupWhole`.
  - **Identity.** `ident` gains `group`, which is set for a group heading and for the rows and detail
    lines of a section's groups. A heading's or group heading's `row` is `-1`.
  - **Fallback.** `locate` falls back in this order: the exact line, the same detail column, the
    row, the row's group heading, then the section heading. The row fallback is used only when the
    identity is a row, a TXT line or a detail line, so that a hidden group heading never falls onto
    another group's row 0.
  - **Fold state is keyed by name, not by index.** Section folds are keyed by the section's file name
    (this changes spec 1's `map[int]bool`). Group folds are keyed by (file, `GroupKind`, value), so
    spec 3's `r` can keep folds while groups and sections come and go. The kind is part of the key
    because a value could literally be `(none)`. Group folds are separate from section folds, so
    unfolding a section shows its groups as they were. Two Other-tab files whose names sanitise alike
    already share a heading (a known limitation of spec 1), and now they also share a fold.
  - **The position indicator.** `n/N` counts group headings, because they are selectable.
- **D4. Layout (user).**
  - **Group heading.** It starts at column 4: the marker, a space, the value, two spaces and the
    count, for example `▾ high  2 rows` (`1 row` singular). It is cut to the width.
  - **Grouped sections.** The header row and the rows start at column 6, and detail lines at
    column 8. The table width is W = width − 6, so the cap is ⌊W/3⌋. An ungrouped section is drawn
    as in spec 1: rows at column 4 and details at column 6. `secLayout` carries its indent, and
    `detailLines` takes the detail column.
  - **The grouping column.** It is left out of the drawn columns, like `current`, and is not counted
    in `+N columns`. It stays in the detail.
  - **Spacing.** There is no blank line between groups.
- **D5. Group heading style (user, revised after review).**
  - **The marker and value.** They are one span in the grouping column's own colour role, from
    `colStyle.role`, and never bold:
    - severity groups are in their severity colour;
    - `name` and `host` groups are in host blue, and `ip` groups in address pink;
    - the value of a column with no role (`root`, `repository`, `type`, `change`) and `(none)` are
      plain;
    - `(no longer current)` is faint.
  - **The count.** It is faint.
  - **Bold.** Only section headings and the column header row are bold.
  - **With no colour.** A group heading is told apart from a section heading by its indent (4
    against 2), and from a row by its marker and indent (rows are at 6).
- **D6. Keys.** They are handled in `viewerKey`. They do nothing in the chooser, while the key list is
  open (it takes the scroll keys only) and on an empty tab.
  - **`z`** folds every section of the tab.
  - **`Z`** clears the tab's section and group folds.
  - **`g`** folds every group of the tab, including those in folded sections, or unfolds them all
    when all are already folded. With no groups it does nothing.
  - **Details.** None of the three touches `open` (row details). After each one, the lines are
    flattened, the selection is located again (falling back as D3 says) and the body scrolls only as
    far as it must.
  - **`]` and `[`** select the next or previous shown section or group heading. With none, the
    selection stays. The body then scrolls so that the heading is the top line, unless that would
    leave blank lines below the last line: top = min(heading line, max(lines − room, 0)). The goal
    is to move between groups without paging, so the heading's content should be in view.
  - **`g` is kept as the spec chose**, although it is "go to top" in less and vim.
- **D7. Footer and key list.**
  - **Footer line 2 on a section or group heading:** `enter Fold` or `enter Unfold`, then
    `[/] Heading`, `z Fold files`, `g Fold groups` or `g Unfold groups` (shown only when the tab has
    groups) and `Z Unfold all`. That is 70 cells at most, so it fits 80. The footer on rows and
    detail lines is unchanged.
  - **Key list:**
    - Move gains `[/]`: `Go to the previous or next heading`.
    - Fold and details changes `enter`'s first line to `On a file or group heading: fold or unfold
      it`.
    - Fold and details adds `z` (`Fold every file of the tab`), `g` (`Fold every group, or unfold
      all when all are folded`) and `Z` (`Unfold every file and group of the tab`). (amended by
      D10)
- **D8. Docs.**
  - **The Groups bullet.** `docs/output.md` `## Viewing the results` gains a **Groups.** bullet. It
    gives:
    - each grouped file and its column, and the order of the groups;
    - `(none)` and `(no longer current)`;
    - the host taken from the URL in `urls.csv` and `web-services.csv`, and that old code mentions
      are not regrouped;
    - that the header row is drawn once and the grouping column is shown in the detail.
  - **The Keys bullet** gains enter on a group heading, `z`, `g`, `Z`, `[` and `]`.
  - **CLAUDE.md**'s `viewer/results` line says it also groups rows.
  - **No new doc test.** Commit 800e05d removed a doc test, and CLAUDE.md says documents are not
    contracts. `TestViewDocs_DescribeTheViewer` stays as it is.
- **D9. Spec 1's tests (user).** These are tests from an earlier spec, changed with the user's
  agreement.
  - **A test not about grouping keeps its subject.** The shared fixtures move to files that are not
    grouped:
    - `scopeRows` (`internal/viewer/helpers_test.go:404`) and `namedScope`
      (`internal/viewer/working_test.go:94`) write `candidates.csv` (`type,value,sources,
      evidence_count,confidence`, plus the dates) in place of `scope.csv`. Their callers' heading
      text changes to match.
    - `TestLayout_TheDatesAreHiddenFirst` uses `ips.csv` in place of `resolutions.csv`.
    - `TestContent_TableColumnsAlign` uses an ungrouped file.
  - **A test whose subject is the file is updated.** It finds the grouping value in the group
    heading, and the detail at column 8:
    - `TestColour_EveryColumnOfEveryFileTakesItsRole` (with `rowAt` and `checkHeadings`): it skips
      the grouping column in the row and header, and checks it in the group heading. `rowAt` must
      not take a group heading for the header row;
    - `TestColour_StatusByClass` (`urls.csv`);
    - `TestColour_SeverityAndConfidenceAtSixteenColours` (`risk-email.csv`);
    - the detail tests over `webRow` (`web-services.csv`): `detail`, `openDetail` and `itemsAfter`
      in `fold_test.go` take the column;
    - `TestView_ChangesNothingAndContactsNothing` (`internal/cli/view_test.go`): its keys reach a
      row's detail past the group heading.
  - **What does not change.** `scope.csv` stays the fixture wherever a test's subject is the Scope
    tab's files. Only the helpers move.

- **D10. The key list fits 80 columns (user, settled after verification).** The `g` line's text
  is `Fold every group, or unfold all when all are folded` (51 cells after a 22-cell indent), in
  place of D7's 67-cell text, which was cut with `…` at 80 columns. The key list test runs at 80
  columns and checks that no line is cut.
- **D11. An old row's detail has no `host` (user, settled after verification).** Left as D1 chose:
  the detail shows the file's cells, and `docs/output.md` says that an old row's details show no
  `host`.
- **D12. Caps Lock (user, settled after verification).** Left as it is: with Caps Lock on, `z`
  arrives as `Z` and unfolds everything.

## Files

- `internal/viewer/results`:
  - `results.go`: `Section.Grouped`, `GroupBy` and `Groups`, and `Group` and `GroupKind`;
  - `table.go`: the group table and `SeverityRank`;
  - new `group.go`: `GroupRows`, the URL host recovery and the empty-value rule;
  - `read.go`: calls `GroupRows`.
  - Tests: new `group_test.go`, and `table_test.go` (the tie to `output.Default()`).
- `internal/viewer`:
  - `lines.go`: `kindGroup`, the `group` field in `ref` and `ident`, fold maps keyed by name,
    `flatten` over groups, `locate`, `enter`, and the fold-all and heading-jump helpers;
  - `layout.go`: the section's indent, and the grouping column left out of the drawn columns;
  - `detail.go`: the detail column;
  - `frame.go`: the group heading line, the indents and the footer;
  - `viewer.go`: the keys;
  - `keylist.go`.
  - Tests: new `group_test.go`, `helpers_test.go` (`csvFile` calls `GroupRows`, and `scopeRows`
    moves), and the spec 1 tests in D9: `content_test.go`, `fold_test.go`, `move_test.go`,
    `keys_test.go`, `colour_test.go` and `working_test.go`. Add a `kindGroup` case to every
    exhaustive switch (`consider`, `selectionHints`, `line`).
- `internal/cli`: new `view_group_test.go`, and `view_test.go` (D9).
- `docs/output.md` and `CLAUDE.md`.

## Tests

The model tests drive `newModel` with sections from `csvFile`, which now groups. The harness test
drives `cli.Execute`. The only external dependency is the file system, which is unchanged since
spec 1. Nothing here is a batch. The viewer is read-only and holds no secret, so a crash or an
interrupt can leak nothing and leave nothing behind, and a re-run is the same as the first.

- **B1:**
  - `GroupRows` groups each file in the table by its column: a named `risk-*.csv`, an unnamed
    `risk-new.csv` (the pattern), `storage-unattributed.csv` (`severity` last), `resolutions.csv`,
    `open-ports.csv`, `urls.csv`, `web-services.csv`, `third-parties.csv`, `code-mentions.csv`,
    `scope.csv` and `changes.csv`;
  - `ips.csv` and a file in the Other tab with a `severity` column are a single `GroupWhole`;
  - an old `urls.csv` row with an empty host joins the current group of its URL's host, and so does
    a `web-services.csv` row;
  - **(mutation check)** a recovered host decoded from `%E2%80%AE`, and one that is not a hostname or
    address, count as empty, never joining the real host's group, and land in
    `(no longer current)`;
  - the group table is tied to `output.Default()`.
- **B2:**
  - severity order with values in the file order low, `other`, high, medium gives high, medium,
    low, `other`;
  - other groups are in first-appearance order;
  - `(none)` holds current empty rows and comes before `(no longer current)`, which is last;
  - a group's rows are in file order.
- **B3:** a `resolutions.csv` without `name` is ungrouped, and draws every column at column 4.
- **B4:**
  - the header row appears once, above the first group heading;
  - the columns start at the same cells in every group;
  - the grouping column's name is not in the header row and its values are not in the rows, but
    the detail shows `severity: high`;
  - rows are at column 6 and details at 8, while an ungrouped file's are at 4 and 6;
  - the grouping column does not count in `+N columns`.
- **B5:**
  - enter on a group heading folds it to its heading and enter unfolds it;
  - groups are unfolded at open;
  - the group heading has `▾` or `▸` (it differs at `None`);
  - fold a group, fold and unfold its section, and the group is still folded while the others are
    not;
  - a selection inside a group that folds falls back to the group heading, and one inside a section
    that folds falls back to the section heading.
- **B6:**
  - `z` folds every section and leaves group folds;
  - `g` folds every group, including those in a folded section (seen after `Z`), and a second `g`
    unfolds them all;
  - `g` with one group already folded folds the rest;
  - `g` in a tab with no groups does nothing;
  - `Z` unfolds sections and groups;
  - an opened detail is still open after `z` then `Z`, and after `g` twice;
  - the selection falls back as D3 says;
  - the keys do nothing in the chooser or with the key list open.
- **B7:**
  - `]` from the first heading visits every section and group heading in order and stays on the
    last;
  - `[` comes back and stays on the first;
  - from a row or a detail line, `]` and `[` go to the next and previous headings;
  - the headings of a folded section's groups are skipped;
  - after `]`, the heading is the body's top line when there is room below it.
- **B8:**
  - at `Color16` and `TrueColor`, a `high`, `medium` and `low` group heading carries its severity's
    SGR;
  - a `low` group heading's SGR differs from a section heading's, and from the header row's;
  - a group heading is not bold;
  - a host group is in host blue;
  - `(no longer current)` is faint;
  - at `None`, a grouped tab's frame has no `\x1b[…m`, and the group heading is at column 4 with its
    marker, while rows are at column 6.
- **B9:**
  - the key list names `[/]`, `z`, `g` and `Z`, and the group heading under enter;
  - footer line 2 on a section heading and on a group heading lists `[/] Heading`, `z Fold files`,
    `g Fold groups` (then `g Unfold groups` when all are folded) and `Z Unfold all`;
  - `g` is absent from that footer in a tab with no groups;
  - the footer fits 80 cells;
  - the docs are checked when the change is reviewed, not by a test (D8).
- **Harness (`internal/cli/view_group_test.go`):** one scripted session through `cli.Execute` over a
  directory with `risk-ports.csv` of high and low rows and an old row. It opens Findings and checks
  the `▾ high  N rows` and `(no longer current)` headings, then presses `]`, enter, `g`, `Z` and `z`,
  checking the frame after each.
- **D3:**
  - `locate` with a group-heading identity whose heading is hidden, while another group's row 0 is
    shown, lands on the section heading;
  - folds keyed by name survive a rebuild.

**Mutation checks** in `/spec-develop`: B1's recovered-host rule (sanitising and the
hostname-or-address check), because a URL's host is untrusted text that becomes a heading. Spec 1's
B16 checks of cells, which group values come from, are run again.

## Conventions

- CLAUDE.md:
  - Australian English;
  - every test calls `t.Parallel()` first;
  - conventional commit prefixes;
  - documents are not contracts (D8);
  - doc and code comments use the domain words of the package docs.
- Spec 1's conventions:
  - styles are applied after the width cut (`screen.Fit`);
  - the chrome is six lines;
  - everything drawn from a file is sanitised;
  - `results` does no terminal work, and `viewer` does no I/O beyond `Options.Read`.

## Handed to later specs

- **Spec 3:**
  - Folds are already keyed by file name and by (file, kind, value), so `r` can keep them.
  - `results` returns groups in file order and never reorders them. The sort is a per-section
    permutation kept in the viewer and applied within each group's rows. `SeverityRank` is in
    `results`.
  - A filter hides a group with no matching row. `flatten`'s single group path is where that goes.
  - `locate`'s row fallback is already limited to row, TXT and detail identities, so a hidden group
    heading falls back to its section heading.
  - The headings of B2 (`3 of 120`) are drawn by the one group heading function.

# Implementation

## Develop

Base commit: 66de640e097062acdb55e1d20dd401087e0449cb

`results` groups the rows (`group.go`: `GroupRows`, the URL host recovery and the empty-value
rule; `table.go`: `groupTable`, `groupColumn` and `SeverityRank`), and `Read` calls `GroupRows` on
every file it reads. In the viewer, `lines.go` adds the selectable `kindGroup` line, `group` in
`ref` and `ident`, section folds keyed by file name and group folds keyed by `groupKey` (file,
kind, value), `flatten` over the groups (with `addRows` for a group's rows and details), the
five-step `locate` fallback, and the fold-all and heading-jump helpers (`foldSections`,
`foldGroups`, `unfoldAll`, `heading`, `toHeading`). `layout.go` gives each section an indent (4,
or 6 when grouped), leaves the grouping column out of the drawn columns, and adds `detailAt`, which
`detailLines` now takes. `frame.go` draws the group heading (`groupHeading`) and the footer's
heading keys, `viewer.go` handles `z`, `g`, `Z`, `]` and `[`, and `keylist.go` lists them.
`docs/output.md` gains the **Groups.** bullet and the new keys, and CLAUDE.md's `viewer/results`
lines say it groups rows.

Tests were written first by four test writers, then frozen:

- `internal/viewer/results`: `group_test.go` (B1, B2, B3 and D2: every grouped file, the
  pattern, the URL host recovery and its refusals, the order, `(none)` and `(no longer current)`,
  file order, the empty and TXT sections, `Read`) and `table_test.go` (the tie to
  `output.Default()`, through `GroupRows` on every CSV file it writes, and `SeverityRank`).
- `internal/viewer`: `group_test.go` (B3–B9 and D3–D7 through the model), and the earlier spec's
  tests changed as D9 lists: `helpers_test.go` (`csvFile` calls `GroupRows`; `scopeRows` writes
  `candidates.csv`), `working_test.go`, `content_test.go`, `fold_test.go`, `move_test.go`,
  `keys_test.go`, `colour_test.go`, `chooser_test.go` and `frame_test.go`.
- `internal/cli`: `view_group_test.go` (one scripted session over `risk-ports.csv`, read through
  a small terminal emulator in the test, since the renderer writes only the cells that change) and
  `view_test.go` (`TestView_ChangesNothingAndContactsNothing` presses one more `down` to get past
  `scope.csv`'s group heading).

Frozen test files: `internal/cli/view_group_test.go`, `internal/cli/view_test.go`,
`internal/viewer/{chooser,colour,content,fold,frame,group,helpers,keys,move,working}_test.go`,
`internal/viewer/results/{group,table}_test.go`. Only added tests differ from the frozen copies:
`TestGroupRows_OtherSeveritiesAreInFirstAppearanceOrder` (several unknown severities keep their
first-appearance order) in `results/group_test.go`. New, not frozen: `internal/viewer/foldkey_test.go`
(folds follow the file and group, not the index, when the sections change order; the frozen
resize test passes with index-keyed folds too).

Deviations from the plan:

- D9 named the tests to change; three more changed to keep their subject. Three Scope-tab tests
  that already had a `candidates.csv` beside `scopeRows` now use `excluded.csv` (and an empty
  `notes.csv`) as the second file, and `TestMove_PositionIndicator` expects `2/18` with a detail
  open, as a `candidates.csv` row has eight columns. `TestFooter_FollowsTheSelectedLine` accepts
  the hints D7 adds after `enter Fold` on a heading. `TestColour_SeverityAndConfidenceAtSixteenColours`
  checks that `high` is bold in the row's detail, since D5 makes the group heading never bold.
- "`g` folds the groups of a folded section (seen after `Z`)": `Z` also unfolds groups (B6), so
  the test unfolds the section with enter instead.
- The tie test checks the table through `GroupRows` against its own copy of the table, not by
  reading `groupTable`.
- The constant for a group heading's column is `groupHeadingCol`, as `groupCol` is a frozen test
  helper's name.
- The sanitise check of a recovered host can only be told apart from the hostname-or-address check
  with a hand-built, unsanitised cell (a zoned IPv6 address holding a raw U+202E); through `Read`
  every host sanitising would change is already refused. The test pins it that way.

External facts: none differed. `weburl.HostOfURL("https://%E2%80%AEevil.example/")` gives
`"‮evil.example"`.

`/spec-simplify` (four reviewers) led to: the URL-host rule moved into the group table
(`groupRule{column, fromURL}`), so `GroupRows` names no file; `results.CellAt` and
`results.ColumnIndex` shared with the viewer (its own `cell` helper and lambda went); fold state
read and changed through `isFolded`/`toggleFold`; `groupKeys` as an iterator over the sections
with `Grouped` set; `hasGroups` and `allGroupsFolded` answered from a count of distinct group keys
made with the tab (a group that unfolds loses its entry), so the footer no longer walks every group
on each frame; `toHeading` one method built on `selectAt`; `identOf` back to its earlier shape (the
`row -1` of a heading went, as `consider`'s row-only fallback already keeps a heading off a row);
`detailLines` reads the detail column from the layout. Kept: `Grouped` with `GroupBy` (D2 chose
it, and the frozen tests pin it), `SeverityRank` exported (spec 3 uses it), the terminal emulator
in `view_group_test.go` (the only check through the real renderer), and the frozen tests' copies
of the group table.

Mutation checks (each undone by hand): removing the recovered host's sanitise check fails
`TestGroupRows_ARecoveredHostThatIsNotCleanCountsAsEmpty`; removing the hostname-or-address check
fails the same test; refusing every address fails `TestGroupRows_AnOldRowJoinsTheGroupOfItsURLsHost`;
and spec 1's cell sanitising (`cleanCell` without `sanitize.Line`), which group values come from,
fails `TestRead_TerminalControlsAreRemovedFromCellsAndHeaderNames` and two other `TestRead_*` tests.

After verification, with the user's agreement (D10), the frozen
`TestGroup_TheKeyListNamesTheGroupKeys` was changed to run at 80 columns, expect the shorter `g`
text and check that no key list line is cut; it failed on those assertions before `keylist.go`
changed. `TestGroup_TheRowCountIsFaint` was added (drawing the count plain fails it). The code
review in `/spec-verify` made two files whose names sanitise alike fold apart (`foldName`, with
`TestTabView_FilesNamedAlikeFoldApart`), which removes D3's shared-fold limitation.

A failure that predates the change: twenty doc tests in `internal/cli` (among them
`TestSetup_DocsDescribeTheCommand` and the `TestDNSDocs_*` tests) fail 20/20 with
`go test ./internal/cli/ -run TestSetup_DocsDescribeTheCommand -count=20` both here and on the base
commit, and the whole package fails the same twenty on both. They read pages commit e036289
removed, and are already listed in `docs/todo.md` under **Doc tests read removed pages**.

## Known limitations

- **B4:** an old row's detail leaves out its empty `host`, though the row is grouped under the
  host taken from its URL (D1, kept by D11).
- **B1:** old `code-mentions.csv` rows all land in `(no longer current)` (D1).
- **B1:** an IPv4 address passes `dnsname.IsHostname`, so only an IPv6 host recovered from a URL
  needs the `netip.ParseAddr` branch; nyx's web procedures write hostnames in `host` today.
- **B6:** with Caps Lock on, `z` arrives as `Z` and unfolds everything (kept by D12), and `g` is
  go-to-top in less and vim.
- **D3:** folds keyed by name matter only once a tab is re-read with its folds kept (spec 3's `r`);
  `foldkey_test.go` checks them by changing a tab's sections directly.

# Verification

## Result

Checked against the base commit 66de640 (every file that differs, committed or not). The viewer
and `results` tests pass (also with `-race`, 30 times over), the `TestView*` harness tests pass
(20 times over with `-race`), lint reports no issues, and the cross-target `go vet` passes. `make
test` fails only the twenty `internal/cli` doc tests that also fail on the base (see `## Develop`).

- **Goal:** met. Large files fold into groups with counts, and `]`/`[`, `z`, `g` and `Z` move
  between and fold files and groups without paging.
- **B1:** met as amended. `groupTable` and the `risk-*.csv` rule in `results/table.go` match the
  list, every other file (the Other tab included) is a single `GroupWhole`, and an empty `host` in
  `urls.csv` and `web-services.csv` takes its URL's host only when `sanitize.Line` leaves it
  unchanged and it is a hostname or an address. Old code mentions land in `(no longer current)`,
  as the amended B1 says.
- **B2:** met. Severity groups are sorted stably by `SeverityRank`, other values keep first
  appearance, and `(none)` then `(no longer current)` come last.
- **B3:** met.
- **B4:** partly met. The header row is drawn once, the columns align, the grouping column is left
  out of the rows and of `+N columns`, and is in the detail; but an old `urls.csv` or
  `web-services.csv` row's detail has no `host`, though the row is grouped under its URL's host
  (D1's known limitation; `## Out of scope` does not list it).
- **B5:** met. Group folds are kept apart from section folds, and the marker is the section's.
- **B6:** met. The three keys never touch `open`, and `g` reaches the groups of folded sections.
  With Caps Lock on, `z` arrives as `Z` (a known limitation).
- **B7:** met. `toHeading` selects the heading and puts it at the top, clamped by `screen.Scroll`
  so the body is never left with blank lines below the last line.
- **B8:** met. Severity groups take their severity's colour through the column's own role, hosts
  are host blue, `(no longer current)` and the count are faint, and nothing in a group heading is
  bold. The count's faintness is in the code (`groupHeading`) but no test checks it.
- **B9:** partly met. The footer and `docs/output.md` are complete, and the key list names every
  key, but at 80 columns its `g` line is cut with `…` (the key list test runs at 120).

External facts re-checked: the ultraviolet decoder and `Key.String` at the pinned version
(`decoder.go`, `key.go`) turn a typed `Z` into `Text: "Z"`; Go's `url.Parse` gives
`"‮evil.example"` for `https://%E2%80%AEevil.example/` and refuses `%1b`. None differed.

Changed by this verification: the doc comment of `Section.Groups` (`results/results.go`) said
every CSV section with no problem has a group, which is not so for a grouped file with no rows;
it now says what `GroupRows` does.

## Code review

`/code-review high --fix` applied three fixes:

- **Files named alike fold apart (B5, D3).** Section folds and group fold keys now use
  `foldName` (`internal/viewer/lines.go`): the file name, plus a count of earlier sections of the
  same name when there are any. Before, enter on one of two Other-tab files whose names sanitise
  alike folded both, against "enter on a heading folds the file". Kept: it removes D3's known
  limitation (two such files sharing a fold), keeps folds keyed by name for spec 3's `r`, and adds
  `TestTabView_FilesNamedAlikeFoldApart` to `foldkey_test.go`.
- **Docs (B4, D1).** The **Groups.** bullet of `docs/output.md` now says an old row's details
  still show no `host`. Kept (reflowed by hand).
- **The key list's `g` line (B9, D7).** The review shortened it to `Fold every group, or unfold
  them all if all are folded` and changed the frozen `TestGroup_TheKeyListNamesTheGroupKeys` to
  run at 80 columns with the new text. Undone by hand: the text is D7's and the test pins it. Left
  as a decision below.

The review's own report did not reach this verification; the fixes above were read from the
working tree (the only files it changed were `lines.go`, `layout.go`'s comment, `keylist.go`,
`group_test.go`, `foldkey_test.go` and `docs/output.md`). The tests pass after the undo, and the
frozen test files differ from their frozen copies only by added tests.

# Follow-ups

**Decisions:**

1. The key list's `g` line is cut at 80 columns: shortened (D10).
2. An old row's detail has no `host`: left as D1 chose (D11).
3. Caps Lock turns `z` into `Z`: left as it is (D12).

**Deferred work:**

1. Twenty `internal/cli` doc tests fail on the base and with the change: see `docs/todo.md`,
   **Doc tests read removed pages**.
2. No test checked that a group heading's row count is faint: added
   (`TestGroup_TheRowCountIsFaint`).

**Manual steps:**

1. Open a real engagement's results in a terminal at 80 columns, with colour and with
   `NO_COLOR=1`: `make build && ./nyx view <results directory>`. Check the Findings tab's
   severity groups and colours, `]`/`[`, enter on a group heading, `g`, `z` and `Z`, and the
   `urls.csv` groups of old rows.

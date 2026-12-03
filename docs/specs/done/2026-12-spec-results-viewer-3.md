# Spec 3 of 3: Results Viewer: find a specific thing

## Goal

A person looking for a particular host, address or finding in `nyx view` can find it without
scrolling: filter the rows by text, show only what is still current, sort a file by a column, and
re-read the files after a new run.

It depends on specs 1 and 2 (`2026-12-spec-results-viewer-1.md`, `2026-12-spec-results-viewer-2.md`).

## Behaviours

- **B1.** `/` opens a one-line field in the notice row. As text is typed, every tab shows only the
  rows with a cell that contains the text, ignoring case. Every column except `current`,
  `first_seen` and `last_seen` is matched, drawn or not, on its whole value with terminal-acting
  characters and the spreadsheet-safety quote removed, never on a value cut with `…`; a TXT line is
  matched on its value. While the field is open every printable key is text, ←/→ move within the
  text and ↑/↓ do nothing. enter closes the field and keeps the filter; esc closes the field and
  clears the filter. (amended by D1)
- **B2.** While a filter is in force, or current-only is on: section and group headings show the
  shown count out of the total (`3 of 120`), a group with no shown row is not shown, a section with
  none shows `0 of N`, folds are kept, a selection that is hidden moves to the nearest line still
  shown, a tab that shows no row is marked `∅` on the tab row, and the header shows the filter
  text. (amended by D2, D4)
- **B3.** `c` switches between showing every row and only the rows that are current; the viewer opens
  showing every row. Heading counts follow. TXT files and `changes.csv` are not affected.
- **B4.** `s` opens a list of the columns of the file the selection is in, every column whether drawn
  or not, with a first entry `file order`. Choosing a column sorts that file's rows by it, ascending;
  choosing the same column again sorts descending; `file order` restores the order the file has. A
  column sorts by number, by date or by IP address only when every non-empty cell in it is one;
  severity and confidence sort by level, ascending meaning high, medium, low, then any other value;
  other values sort as text ignoring case; empty cells are last in either direction. The section
  heading names the sorted column and its direction. In a grouped file the rows are sorted within
  their groups and the groups keep their order. Each file has its own sort. For a TXT file the list
  offers its values ascending or descending. esc closes the list without changing the sort.
  (amended by D5, D6)
- **B5.** `r` re-reads the files from disk: files and rows that have appeared or gone are shown or
  removed, and the tab, filter, current-only choice, sorts and folds are kept. The selection stays on
  a row of the same file with the same values in every column except `current`, `first_seen` and
  `last_seen`; when there is none it stays at the same position. When the directory cannot be read,
  what was last read stays and the notice row names the problem; when the tab in view has gone
  (only Other can), Changes is shown. The viewer never re-reads on its own. (amended by D3)
- **B6.** esc does the first of these that applies: closes the filter field and clears the filter;
  closes the sort list; closes the key list; clears a filter in force; returns to the chooser, in a
  viewer opened from one; quits. esc never folds anything.
- **B7.** The notice row shows, in this order of precedence: the filter field while it is open,
  followed by `Working…` while a read is under way; otherwise `Working…` while a read is under way;
  otherwise a problem reading the results, which stays until the next key press (a failed first read
  stays until a read succeeds); otherwise the standing state, which is `current rows only` when that
  is on, and the local time the files were last read, as `read HH:MM:SS`. (amended by D3, D8)
- **B8.** Filtering, current-only and sorting are done before the next frame is drawn. While a
  re-read is under way the notice row says `Working…` (after the typed text when the filter field is
  open). q and ctrl+c always quit, except that q typed into the filter field is text. (amended by D7)
- **B9.** The `?` key list, the footer and the `## Viewing the results` section of `docs/output.md`
  include these keys.

## Out of scope

- Regular-expression or per-column filters, and sorting by more than one column.
- Re-reading automatically when files change.
- Keeping the filter, sorts or folds between runs of `nyx view`.


# Design

## External facts

- **Bubble Tea key text** (*confirmed live*, in the pinned
  `github.com/charmbracelet/ultraviolet@v0.0.0-20261125122737-8ed499892fb4`, `key.go:391-457`):
  `Key.String()` returns `Key.Text` for a printable key except a space, for which it returns
  `"space"`. Typed text must therefore be taken from `Key.Text`, as setup's `typedText` already does
  (`internal/setup/model.go:695`), and not from `String()`. Ctrl and alt chords carry `Mod` and are not text.
- **Paste and cursor** (*confirmed live*, setup uses both): `tea.PasteMsg{Content}` delivers a
  bracketed paste; `View` returns a `*tea.Cursor` (`tea.NewCursor(x, y)`) to show the terminal cursor.
- **Address order** (*from docs*, `go doc net/netip Addr.Less`): addresses sort first by length
  (so every IPv4 address before every IPv6 one), then by address. `netip.ParseAddr` accepts zones.
- **Date format of the output files** (*confirmed live*): nyx writes `first_seen`, `last_seen` and
  its other dates as `time.DateOnly` (`internal/recon/store/store.go:359`); a sample of 21 real
  output files held no other date format. RFC 3339 is accepted too, for files nyx did not write.
- **Column kinds in real output** (*confirmed live*, a 21-file results directory, 6,434 lines): the
  number columns are `port`, `status`, `size`, `depth`, `evidence_count` and `spf_lookups`, all
  integers; the address columns are `ip` (ips.csv, open-ports.csv) and `address`
  (risk-origin-exposure.csv); `value` (resolutions.csv), `key` (changes.csv) and
  `registrant_netblock` mix addresses with other values, so they sort as text.

## Decisions

- **D1 (user). The filter skips `current`, `first_seen` and `last_seen`.** Every nyx CSV ends with
  them, so `true` or `2026` (as in `CVE-2026-…`) would match nearly every row. Dates stay browsable
  by sorting. Other date columns (`historical_first_seen`, `shodan_last_seen`, `tls_expiry`) are data
  and are matched. Amends B1.
- **D2 (user). Counts read `x of N`.** While a filter is in force, or current-only is on, a heading
  that narrowing can change reads `3 of 120 rows` (`lines` for a TXT file), N being the file's or
  group's total. A file current-only does not affect (a TXT file, `changes.csv`, a CSV with no
  `current` column) keeps its plain count while only current-only is on. Current-only hides a group
  with no shown row, as the filter does, so `(no longer current)` disappears. An empty file under a
  filter reads `0 of 0 rows`. Amends B2.
- **D3 (user). A re-read that fails, and a tab that has gone.** When `r`'s read fails (the directory
  has gone or cannot be listed), the tabs keep what was last read and the notice row says
  `Could not read the results: <reason>` until the next key press. When Other has gone, Changes (its
  neighbour) is shown. Amends B5 and B7.
- **D4 (user). `∅` marks a tab that shows nothing.** While a filter is in force or current-only is on,
  a tab with no shown row or TXT line gets the `∅` mark an empty tab has; problem sections do not
  count as shown. It costs no width, so the eight tabs still fit 80 columns. Amends B2.
- **D5 (user). Addresses sort by address.** A column whose non-empty cells all parse with
  `netip.ParseAddr` sorts with `Addr.Compare`. CIDR columns sort as text. Amends B4.
- **D6 (user). Level order.** For a column named `severity` or `confidence` (in any file), ascending
  is high, medium, low, then any other value (in case-insensitive text order among themselves), which
  is `results.SeverityRank`'s order; descending reverses it. Empty cells are last either way. Amends
  B4.
- **D7 (user, from the critic). Narrowing is synchronous.** Filtering, current-only and sorting run
  inside `Update`; only a read runs as a command. `flatten` already runs in `Update` and costs about as
  much, and this design needs no derive generation, cancellation or stale-tab handling. The cost is kept low
  by a haystack built at read time (D9): a key press is one `strings.Contains` per row on every tab,
  about 1 ms for 6k rows. Amends B8: `Working…` now shows only for reads.
- **D8 (user, from the critic). `Working…` is a state, not a passing message.** The notice row's
  precedence is: the open field (followed by two spaces and `Working…` while a read is under way); otherwise
  `Working…` while a read is under way; otherwise the read problem; otherwise the standing state. A
  re-read's problem passes on the next key press; a failed first read's stays until a read
  succeeds, since nothing else explains its empty tabs (as today, `more_test.go:160-170`). Amends B7.
- **D9. Row arrangement lives in `results`.** It is pure and about file content, beside `GroupRows`
  and `SeverityRank`. The package doc (`results.go:1-4`) and CLAUDE.md's `viewer/results` line say
  so.
  - `Section.Haystack []string`: one entry per row, built by `readFile` (so off the `Update`
    goroutine). It holds the row's cells other than `current`, `first_seen` and `last_seen`
    (by header name), lower-cased with `strings.ToLower` and joined with `"\x00"`, which no
    sanitised cell or query contains. A TXT line's entry is its value lower-cased. A CSV with no
    header matches every cell.
  - `results.IsOld(sec Section, row []Cell) bool`: the `current` cell is `"false"` and the file is
    not `changes.csv`. The frame's dimming (`frame.go:254`) and current-only both use it, so the
    `changes.csv` exception is written once. A row with no `current` column, or any other value,
    is not old.
  - `results.Arrange(sec Section, query string, currentOnly bool, by int, desc bool) Arranged`.
    `query` is already lower-cased, `""` meaning no filter. `by` is a resolved column index, with
    -1 for file order and 0 for a TXT file's value. It returns `Groups [][]int` (one list per
    `sec.Groups`, holding the shown row indexes in display order; a single list for a TXT file)
    and `Shown int`. It never reorders `sec.Rows` and allocates only the index lists. The sort is stable
    (`slices.SortStableFunc`), so ties keep file order both ways, and empty cells are placed
    last after the direction is applied.
  - `results.KindOf(sec, col) SortKind` decides the kind over all of the file's rows. A column named
    `severity` or `confidence` is a level column. Otherwise, when every non-empty cell is one: a
    number is `^-?\d+(\.\d+)?$` (compared as float64); a date parses as `time.DateOnly` or
    `time.RFC3339`; an address parses with `netip.ParseAddr`. Anything else is text, compared after
    `strings.ToLower`. A column with no non-empty cell keeps file order. `Arrange` calls it; it
    is cheap enough not to cache.
- **D10. The viewer's narrowing state.** The model holds `filter string` (the field's text, after
  `sanitize.Line`), `currentOnly bool` and `sorts map[string]sortBy`. `sortBy` is a column name and a
  direction, and the map is keyed by `foldName`, so a sort survives a re-read and resolves to an index on
  each arrange. A column that has gone means file order. A TXT sort uses its own name `""`.
  Each `tabView` holds its sections' `Arranged`. `flatten` walks those instead of `sec.Groups[].Rows`,
  and leaves out a group with no shown row (B2). Any change to the filter, `c` or a sort re-arranges every tab (a sort,
  only its own section), then flattens, then re-scrolls. Opening another directory from the chooser
  (`begin`) resets the filter, current-only and sorts, as it already resets folds and the tab: a new
  directory starts fresh. In the chooser `/`, `s`, `c` and `r` do nothing. During the first read
  `/` and `c` take effect and apply once the rows arrive, and `r` restarts the read.
- **D11. Re-read is the existing read command.** `r` bumps `m.gen`, cancels the read under way (as
  `begin` does) and starts `readCmd`; the old tabs stay shown and usable meanwhile, with `Working…`.
  `onRead` then builds each new `tabView` from the old one of the same name:
  - It keeps `folded` and `groupFolded`, but only the keys the new tab's `foldName`s and
    `groupKeys()` still yield. Otherwise `allGroupsFolded`'s `len == nGroups` test (`lines.go:347`)
    gives the wrong `g` action.
  - It drops the open details: B5 does not ask to keep them, and a selected detail line falls back
    to its row.
  - It keeps the selection by D12(c), and the scroll top, clamped and then scrolled.
  - It arranges the tab with the current filter, `currentOnly` and sorts.
  - It sets the read time from `Options.Now`.

  `r` after a failed first read retries. A sort list that is open when a read lands is closed, as
  its entries may be stale.
- **D12. Selection.**
  - (a) `locate` reports whether it found the selection exactly. When it did not, whatever the cause,
    `t.id` is set to the identity of the line it chose. `flatten` does not update `t.id` today
    (`lines.go:236`), so without this a resize or a cleared filter would move the selection again.
  - (b) After a narrowing change, a selection that is no longer shown moves to the nearest line still
    shown. That is the old selectable line closest by position in the lines before the change,
    scanning outward and preferring the one below on a tie. Folding keeps the existing fallbacks
    (detail → same column → row → group heading → section heading).
  - (c) After a re-read, a CSV row is found among the shown lines by file (`foldName`) and its values
    keyed by column name, leaving out `current`, `first_seen` and `last_seen`; the first match wins. A
    section heading is found by file, a group heading by its group key, a TXT line by file and value,
    and a detail line through its row. When nothing matches, the selection goes to the same index in
    `sel`, clamped. This applies to every tab's selection, not only the tab in view.
- **D13. Key routing.** `onKey` takes the `tea.KeyPressMsg` (not its string) and routes in this
  order:
  - 1. **Field open.** The field takes every key: typed text (`Key.Text` with no ctrl or alt) is
    inserted; enter closes it and keeps the filter; esc closes it and clears the filter; ctrl+c quits;
    the editing keys keep setup's meanings (←/→, home/end, ctrl+a/e, backspace, delete, ctrl+u). Every
    other key (↑/↓, tab, pgup, …) is swallowed. Each change re-arranges.
  - 2. **Sort list open.** Movement keys move, enter chooses and closes, esc closes, q and ctrl+c
    quit, and others are ignored.
  - 3. The existing chain, with q and ctrl+c first and the esc chain of B6 (key list → filter in force →
    chooser → quit). `/`, `s`, `c` and `r` are viewer keys.

  `/` reopens the field holding the filter in force, with the cursor at its end. A paste
  (`tea.PasteMsg`) goes into an open field after `sanitize.Line`; otherwise it is ignored.
- **D14. The text field moves to `internal/term/screen`.** Setup's `field` and `typedText` become
  `screen.Field` (keeping `secret` and its redacting `Format`) and `screen.TypedText`, used by both
  setup and the viewer. Do this as a first commit that changes nothing else; setup's golden frames
  (`internal/setup/testdata/frames`) and its field tests, moved with it, pin that. The filter is
  matched on and drawn from `sanitize.Line(field.Text())`: `TypedText` rejects only `unicode.IsControl`,
  and a bidi override is format, not control. While the field is open `View` returns a cursor on the
  notice row; otherwise none, as now.
- **D15. What is drawn.**
  - **Section heading:** `▾ urls.csv  3 of 120 rows  sorted by status ↑`, and for a TXT file
    `sorted ↓`. The sort text is faint like the count.
  - **Group heading:** `▾ example.com  3 of 40 rows`.
  - **Header:** `nyx view  acme  filter: foo  /path…`, the filter text in the key role and cut with
    `…` to a third of the width, and the path shrinking with `FitTail`.
  - **Notice row:** the field is `/` and then the text. The standing state is `current rows only`
    (caution role) at the left when that is on, and `read HH:MM:SS` (faint) at the right.
  - **The time** comes from a new `viewer.Options.Now func() time.Time`. `cli` wires it as
    `d.Clock().In(d.Location)`, and the model formats it with `15:04:05`. It is taken when a read is
    applied.
  - **A section with no shown row** shows only its heading (`0 of N rows`), with no header row. A
    problem section is unaffected by narrowing.
- **D16. The sort list** replaces the body, as the key list does.
  - **Title and entries:** the title is `Sort <file> by`, then `file order` and every header column
    in file order. A TXT file's entries are `file order`, `ascending` and `descending`.
  - **Opening:** the list opens on the entry of the file's current sort, marked `↑` or `↓`.
  - **Choosing:** choosing the sorted column again reverses its direction, so a third choice is
    ascending again, and choosing any other column sorts it ascending.
  - **When `s` does nothing:** with no selection, on an empty tab, on a problem section, or on a
    CSV with no header.
  - **Footer:** `↑/↓ Move  enter Sort  esc Close`.
- **D17. Footer.**
  - **Line 1 in the viewer:** `↑/↓ Move  ←/→ Tabs  / Filter  s Sort  c Current  r Re-read  ? Keys  q Quit`.
    `c Current` becomes `c All rows` while current-only is on, and `q Quit` becomes `esc Back` from
    the chooser. At most 77 cells, so `Switch tab` is shortened to `Tabs` for it to fit 80 columns.
    `s Sort` shows on line 1 always, and does nothing where D16 says.
  - **Line 2** keeps the selection hints.
  - **With the field open:** `enter Apply  esc Clear  ctrl+c Quit`.
  - **The key list** gains a `Find` group (`/`, `c`, `s`, `r`), and its esc row becomes `Close a
    field, list or filter; go back; or quit`.
- **D18. Superseded wording.** Spec 1's B7 ("read once") and the guide's "`q` and `ctrl+c` always
  quit" no longer hold. These are updated:
  - `nyx view --help` (`internal/cli/view.go:28`: "once, when it opens");
  - `docs/output.md` `## Viewing the results`: the "row count" in headings, the esc chain,
    "always quit", "once, when it opens, and shows them as they were then";
  - the comment at `viewer.go:217`;
  - the test comment at `internal/cli/view_test.go:712`.

  The `## Viewing the results` section gains the filter, current-only, sort and re-read keys and
  their rules.

- **D19 (user, settled after verification). A repeated column name sorts by its first column.**
  Sorts stay keyed by column name, so they survive a re-read; in a file whose header repeats a
  name, choosing the later column sorts by the first. No file nyx writes repeats a name.
- **D20 (user, settled after verification). A TXT file's sort entries name their direction.**
  Choosing `ascending` or `descending` again keeps that direction rather than reversing it, and
  the chosen entry is marked ↑ or ↓.

Settled without asking, as the code or the spec answers them: `/`, `c`, `s` and `r` are free keys
today (`viewerKey`); matching on `Cell.Text` meets "terminal-acting characters and the quote
removed", as `cleanCell` already does both (`parse.go:20-26`); folds survive a re-read because they are
already keyed by name (spec 2's D3); only Other can disappear, because `read.go:41-44` always adds
the fixed tabs.

## Files

- `internal/term/screen/field.go` (+ `field_test.go`, moved), `internal/setup/field.go` (removed),
  `internal/setup/model.go`, and other setup files using `field`/`typedText` (D14; first commit).
- `internal/viewer/results/results.go` (`Section.Haystack`, package doc), `read.go` (build the
  haystack), new `arrange.go` (`Arrange`, `KindOf`, `IsOld`) and `arrange_test.go`.
- `internal/viewer/viewer.go`: Options.Now, the narrowing state, `begin` resets, key routing, `r`,
  and `onRead` carrying state.
- `internal/viewer/lines.go`: `flatten` from `Arranged`, the exact flag from `locate`, the nearest-line
  fallback, re-read identity, and fold-key pruning.
- New `internal/viewer/narrow.go` (filter, current-only, re-arranging) and `sortlist.go`.
- `internal/viewer/frame.go`: header, tab marks, heading counts and sort text, the notice row,
  the cursor, the footer, and `IsOld` for dimming.
- `internal/viewer/keylist.go`.
- `internal/cli/view.go`: Options.Now and the `--help` text.
- `docs/output.md` `## Viewing the results`, and `internal/cli/view_docs_test.go`.
- `CLAUDE.md`: the `viewer/results` description, which now also arranges rows.
- Tests that change because the frame changes: `internal/viewer/frame_test.go:58,61` (a blank notice row,
  `Switch tab`), `working_test.go:73,127` (a blank notice row after the read, which now shows `read
  HH:MM:SS`), `chooser_test.go` footer constants if affected.

## Tests

Model tests in `internal/viewer` drive `newModel` with `Options.Read` (run synchronously or blocked)
and a fixed `Options.Now`; `results` tests call `Arrange`, `KindOf` and `IsOld` directly; harness
tests in `internal/cli/view_test.go` drive the real files on disk.

- **B1:**
  - Typing narrows every tab after each key, matching any column, drawn or not.
  - Case is ignored.
  - A value whose spreadsheet quote was dropped matches without it, and a value cut with `…` matches
    on its whole text.
  - A value with a terminal escape matches on its sanitised text.
  - `current`, `first_seen` and `last_seen` are not matched (`2026`, `true`).
  - A TXT line matches.
  - Inside the field, `q`, `j`, `s`, `?` and space are text; ↑/↓, tab and pgdn change nothing;
    ←/→ move the cursor (the shown cursor moves).
  - enter keeps the filter; esc clears it.
  - `/` reopens the field on the filter in force.
  - A pasted value with a newline or a bidi override is inserted sanitised, and so is a typed bidi
    override; the header never draws one.
- **B2:**
  - Section and group headings read `x of N rows`, and `0 of N rows` for a section with no match.
  - A group with no match is hidden, then comes back with its fold when the filter clears.
  - The `∅` mark appears on a tab with no shown row and goes when the filter clears.
  - The header shows `filter: …`.
  - A hidden selected row moves to the nearest shown line: below on a tie, above at the end of
    the tab, and the group heading when that is nearer.
  - The moved selection stays put on a resize (the D12(a) regression).
- **B3:**
  - `c` hides old rows and hides `(no longer current)`.
  - Counts read `x of N`, and plain counts stay on TXT, `changes.csv` and no-`current` files.
  - `c` again restores every row.
  - `c` combined with a filter.
  - The notice row shows `current rows only`.
- **B4:**
  - Each kind sorts correctly: number (`9` before `10`), date, address (`10.0.0.9` before
    `10.0.0.10`, IPv4 before IPv6), level (high first, descending reversed, other values after low),
    and text ignoring case.
  - A column of numbers with one non-number sorts as text.
  - Empty cells are last both ways, and ties keep file order both ways.
  - Choosing the column again reverses the direction; a third choice is ascending again.
  - `file order` restores the file's order.
  - The heading names the column and its direction.
  - In a grouped file the rows are sorted within their groups and the groups keep their order.
  - Two files keep their own sorts.
  - A TXT file's list and both directions.
  - esc leaves the sort unchanged.
  - `s` does nothing on an empty tab, a problem section or a CSV with no header.
  - The list opens on the current sort.
- **B5** *(mutation check: the re-read stays read-only and keeps state)*:
  - Harness: a file is written into the directory, `r` shows it, the file is removed, and `r`
    removes its section.
  - A row added to a file appears.
  - Tab, filter, current-only, sorts and folds are kept, and a stale group fold key is pruned
    (`g` still acts correctly).
  - The selected row is found again when its `last_seen` changed and its position moved.
  - When the row has gone, the selection keeps the same index.
  - When the row is now hidden by current-only, it is not selected.
  - Other's files are removed while Other is in view: Changes is shown.
  - The directory is removed or made unreadable (mode 000): the last read stays, and the notice
    names the problem until the next key.
  - One file made unparseable before `r`: its section shows the problem and the others update.
  - Two `r` in a row give the same frame.
  - `r` during a blocked read restarts it, and the first result is dropped.
  - `r` after a failed first read recovers.
  - Re-read takes no lock, opens no state database, writes nothing and contacts nothing (the
    existing read-only harness checks, extended to press `r`).
  - The suite runs under `-race`.
- **B6:**
  - Each step of the chain in turn: field → sort list → key list → filter in force → chooser → quit.
  - esc never changes a fold.
- **B7:**
  - The notice row's precedence: the field (with `Working…` during a blocked re-read), `Working…`,
    the re-read problem (gone after one key), and the standing state with `read HH:MM:SS` from
    `Options.Now`.
  - A failed first read's notice stays after a key press.
- **B8:**
  - Filter, `c` and sort change the frame within the same `Update` with no command returned.
  - During a blocked re-read, `Working…` shows, `q` and `ctrl+c` quit, and other keys act on the
    shown tabs.
  - Inside the field, `q` is text and `ctrl+c` quits.
- **B9:**
  - The key list has the Find group and the new esc row.
  - The footer line 1 fits 80 columns with `esc Back` and with `c All rows`.
  - The field and sort-list footers.
  - A doc test checks that `## Viewing the results` names `/`, `c`, `s` and `r`.

Cases that cannot happen: there is no external service (the only dependency is the filesystem,
covered under B5), no batch beyond files (one bad file is covered under B5), and no secret (a
crash or signal follows the existing `screen.Run` recovery, already tested; the field is not secret
in the viewer).

## Conventions

- CLAUDE.md: Australian English in docs, comments and messages; every test calls `t.Parallel()`;
  `results` does file I/O and no terminal work; the viewer does no I/O beyond `Options.Read`.
- Commit messages: `refactor:` for the field move (D14), then `feat:`.

## Handed to later specs

Nothing: this is the last spec of the series.

# Implementation

## Develop

Base commit: d1c7e1d1ffc61cf2d60e898de8a3e081ba2e946d

The field move (D14) landed first as `a7f3f9c refactor: move the text field into term/screen`:
setup's `field`/`typedText` became `screen.Field`/`screen.TypedText`, with its tests moved and
setup's golden frames unchanged.

Frozen test files: `internal/cli/view_docs_test.go`, `internal/cli/view_reread_test.go`,
`internal/cli/view_test.go`, `internal/viewer/{chooser,currentonly,escchain,filter,findkeys,frame,helpers,keys,narrowed,notice,reread,sortlist,working}_test.go`,
`internal/viewer/results/{arrange,haystack}_test.go`.

How it was built:
- `results` (`arrange.go`): `Index` builds `Section.Haystack` (called by `readFile` and by the
  viewer's test fixtures, which build sections in memory), `IsOld`, `KindOf` and `Arrange` as D9
  says. `Index` is an addition to the design: in-memory sections need a way to get a haystack.
  `KindOf` gives `SortNone` (file order) for a column with no non-empty cell; dates compare as
  instants.
- `viewer`: `narrow.go` holds the narrowing state (`narrowing`, `sortBy`), each tab's arranged rows
  (`arrange`, `renarrow` with the nearest-line fallback of D12(b)) and the re-read carry-over
  (`carry`, `shownOf`, `reselect`: D11 and D12(c)). `sortlist.go` is the sort list (D16). `flatten`
  walks the arranged rows and reports whether `locate` found the selection exactly, adopting the
  fallback's identity when it did not (D12(a)). `onKey` takes the `KeyPressMsg` and routes field →
  sort list → the existing chain (D13). `loaded` became `reading` and `hasRead`. `cli` wires
  `Options.Now` as `d.Clock().In(d.Location)`.
- Behaviours were tested as `## Tests` lists: `results` unit tests for matching and sort kinds;
  model tests in `internal/viewer` for the field, counts, `∅`, header, selection, current-only,
  the esc chain, notice precedence, sort list, re-read and footers; harness tests in
  `internal/cli` for re-reads of real files, the failed read, the read-only checks with `r`, the
  read time and the guide's wording.
- A frozen test was changed with the user's agreement: `TestSortList_ListsFileOrderThenEveryColumn`
  asserted the sort list's footer exactly (D16) and then called `checkChrome`, which requires
  `? Keys` in footer line 1. The `checkChrome` call was dropped.
- The read-only harness checks now add a row to `scope.csv` before pressing `r`, so the re-read is
  visible, and compare the directory with its state after that edit.

Failing before this change (on the base commit too, every run, deterministic doc tests): 20 doc
tests in `internal/cli` (`TestEOL_DocumentedInDocsAndHelp`, `TestSetup_DocsDescribeTheCommand`,
`TestThreatDocs_SetupPage`, the `TestDNSDocs_*`, `TestRelayDocs_*` and `*_DocsSayWhatItDoes` tests
and others) read `docs/configuration.md` and `docs/commands.md`, which e036289 removed. Command:
`go test ./internal/cli/ -count=1`; the failing set is identical on both sides (EOL run 20/20
failing on each). Already listed in `docs/todo.md` under Suspected bugs.

Simplify (`/spec-simplify`): applied:
- one rule for files whose rows can be old (`results.CurrentColumn`, used by `IsOld`, by
  current-only in `Arrange` and by the viewer's counts) and one list of run columns
  (`results.RunColumn`, used by the haystack and by re-read matching);
- `screen.Field.Key` (typed text or an editing key), now used by both setup and the viewer,
  with `typedText` unexported;
- the narrowing stored on each tab instead of per-section flags;
- `reflow` finds the nearest shown line through a map of the new lines (linear, not quadratic),
  computing old identities only when the selection was lost;
- sort keys held in a slice of pairs;
- shared number, date and address parsers for `KindOf` and the sort keys;
- `Arrange` sharing the groups' lists when nothing narrows or sorts;
- no second arrange on a read (`newNarrowedTab`);
- no allocation when re-read matching compares rows;
- a direct fold carry-over;
- `listItem`, shared by the chooser and the sort list, and `sortArrow`;
- `Line.Width()`;
- `hasRead` derived from `readAt`.

Skipped:
- a single overlay enum for the key list, field and sort list: a larger restructuring than this
  spec needs;
- a `GroupWhole` group for TXT files: it changes `GroupRows`' documented contract and existing
  tests;
- caching `KindOf`: D9 says not to;
- unexporting `KindOf`/`SortKind`: the design names them;
- removing the now-unused `secShape.current`/`secLayout.current`: existing tests read them;
- falling back to a clamped tab index instead of `Changes` by name: the name says what B5 means;
- the test-helper duplication in frozen files;
- sanitising a paste twice: kept on purpose, so the field never holds a control character.

Mutation checks (B5):
- dropping the carry-over in `onRead` failed 15 `TestReread_*` tests;
- copying every old group fold without pruning failed
  `TestReread_ForgetsTheFoldOfAGroupThatHasGone`;
- making `results.read` write a file into the directory failed
  `TestView_ChangesNothingAndContactsNothing` and `TestView_OpensWhileTheEngagementIsLocked`.

Each mutation was undone by hand.

## Known limitations

- B4: for a TXT file, choosing `ascending` or `descending` sets that direction; choosing it again
  does not reverse it, and the TXT entries carry the ↑/↓ mark like a column's. The tests do not pin
  either. Settled as D20.
- B4: a `severity` or `confidence` column with no non-empty cell is a level column (the name rule
  comes first); its rows come out in file order either way.
- B2: counts use the total for the noun (`1 of 1 row`); not pinned by a test.
- B5: a group fold pruned on a re-read stays forgotten if the group comes back later; not tested.
- B5: "opens no state database" is pinned by the unchanged directory and `state.db` bytes, which a
  read-only open leaving no trace would also pass.
- B7: `read HH:MM:SS` is tested as being in the right half of the notice row, not at an exact column.

# Verification

## Result

Checked against the base commit d1c7e1d (every file that differs, committed or not, untracked
files added with `git add -N`). The `internal/viewer`, `internal/viewer/results`,
`internal/term/screen` and `internal/setup` tests pass, also with `-race`, as do the `View` and
`Reread` harness tests in `internal/cli`; `make lint` reports no issues. `go test ./internal/cli/`
fails only the twenty doc tests that read `docs/configuration.md` and `docs/commands.md`, which
e036289 (before the base) removed (see `## Develop`). The frozen test files differ from the index
only by the agreed `checkChrome` removal and the test added below.

- **Goal:** met. A host, address or finding can be found by filtering every tab, hiding old rows,
  sorting a file by a column, and re-reading after a new run, without scrolling.
- **B1:** met as amended by D1. `results.Index` builds the haystack from `Cell.Text` (whole,
  sanitised, spreadsheet quote removed), skipping `current`, `first_seen` and `last_seen` by header
  name; the field takes every printable key as text through `screen.Field.Key`, moves with ←/→ and
  swallows ↑/↓; enter keeps and esc clears the filter.
- **B2:** met as amended by D2 and D4. Headings read `x of N` only where narrowing can hide rows,
  groups with no shown row are left out, folds are untouched, `∅` marks a tab with no shown row
  (problems do not count), and the header shows `filter: …` cut to a third of the width. Counts use
  the total for the noun (`1 of 1 row`, a known limitation).
- **B3:** met. `c` toggles current-only through `results.CurrentColumn`, which leaves TXT files,
  `changes.csv` and files with no `current` column alone; the viewer opens on every row.
- **B4:** met as amended by D5 and D6. `KindOf` picks number, date, address, level or text over all
  of the file's rows; the sort is stable with empty cells last either way; rows are sorted within
  their groups; each file keeps its own sort by `foldName`; the heading names the column and
  direction. A CIDR column sorts as text (D5). For a TXT file, choosing `ascending` or `descending`
  sets that direction rather than reversing (a known limitation that B4's wording does not
  require).
- **B5:** met as amended by D3. `r` restarts the read; `onRead` carries each tab's folds (pruned to
  keys that still exist), selection (by file and values without the run columns, else the same
  index) and scroll, keeps the tab by name or falls back to Changes, and a failed read keeps the
  last tabs with the notice. The viewer never reads on its own.
- **B6:** met. esc closes the field (clearing), the sort list, the key list, then clears a filter in
  force, then goes back to the chooser or quits; it never folds.
- **B7:** met as amended by D3 and D8. `noticeLine` follows the stated precedence; a re-read's
  problem clears on the next key and a failed first read's stays until a read succeeds.
- **B8:** met as amended by D7. Filtering, current-only and sorting run inside `Update` with no
  command; only `r` returns one. q and ctrl+c quit from the sort list and key list; q is text in
  the field and ctrl+c quits from it.
- **B9:** met. The key list has the `Find` group and the new esc row, footer line 1 fits 80 columns
  with `esc Back` and `c All rows`, and `## Viewing the results` describes the four keys and their
  rules. The superseded wording of D18 is gone from `--help`, the guide and the comments.

No external fact was marked *assumed* or *unconfirmed*; the address order was re-read from
`go doc net/netip Addr.Compare` (the same order as `Addr.Less`).

Changed by this verification:
- The nearest-line fallback (`tabView.reflow`, `internal/viewer/narrow.go`) measured nearness in
  selectable lines, not in lines as D12(b) says, so a hidden last row of a file moved to the next
  file's heading (a blank line further down) rather than to the row just above. It now scans
  outward by line distance, below on a tie. `TestNarrowed_TheNearestLineIsCountedInLines`
  (added to `narrowed_test.go`) pins it and fails with the old measure.
- `docs/output.md`: re-wrapped one over-long line of the `Content` bullet; no wording changed.

## Code review

`/code-review high --fix` found six nits. All four of its fixes were kept, since each one serves a
behaviour as written. Afterwards the viewer, results, screen and setup tests pass with `-race`, as
do the `View` and `Reread` harness tests. `internal/cli` fails only the same twenty doc tests, and
lint reports no issues.

Fixed:
- **B5, B7:** a re-read could fail while the filter field covered the notice row. The next typed
  character then cleared the problem before it was ever shown. Now `onKey` (`viewer.go`) clears a
  problem only when the field is closed, so the problem shows once the field closes and goes at the
  key after that. This verification added `TestNotice_AProblemHiddenByTheFieldShowsOnceItCloses`
  (`notice_test.go`) to pin it. The test fails without the fix.
- **B2 (D4):** a filter or current-only set during the first read marked every tab `∅` before any
  tab had files. Now `showsNothing` (`narrow.go`) is false for a tab with no sections. An empty tab
  that has been read keeps its `∅` from `t.empty`. No test pins it.
- **B4 (D16):** shrinking the window could leave the open sort list's selected entry off screen. Now
  `fit` (`viewer.go`) scrolls the list. No test pins it.
- **B2 (D2), B9:** the guide said `x of N` appears while narrowing "hides some" rows. The code shows
  it wherever narrowing can hide rows, including `120 of 120`. The guide now says "can hide some of
  them", which is D2's rule. This verification then re-wrapped the `Content` bullet.

Left unfixed:
- **Sort kind per keystroke:** `results.KindOf` runs again on every keystroke for every sorted file.
  D9 says not to cache it, and caching would change `Arrange`'s signature, which the frozen tests
  call.
- **Duplicate column names:** in a file with two columns of the same name, the second one sorts by
  the first. D10 keys sorts by column name on purpose, so that a sort survives a re-read. Only an
  Other-tab file could have duplicate names.
- **Sort list on re-read:** the reviewer first kept an open sort list open when a read landed, then
  reverted that itself. D11 closes the list, and `TestReread_ASortListOpenWhenTheReadLandsCloses`
  pins it.

# Follow-ups

- Duplicate column names when sorting: left as it is (D19).
- A TXT file's sort entries: left as they are (D20).
- The 20 `internal/cli` doc tests that read removed pages: in `docs/todo.md`, Suspected bugs.
- Caching each sorted column's `KindOf`: in `docs/todo.md`, Design changes.

**Manual steps:**
1. Run `make build`, then `./nyx view <a results directory>` in a real terminal of at least 80×16.
   Check that the field's cursor sits after the typed text, that `/`, `c`, `s` and `r` work, and
   that `r` picks up a file written by a concurrent `nyx recon --output-dir <that directory's
   parent>` run.

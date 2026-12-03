# Spec 3 of 3: Results Viewer: find a specific thing

## Goal

A person looking for a particular host, address or finding in `nyx view` can find it without
scrolling: filter the rows by text, show only what is still current, sort a file by a column, and
re-read the files after a new run.

It depends on specs 1 and 2 (`2026-12-spec-results-viewer-1.md`, `2026-12-spec-results-viewer-2.md`).

## Behaviours

- **B1.** `/` opens a one-line field in the notice row. As text is typed, every tab shows only the
  rows with a cell that contains the text, ignoring case. Every column is matched, drawn or not, on
  its whole value with terminal-acting characters and the spreadsheet-safety quote removed, never on
  a value cut with `…`; a TXT line is matched on its value. While the field is open every printable
  key is text, ←/→ move within the text and ↑/↓ do nothing. enter closes the field and keeps the
  filter; esc closes the field and clears the filter.
- **B2.** While a filter is in force: section and group headings show the matching count out of the
  total (`3 of 120`), a group with no matching row is not shown, a section with none shows `0 of N`,
  folds are kept, a selection the filter hides moves to the nearest line still shown, and the header
  shows the filter text.
- **B3.** `c` switches between showing every row and only the rows that are current; the viewer opens
  showing every row. Heading counts follow. TXT files and `changes.csv` are not affected.
- **B4.** `s` opens a list of the columns of the file the selection is in, every column whether drawn
  or not, with a first entry `file order`. Choosing a column sorts that file's rows by it, ascending;
  choosing the same column again sorts descending; `file order` restores the order the file has. A
  column sorts by number or by date only when every non-empty cell in it is one, severity and
  confidence sort by level, and other values sort as text ignoring case; empty cells are last in
  either direction. The section heading names the sorted column and its direction. In a grouped file
  the rows are sorted within their groups and the groups keep their order. Each file has its own
  sort. For a TXT file the list offers its values ascending or descending. esc closes the list
  without changing the sort.
- **B5.** `r` re-reads the files from disk: files and rows that have appeared or gone are shown or
  removed, and the tab, filter, current-only choice, sorts and folds are kept. The selection stays on
  a row of the same file with the same values in every column except `current`, `first_seen` and
  `last_seen`; when there is none it stays at the same position. The viewer never re-reads on its
  own.
- **B6.** esc does the first of these that applies: closes the filter field and clears the filter;
  closes the sort list; closes the key list; clears a filter in force; returns to the chooser, in a
  viewer opened from one; quits. esc never folds anything.
- **B7.** The notice row shows, in this order of precedence: the filter field while it is open;
  otherwise a passing message (`Working…`, or a problem reading a file), which stays until the next
  key press; otherwise the standing state, which is `current rows only` when that is on, and the
  local time the files were last read, as `read HH:MM:SS`.
- **B8.** While a sort or re-read is still under way the notice row says `Working…`. While the filter
  field is open and the filter is still being applied, `Working…` follows the typed text on the
  notice row. In each case q and ctrl+c still quit, except that q typed into the filter field is
  text.
- **B9.** The `?` key list, the footer and the `## Viewing the results` section of `docs/output.md`
  include these keys.

## Out of scope

- Regular-expression or per-column filters, and sorting by more than one column.
- Re-reading automatically when files change.
- Keeping the filter, sorts or folds between runs of `nyx view`.

# Follow-ups

Critic decisions not yet put to the user:

- B1: whether the filter matches `current`, `first_seen` and `last_seen`. As written it does, so
  typing `true` or `2026` matches almost every row.
- B2, B3: with current-only on, whether a heading reads `40` or `40 of 120`, what N is when a filter
  is also in force, and whether a group or section with no current row is hidden.
- B5: what `r` does when the results directory has gone or can no longer be read (proposed: keep
  what was last read and name the problem in the notice row), and when the tab in view no longer
  exists (proposed: move to Scope).
- B2: whether the tab row marks the tabs that hold no matching row while a filter is in force, so a
  match in another tab can be found without visiting each one.

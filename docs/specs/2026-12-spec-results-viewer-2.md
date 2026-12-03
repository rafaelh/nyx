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

  No other file is grouped, including every file in the Other tab.
- **B2.** Severity groups are in the order high, medium, low, then any other value. Other groups are
  in the order their values first appear in the file. Rows with an empty grouping value are grouped
  last, under the heading `(none)`.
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

# Follow-ups

- Critic decision not yet put to the user (B1, B2): a row that is no longer current has lost its
  `severity`, `host` or `repository`, so every old finding lands under `(none)` and a host's history
  is split from its group. Options raised: head that group `(no longer current)` instead, keeping
  `(none)` for current rows with no value; and also group an old `urls.csv` or `web-services.csv`
  row under the host of its URL.

# Spec 2 of 3: Notes linked across the results

## Goal

A note shows wherever the thing it describes appears in the results: on the URLs and ports of a
noted host or address, in other rows' findings, and in the Changes tab. All notes can be
reviewed, and searched for, in one place, including notes on things that no longer appear in
the results. Done when a note on an IP made from a DNS row shows on that IP's open ports, on its
URLs, on the findings listed for those rows and in the Notes tab, and `/` finds it by its text.

Depends on: spec 1 (`2026-12-spec-viewer-notes-1.md`), and through it on
`2026-12-spec-agent-reference.md`.

## Behaviours

**B1.** As well as where spec 1 shows notes:

- a hostname note shows on rows with a URL whose host it is;
- an IP note shows on IP:port rows for that IP and on rows with a URL whose host it is.

**B2.** A finding note shows wherever that finding is listed in another row's details, where
current findings are listed today. `+` on a listed finding offers that finding. (amended by D2)

**B3.** A Changes row shows the notes for the values its key names, by the same rules as other
rows. A finding change shows the note for its category and asset. A change whose key names no
value of a listed kind shows none. `+` on a Changes row offers the values its key names.
(amended by D2)

**B4.** A Notes tab, placed last, shows whenever the notes file holds an entry or can't be read
cleanly (amended by D1). It lists every note with its kind, value, text and last-changed time,
most recently changed first. In the tab:

- An error reading the notes file is shown there.
- An entry of a kind this nyx doesn't know is listed as unknown.
- A note that the rules of spec 1 and this spec would put on no row in any results file, current
  or not, is flagged not found. If a results file failed to read, its notes are flagged not
  checked instead.
- `enter` or a click opens a note in the sidebar, whose header says "Notes" in place of a
  starting row.
- A save shows in the tab without a re-read.
- When the last entry is deleted, the tab goes and the view moves to the tab on its left.
  (amended by D1)

**B5.** The `/` filter also matches note text. A row passes if its cells or any note shown on it
match. The filter applies to the Notes tab.

**B6.** Every tab, including Notes, can still be reached at the viewer's minimum window width.

## Out of scope

- Notes on a domain showing on its subdomains, or the reverse.
- An IP:port note showing on URLs, or a URL note on other paths of the same service. Spec 1
  rules both out.
- Notes in `nyx recon export` or other outputs.
- `+` offering the values a line shows notes for only through B1, such as the host of a URL on a
  row with no host column (D13).
- Editing an entry of an unknown kind in the sidebar. Spec 1's B15 keeps such entries byte for
  byte through every save (D9).
- Choosing which kinds a results file that failed to read could hold. Every note that isn't found
  is flagged not checked then (D8).
- Keeping a group under the filter because its heading shows a matching note (D17).

# Design

## External facts

This spec uses no vendor API or outside data. Every format it reads is nyx's own: the change
labels and record keys in `internal/recon/kinds` and `internal/recon/analysis/findings`, and the
output schema.

- The tab separator glyph chosen for D11 must be one cell wide in common terminals: *assumed*.
  `/spec-develop` checks it with `layout.Measure`, as spec 1 did for `✎`, and uses an ASCII symbol
  if it isn't one cell.

## Decisions

**D1 (user) The Notes tab shows while `notes.md` holds an entry or can't be read cleanly.**
- An entry is a note or an entry of unknown kind. "Can't be read cleanly" means a read error or a
  parse problem.
- A `notes.md` holding only a preamble gives no tab. The first save that writes an entry brings
  the tab in without a re-read.
- Deleting the last entry takes the tab away, and the view lands on the tab to its left.
- B4 is amended. As first written, "shows whenever the notes file exists" and "when the last note
  is deleted, the view moves to the tab on its left" couldn't both hold, because deleting a note
  leaves the file and its preamble in place (spec 1 D11).

**D2 (user) `+` offers what these lines now show notes for.**
- On a Changes row, `+` offers the values its key names (D4).
- On a finding listed in another row's details, `+` offers that finding.
- A row's own `+` also offers the findings its details list, because spec 1's B2 counts values
  shown only in a row's details.
- Spec 1's sources (B2: findings only from findings rows; D5: Changes rows offer nothing) are
  extended here. B2 and B3 are amended.
- A change group heading still offers nothing.

**D3 (judgement) What a line shows: its offers plus implied values.**
- The notes a line shows are those on the values it offers (spec 1 D7, plus D2), plus implied
  values:
  - each offered URL implies its host, as a hostname or an IP (`notes.Classify` on the host);
  - each offered IP:port implies its IP.
- Finding values imply nothing.
- This applies to rows, TXT lines and group headings alike.
- Markers, the notes detail part, the filter (D10) and the Notes tab's statuses (D8) all use what
  a line shows. The `+` picker keeps using offers (D13).
- New code: `notes.Value.Implied()`, plus a `RowShows`/`GroupShows` pair in `results` beside
  `RowOffers`/`GroupOffers`.
- Most of B1 already holds through same-asset columns. `urls.csv`, `web-services.csv` and
  `unfetched-urls.csv` have a `host` column, and `open-ports.csv` has `ip`
  (`results/offers_test.go:440,457,461`). Implied values add something only on these rows:
  - the URL rows of `risk-web-posture`, `risk-certificates`, `risk-sensitive-paths` and
    `risk-storage`;
  - `risk-eol-software` `target`;
  - `technologies.csv` `url`;
  - Changes rows.

**D4 (judgement) A Changes row is read as a row of the file its kind describes.**
- `changes.csv` has `change, kind, key, scope, severity` (`schema/files.go:140`). `key` is the raw
  record key, and `kind` is a change label (the `Change:` fields in `internal/recon/kinds`).
- `results` turns a Changes row into a synthetic row of the file below, its columns filled from
  the `|`-separated parts of the key. `RowOffers` then runs on it with an empty `Technologies`.
  That gives "by the same rules as other rows" (B3) without the host's technologies, which the key
  doesn't name.

| Label | Read as |
|---|---|
| hostname, candidate, excluded, unresolved name, email posture, address, netblock | the whole key, `notes.Classify(key, "")` |
| open port | `open-ports.csv` `ip`, `port` from `ip:port` or `[v6]:port` |
| web service | `web-services.csv` `url` |
| url | `urls.csv` `url` |
| resolution, historical address | `resolutions.csv` `name`, `type`, `value` |
| third party | `third-parties.csv` `root`, `mechanism`, `domain` |
| code mention | nothing: its key is a GitHub link (`schema/joins.go` `notAssets`) |
| finding | `risk-<category>.csv`, columns as below |
| any other | nothing |

- A finding key is decoded as `findings.ParseKey` and each category's `fromKey` decode it
  (`internal/recon/analysis/findings/records.go:37-165`). The synthetic risk row then offers the
  finding (category and asset) and its target's same-asset values:
  - takeover: `target`;
  - origin-exposure: `hostname`, `address`;
  - eol-software: `type`, `target`, `product`;
  - abusive-network: `ip`;
  - storage: `url`;
  - sensitive-paths: `path` from the type, `url` from the target;
  - email: `root`;
  - ports: `ip`, `port`;
  - certificates and web-posture: `url`.
- `storage-unattributed` is read as `storage-unattributed.csv` `url`, with the change row's
  `severity`. An unknown category offers nothing.
- The table is kept by hand in `results/changes.go`, because the viewer can't import `kinds` or
  `findings` (D15). A test in the `results` test package imports both, and checks that:
  - every `Change:` label has an entry;
  - a record key built by each kind's own key code decodes to the values the table says;
  - each category's `Finding.Key()` decodes to the same finding value the risk-file row gives.

**D5 (judgement) A listed finding shows its note once, and counts as one of the row's values.**
- `results.Finding` gains its finding value, from `findingOffer`.
- `findingPart` (`viewer/related.go:95`) adds the note's text under the first listed finding of
  each category and asset, after a faint `note` label, sanitised and wrapped. Another finding of
  the same category and asset doesn't repeat it.
- The row's own notes part doesn't list a note already shown in its findings part.
- A listed finding's value joins what the row shows, so the row gets a marker (spec 1 B10) and
  matches the filter (B5).
- This depends on the current findings index, so the viewer adds it to `RowShows`.

**D6 (judgement) Where shows are worked out.**
- **Per line, in the viewer, lazily.** This extends `noteCache` (`viewer/notemarks.go:142`). Each
  tab's per-row results are dropped on a read and kept through a save, because a save changes no
  row.
- **Not stored in `Section`.** The reader hands the UI the same `Section` slices for an unchanged
  tab (`results/read.go:108-113`). Writing to them would race with the UI, and leaving them alone
  would go stale when `technologies.csv` changes.
- **`Results.Shown`, built fresh in `Reader.Read`.** It is the set of keys that some row, TXT line
  or group heading of a results file shows. The Notes tab is not counted.
  - It is built off the UI thread, and only when `notes.md` holds an entry.
  - It is a new value on each read.
- **A save adds its key.** A note saved from a line is shown by that line, so a save adds the
  saved key to the model's copy of `Shown`. The first note is then found before any re-read.

**D7 (judgement) The Notes tab is built by `results.NotesTab` from the model's copy of the notes.**
- The model keeps the `notes.File` and its problem, as well as the key index, and builds the tab
  from that copy after every read and every save. `onRead` keeps the saved notes when a read began
  before a save (`viewer/viewer.go:323`), so the tab can't be built from `msg.res.Notes` then.
- The tab holds problems first: each parse problem with its line, or the read error alone. Then
  comes a `notes.md` section with the columns `kind`, `value`, `changed`, `status` and `text`.
- Rows are ordered by changed time, newest first, with no time last and ties in file order,
  except that notes come before unknown entries changed at the same time (amended by D18).
- `changed` is shown in the viewer's local zone as `2006-01-02 15:04`.
- `text` is drawn on one line and cut. The haystack holds the whole text.
- An unknown entry's kind is `unknown`, and its value is the heading text after `## `.
- `notes.Parse` returns unknown entries in their own field, with their parsed `changed:`. They stay
  out of `Entries`, which `Lookup` and `noteIndex.set` expect to hold only keyed values.
- Notes-tab rows have no marker and no notes part.
- Spec 1's B13 still holds. `notes.md` is in no results tab and is no place a value appears; the
  Notes tab lists its notes. The docs line "no tab lists it" changes to match (D14).

**D8 (judgement) Status.**
- A note is found when its key is in `Shown` (D6).
- A note that isn't found is `not checked` when any file the schema knows failed to read (a section
  with a `Problem`), and `not found` otherwise.
- Other-tab files never show notes, so they are ignored.
- A failed file can't be read, so every note not found could be one of "its notes" (B4).
  Narrowing by the kinds each file can hold would mean a second copy of the offer rules, and any
  drift would turn a correct "not checked" into a wrong "not found".

**D9 (judgement) Opening from the Notes tab.**
- `enter` or a left click on a note row opens the existing sidebar on it. The header's second line
  reads `from Notes`.
- `+` on a note row offers its value.
- On an unknown entry or a problem line, the viewer shows a notice that it can be edited only in
  `notes.md`. Spec 1's B15 keeps unknown entries byte for byte through every save, so the sidebar
  can't write one.
- After a save the tab is rebuilt and the selection stays on the saved note. When the selected
  note is deleted, the selection moves to the nearest row.

**D10 (judgement) The filter takes a row predicate.**
- `results.Arrange` (`results/arrange.go:294`) gains an optional `func(ri int) bool`. A row passes
  when its haystack matches (`:317`) or the predicate holds.
- The viewer gives a predicate only when some note's text holds the query:
  - match against the sanitised, lower-cased note text;
  - the predicate holds for a row that shows one of those notes (D3, D5).
- Tabs are re-arranged after `setNotes`, because a save can change which rows match.
- The Notes tab is filtered by its cells, its full text included.

**D11 (judgement) A compact tab row when the tabs don't fit.**
- Today eight tabs take 77 cells (`term/screen/frame_test.go:268`), and a wider row is cut with
  `…` by `screen.Fit`. "Notes" is as wide as "Other", so eight tabs that include Notes still fit.
  Nine (Other and Notes) need 85.
- `screen.TabRow` and `screen.TabAt` gain a width. When the row doesn't fit, both use a compact
  layout:
  - names have no blank cells around them;
  - a one-cell separator that isn't a space, so "Third parties" doesn't read as two tabs;
  - the selected tab keeps its brackets.
- In the compact layout, nine tabs with every `∅` mark take at most 78 cells.
- Setup shares these functions (`internal/setup/view.go:83`, `internal/setup/mouse.go:19`). Its
  rows fit, so it is unchanged.
- Keys already wrap round the tabs (`viewer/tabkeys.go:34`). B6 is about seeing and clicking every
  tab.
- The Setup button is dropped when there is no room, as today.

**D12 (judgement) The tab in view is kept by name.**
- `onRead` clamps `m.tab` by position (`viewer/viewer.go:342`), which assumes only Other can go.
- With Notes last, a re-read that adds Other would move the view from Notes to Other. So the tab in
  view is found again by name.
- When that tab has gone, the view moves to the one before it (D1).

**D13 (judgement) `+` doesn't offer implied values.**
- A risk row with only a URL shows notes on the URL's host (D3), but `+` there doesn't offer the
  host.
- Offering implied values would widen spec 1's B2 sources beyond what D2 agreed. The host can be
  noted from any row that names it, and the note is then shown here. Listed in Out of scope.

**D14 (clear) Docs.**
- `docs/output.md` "Notes": where notes show (B1 to B3), the Notes tab and its statuses, and the
  filter. "No tab lists it" becomes "no results tab lists it as a file".
- `docs/output.md` "Filtering, sorting and refreshing": note text.
- The Long help in `internal/cli/view.go` names the Notes tab, with its golden file.
- `CONTEXT.md`'s `note` entry, if it needs it.

**D15 (codebase) The viewer can't import `recon/kinds` or `recon/analysis/findings`.** Both depend
on `recon/store` and `modernc.org/sqlite` (`go list -deps`), and the viewer opens no state database
(spec 1 D20).

**D16 (clear) The goal's "the findings listed for those rows".** This means the Findings-tab rows
for those ports and URLs, which show an IP note through B1 and D3. B2 concerns finding notes, not
IP notes.

**D17 (user) The filter matches notes on rows, not on group headings.** A note shown only on a
group heading, such as one on a technology with no version, doesn't keep its group under `/`.
The Notes tab still finds it. Listed in Out of scope.

**D18 (user) On a Notes-tab tie, notes come before unknown entries.** Neither `notes.Entry` nor
`notes.Unknown` carries a file position, and edits by hand at the same instant are rare. D7 is
amended.

## Files

- `internal/viewer/notes/`:
  - `key.go`: `Value.Implied`;
  - `format.go`: unknown entries returned in their own field.
- `internal/viewer/results/`:
  - `offers.go`: `RowShows`, `GroupShows`, and the Changes branch;
  - `changes.go` (new): change-key decoding;
  - `findings.go`: `Finding.Value`;
  - `read.go`, `results.go`: `Results.Shown`;
  - `notestab.go` (new): `NotesTab`;
  - `arrange.go`: the predicate.
- `internal/term/screen/`: `TabRow` and `TabAt` take a width and gain the compact layout. Update
  the callers in `internal/setup` too.
- `internal/viewer/`:
  - `notemarks.go`: shows, the cache and the notes part;
  - `related.go`: the finding note and offers;
  - `narrow.go`: the filter predicate;
  - `viewer.go`: the model keeps the notes file, `onRead` keeps the tab by name, `setNotes`
    rebuilds Notes;
  - `notes.go`: the `from Notes` header;
  - `tabkeys.go`, `mouse.go`, `keylist.go`: `enter` and click in the Notes tab;
  - `frame.go`: the width passed to `TabRow`.
- `internal/cli/view.go`, the golden help under `internal/cli/testdata`, `docs/output.md`,
  `CONTEXT.md`.

## Tests

Run `go test` on each package while iterating, then `make test`.

**`internal/viewer/notes`**
- **Implied.** A URL with a hostname host, an IP host and a bracketed IPv6 host; an IP:port gives
  its IP; a finding, hostname or technology gives nothing. Pins B1.
- **Unknown entries.** `Parse` returns them with their `changed:`, and not in `Entries`. A save of
  another note still keeps them byte for byte. Pins B4.

**`internal/viewer/results`**
- **RowShows.** These cases pin B1:
  - a `risk-web-posture` row shows a hostname note on its URL's host, and an IP note when the host
    is an IP;
  - a `risk-eol-software` row with an `ip:port` target shows the IP note;
  - a `technologies.csv` row shows the host of its `url`.
  - An IP:port note never shows on a URL row, and a URL note never on another path (Out of scope).
- **Changes decoding.** These cases pin B3 and D2:
  - a table over every label and every finding category, including an IPv6 open port, a
    resolution of type MX, a takeover and an origin-exposure pair;
  - a code mention, an unknown label and an unknown category each give nothing;
  - the technologies of a web service's host are not offered.
- **Changes cross-check** against `kinds` and `findings` (D4). Pins B3. **Mutation check.**
- **Finding.Value** for each risk file. Pins B2.
- **NotesTab.** Pins B4. **Mutation check** on the statuses.
  - Order: newest first, no time last, ties in file order.
  - An unknown entry is listed as `unknown`.
  - Problems come first with their lines, and the read error is shown alone.
  - Statuses:
    - found through a row, a TXT line, a technologies heading with no version, and a Changes row;
    - `not found`;
    - `not checked` when a schema file failed to read;
    - an Other-tab file that failed to read is ignored.
  - No tab when `notes.md` holds only a preamble.
- **Shown.** It is built fresh on each read. A reused tab's sections are never written: run with
  `-race` and a read during a draw. Pins B4.
- **Arrange with a predicate.** A row passes on the predicate alone. Pins B5.

**`internal/term/screen`**
- Nine tabs with every mark fit 80 cells in the compact layout. Eight tabs that include Notes keep
  the full layout. Pins B6.
- `TabAt` finds each tab in the compact layout, and the separator is no tab. Pins B6.
- Setup's tab row is unchanged.

**`internal/viewer`** (model tests with `helpers_test.go`)
- **The goal.** An IP note started from a `resolutions.csv` row shows:
  - on that IP's `open-ports.csv` rows;
  - on its `urls.csv` rows and on a `risk-web-posture` row for a URL on that IP;
  - on the `risk-ports` rows;
  - in the Notes tab.

  `/` with a word from its text finds those rows. Pins B1, B4 and B5.
- **Listed findings.** A finding note shows under the finding in an `open-ports.csv` row's
  details, once for two findings of one category and asset. It isn't repeated in the notes part.
  The row is marked and `+` on the item offers the finding. Pins B2 and D2.
- **Changes rows.** A Changes row shows a marker and a notes part for a hostname, a web service's
  URL and its host, and a finding change. A code-mention change shows none. `+` there offers the
  key's values. Pins B3 and D2.
- **The Notes tab.** Pins B4. **Mutation check** on the unknown-entry refusal (data loss).
  - The tab is last, after Other.
  - `enter` and a click open the sidebar with `from Notes`.
  - A save updates the tab before any read, and a new first note is found.
  - The selection stays on the saved note.
  - Deleting the last entry takes the tab away and lands on the tab to its left.
  - An unknown entry doesn't open and shows the notice.
  - A notes problem is shown in the tab.
- **Tab kept by name.** A re-read that adds Other while Notes is in view keeps Notes in view. Other
  going away while in view lands on its left. Pins B4 and B6.
- **Filter.** These cases pin B5:
  - a row matches by a note's text alone, including a note it shows through B1 or a listed
    finding;
  - after a save that changes the text, matches update without a read;
  - the Notes tab is filtered by text.
- **80×16.** With Other and Notes both present, every tab is drawn and clickable. Pins B6.

**`internal/cli/integration/view`**
- The help golden names the Notes tab. Pins D14.

**Cases that can't happen or are covered elsewhere**
- **An external dependency fails.**
  - A notes read error is tested in NotesTab.
  - A results file that fails to read gives `not checked`.
- **One item failing in a batch.**
  - A notes problem leaves the other entries listed.
  - A Changes row that doesn't decode shows nothing, and its neighbours are unaffected (the
    decoding table).
- **A crash part-way.** This spec adds no writes and handles no secrets. Saves are spec 1's.
- **A re-run.** A re-read rebuilds `Shown` and the Notes tab and keeps the tab in view (tested
  above). A save followed by its re-read leaves the same tab and statuses.

## Conventions

- `CLAUDE.md`:
  - Australian English;
  - conventional commits;
  - `t.Parallel()` for independent tests;
  - `results` does file I/O and no terminal work, and the viewer does no I/O except through its
    `Options`.
- Spec 1's design is what this spec builds on: the format (D1), keys (D8), finding assets (D9) and
  where the code lives (D10).
- Commits:
  - `feat:` for `notes` and `results`;
  - `feat:` for `screen` and the viewer;
  - `docs:` for the docs and help.

## Handed to later specs

- **Spec 3**: footer hints that can be clicked. The Notes tab's `enter` hint is a footer hint like
  any other.

# Implementation

## Develop

Base commit: 04ac6839f962ee6023c83e6f50533d7b1e260e1a

Tests were written in three groups (`notes`/`results`, `term/screen`, `viewer` and the help)
and frozen, then three workers wrote the code. `notes`, `results` and `screen` follow the design
as written. In the viewer:
- A refusal to open an unknown entry or a problem line goes in a new `refused` notice slot that
  shows before `Working…`, since a pending re-read would otherwise hide it. It is cleared by the
  next key or mouse event, as `said` is.
- `tabViewOf` takes a `tabEnv` (findings, related, notes, technologies), so rows are arranged
  with them and the filter's predicate can use them. `useNotes` is gone.
- Finding notes come from a new `notedFindingPart(fs, idx)`; `findingPart(fs)` keeps its
  signature for its existing tests.
- The key list's `enter` line names the Notes tab on the same line, because one more line made
  the 80×16 key list too tall.
- The tab in view is kept by name through a read: the same-named tab, else the nearest one
  before it that remains, else the first.
- `Shown` after a read that began before a save is that read's plus the keys saved since.
- `Shown` in `Reader.Read` is built without listed findings: every current finding has its own
  risk-file row, so no finding key is missed.
- The help names the Notes tab; its golden was regenerated and reviewed.

Behaviours and their tests:
- B1: `TestImplied`, `TestRowShows_*`, `TestGroupShows`, `TestNoteLinks_AnIPNoteShowsWhereverTheIPDoes`.
- B2: `TestFinding_Value`, `TestRowShows_TheFindingsItsDetailsList`,
  `TestNoteLinks_AFindingNoteShowsUnderTheFindingInARowsDetail`.
- B3: `TestRowOffers_ChangesRows`, `TestRowOffers_ChangesRowsOfEveryLabel`,
  `TestRowOffers_FindingChangesMatchTheirRiskRows`, `TestRowShows_ChangesRows`,
  `TestNoteMarks_ChangesRowsShowTheNotesOfTheirKey`.
- B4: `TestFormat_UnknownEntriesAreReturned`, `TestNotesTab_Order`/`_Cells`/`_Problems`/`_Statuses`,
  `TestRead_Shown*`, `TestReader_Shown*`, the viewer's `TestNotesTab_*`,
  `TestView_HelpNamesTheNotesTab`.
- B5: `TestArrange_WithAPredicate`, `TestNoteLinks_TheFilterMatchesTheNotesARowShows`,
  `TestNoteLinks_ASaveChangesWhatTheFilterMatches`.
- B6: `TestTabRow_*` and `TestTabAt_*` in `tabrow_test.go`,
  `TestNotesTab_EveryTabCanBeReachedAtTheSmallestWindow`.

Mutation checks:
- Changes cross-check: dropping `historical address` from the resolution case in `changes.go`
  fails `TestRowOffers_ChangesRows` and `TestRowOffers_ChangesRowsOfEveryLabel`.
- Notes-tab statuses: never giving `not checked` fails `TestNotesTab_Statuses`.
- Unknown-entry refusal: opening the sidebar after the refusal fails
  `TestNotesTab_AnUnknownEntryIsNotOpened` and `TestNotesTab_ANotesProblemIsShownInTheTab`.

Also fails on the base: `go test -race ./internal/cli/integration/recon -run
TestTimeout_CutJobsAreNeitherDoneNorFailed -count=20` failed 1 of 20 runs both with the change
and on the base commit. Not addressed here.

Frozen tests:
- `internal/viewer/notes`: `implied_test.go`, `unknown_test.go`.
- `internal/viewer/results`: `arrange_test.go`, `arrange_match_test.go`, `changes_test.go`,
  `changes_crosscheck_test.go`, `findings_test.go`, `findingvalue_test.go`, `notestab_test.go`,
  `offers_test.go`, `shown_test.go`, `shows_test.go`.
- `internal/term/screen`: `tabrow_test.go`, `frame_test.go`.
- `internal/viewer`: `notelinks_test.go`, `notestab_test.go`, `notemarks_test.go`.
- `internal/cli/integration/view`: `view_notes_test.go` (`TestView_HelpNamesTheNotesTab`).
- Spec 1's `TestNoteMarks_ChangesShowNoNotes` became `TestNoteMarks_ChangesRowsShowTheNotesOfTheirKey`
  (B3 reverses it); change headings, unknown kinds and code mentions still show nothing.
- Spec 1 tests edited because this spec reverses them: `TestRowOffers`'s changes.csv case now
  expects the hostname its key names (B3, D2), and the expected findings of
  `TestFindingsOf_NameHostsAddressesAndURLHosts` carry their finding value (D5).
- `TestTabAt_AColumnLeftBlankByACutWideRuneIsNoTab` (`term/screen/helpers_test.go`, not frozen
  but pre-existing) assumed the full row was cut at width 8. Under D11 a row that doesn't fit
  is drawn compact, so the cut is now checked at width 7 on the compact row `[ab]|…`; the
  full-layout checks moved to width 12, where the row fits.
- `TestFinding_Value` (frozen) required every finding listed beside a host to carry a keyed
  finding value, but the fixture's `risk-zzz.csv` is a category the schema doesn't know, which
  frozen `TestRowOffers` requires to offer nothing. Its loop now skips category `zzz`.
- `/spec-simplify` gave `results.Arrange`'s predicate the row's group as well,
  `func(gi, ri int) bool`, so the viewer needs no group-of-row cache (D10 said `func(ri int)`).
  `TestArrange_WithAPredicate`'s predicate changed only in that signature.
- `TestSetup_FailedSaveKeepsTheEdits` (`cli/integration/setup`) failed once during a combined
  `-race` run of four package trees. It passed 20 of 20 alone and 5 of 5 as a package, both
  with the change and on the base.

Choices on points the design left open:
- An entry of unknown kind is never a parse problem. One whose `changed:` line holds no time is
  listed with no time. Making it a problem would block saves on a file spec 1 accepts, and
  spec 1's B15 keeps such entries unread, byte for byte.
- The Notes tab's found status is `found`. Problems come first, as a `notes.md problems` section
  (`line`, `problem`), or a `notes.md` section with `Problem` set for a read error.
- `Shown` holds every key some line shows, not only noted ones.
- The tab separator is a faint ASCII `|`: `│`, `·` and `•` are East Asian ambiguous-width.

## Known limitations

- B4: the Notes tab's found, `not found` and `not checked` statuses through a real read are
  tested in `results` only; the viewer tests fake `Options.Read`.
- B2 (D2): a detail line of a CSV row that names no value of its own offers the row's values,
  not the findings the row lists. The row's own `+` offers the listed findings.

## Simplify

Fixed:

- Duplicate helpers: `withValues` is now `results.WithFindings`, built on `offerSet`. IP:port parsing is shared as `notes.parseIPPort`. `changes.go` uses `schema.RiskFile` and `ResolutionsFile`.
- The Notes-row match is in `lists` alone, which both `noteOf` and `selectNoted` use; `byLabel` is gone. `openFromNotes` takes its origin from `noteOrigin`.
- The TXT/CSV choice of listed findings is in `findingIndex.listed` alone, used by `related` and `tabView.listed`. `findingPart` takes the note index, and the `notedFindingPart` wrapper is gone.
- `results.Arrange` passes each row's group to `match`, which removes `groupOfRow` and the `groupOf` cache.
- `m.shown` is gone: saved keys go into the read's own `Shown` map (`addShown`), so a save no longer clones the map.
- `notes.File.Err` is the one rule for the notes problem, used by `readNotes` and `setNotes`. `parseEntry` returns `*Unknown` instead of `Unknown` plus a `known` flag, and drops a reset that did nothing.
- `TabAt` builds the tab pieces once (`joinPieces`). `onRead` builds each tab's `tabEnv` once.

Skipped:

- Giving each Notes-tab row its `notes.Value`, so the 11 `isNotes` checks and label matching could go. It is a cross-cutting refactor.
- Letting a section name its identity columns so `carry` keeps the Notes selection, replacing `selectNoted`. This changes the shared carry mechanism and the B4 limitation above.
- Per-read indexes from note key to rows, so the filter doesn't call `RowShows` on every row when a note matches; also limiting `shownKeys` to note keys or caching it by tab Version. These are a design change, worth doing if large results feel slow.
- Re-arranging only when a saved note's text matches the filter, and building the matching-notes set once per narrowing. Notes are few, so the saving is small.
- Keeping only a `readFailed` flag instead of `m.res`, and returning `TechnologiesOf` from the read so it isn't built twice. Both widen the `NotesTab` or `Results` API for little gain.
- `barHead` testing `lead == ""` (it changes the header for rows with an empty first cell). `syntheticOffers` via `results.Cells` and `noteLines` via `screen.Pick` are nits that aren't simpler here.

# Verification

## Result

The goal is met. `TestNoteLinks_AnIPNoteShowsWhereverTheIPDoes` saves an IP note from a
`resolutions.csv` row with one read. The note shows on the open-port rows, on the URL rows, on
the `risk-web-posture` and `risk-ports` rows in Findings, and in the Notes tab without `not found`.
`/` finds those rows by a word of the note's text. Two bugs found in review, one in B2 and one in
B4, are fixed (see Code review).

- **B1: met.** `notes.Value.Implied` gives a URL's host (as a hostname or IP) and an IP:port's IP.
  `results.RowShows` and `GroupShows` add these, and the markers, the notes part, the filter and
  `Shown` all use them. `+` still uses offers (D13). An IP:port note doesn't show on URLs, and a URL
  note doesn't show on other paths.
- **B2: met, after a review fix.** `findingPart` shows a finding's note once per category and
  asset, and the row's notes part leaves it out. `+` on a listed finding offers it, and the
  row's own `+` adds its listed findings. Before review, a finding with no detail text never
  showed its note (`itemLines` returned early) but still marked the row. Known limitation: a detail
  line of a CSV row that names no value offers the row's values without the listed findings. This
  is partly met, because D2 only requires the row's own `+` and the finding line to offer them.
- **B3: met.** `changeOffers` reads each change label as D4's table says. The cross-check test
  builds the joined, port and finding keys with `kinds` and `findings`; it builds hostname, URL,
  address and netblock keys by hand. Code mentions, unknown labels, unknown categories and change
  group headings offer and show nothing.
- **B4: met except for the limitations below.** The tab is last, and appears only when there is
  an entry or a read or parse problem. It lists kind, value, changed time (local zone), status
  and text, newest first. It lists unknown entries as `unknown`, shows problems first, and opens
  a note from `enter` or a click with `from Notes`. A save rebuilds it without a read. When the
  last entry goes, the view moves to the tab on its left. The `not checked` status covers
  schema files in every tab except Other. Before review, a save made from the Notes tab marked a
  `not found` note as `found` until the next read; that is now fixed. After verification, ties
  between a note and an unknown entry were settled as notes first (D18), and a save from another
  tab now moves the Notes tab's selection to the saved note (D9), with
  `TestNotesTab_ASaveFromAnotherTabSelectsTheSavedNote`. Known limitation: the statuses from a
  real read are tested only in `results`.
- **B5: met.** `Arrange` takes the predicate. The viewer passes a predicate only when a note's
  sanitised, lower-cased text holds the query, so a row passes if it shows such a note. After a
  save, the tabs are arranged again. The Notes tab is filtered by its own cells. Review also
  found that a note shown only on a group heading, such as an unversioned technology, doesn't
  keep the group under the filter; that is out of scope (D17).
- **B6: met.** `TabRow` and `TabAt` take the width and switch to the compact layout when the row
  doesn't fit. Nine tabs fit 80 cells, and `TestNotesTab_EveryTabCanBeReachedAtTheSmallestWindow`
  draws and clicks every tab at 80×16. Setup's row is unchanged.
- **External fact (D11 glyph): confirmed.** The separator is ASCII `|`, which is one cell wide, so
  the assumed fact no longer matters.
- **Frozen tests:** two changes, both recorded in Develop: the predicate signature in
  `arrange_match_test.go`, and the skip of the unknown category `zzz` in
  `findingvalue_test.go`. Neither loosens a check that a behaviour needs. During review, an
  assertion was added to the frozen `internal/viewer/notestab_test.go`; it tightens the test.
- **Tests:** lint is clean, and `make test` vets every target and fails only on tests outside this
  change. The first three fail in the same way in a full `go test -race ./...` of the base commit,
  extracted with `git archive`:
  - `TestRemappedUnknownAuthorityPointsToCAFile` fails every run, on macOS TLS error wording;
  - `TestSetup_FailedSaveKeepsTheEdits` fails under full-suite load but passes 10 of 10 alone
    and 3 of 3 as a package;
  - `TestTimeout_CutJobsAreNeitherDoneNorFailed` fails 1 in 20 under `-race`;
  - `internal/cli/integration/recon/procedures` reported data races in one full run, but
    `-count=3` of `recon/...` didn't reproduce them.

## Code review

Five batches ran: `notes` and `results` offers, `results` read/tab/arrange, `screen` and setup,
viewer notes, and viewer model/input with the CLI help. Fixed:
- B4: a save from the Notes tab no longer adds its key to `Shown`, so a `not found` note stays
  `not found` (`viewer/notestab.go` `noteSavedFrom`, `notes.go`). A new assertion in
  `notestab_test.go` covers it.
- B2: `itemLines` (`viewer/related.go`) now shows the note under a listed finding that has no
  detail text. Covered by `TestItemLines_ShowsTheNoteOfAnItemWithNoDetail`.
- B4/D9: a click on an unknown entry or problem line keeps its refusal through the button
  release (`viewer/mouse.go`). Covered by `TestNotesTab_AClickOnAnUnknownEntryStaysRefusedAfterItsRelease`.
- B4/D9: the footer offers `enter Open` only on a row that opens (`viewer/tabkeys.go` `enterHint`).
- B4/D7: a read begun before a save no longer shows that read's notes problem over the saved
  notes (`viewer/viewer.go` `onRead`). Covered by
  `TestNotesTab_AReadBegunBeforeASaveDoesNotShowItsNotesProblem`.
- B5: `setNotes` also resets a carried tab's note cache, so a filter after a save doesn't use old
  notes (`viewer/notemarks.go`). No test.
- B6: `tabPieces` measures the separators, so the layout choice matches what `TabAt` measures
  (`term/screen/screen.go`). Behaviour is unchanged.
- Comment-only fixes in `notes/format.go`, `results/changes.go`, `findings.go`, `offers.go` and
  `screen.go`.

Left unfixed:
- The filter ignores notes shown only on group headings: out of scope by D17.
- `noteOf` can open either of two notes whose values sanitise to the same text. This is rare, and
  fixing it needs a design choice.
- `openFromNotes` clears an unrelated notice when it refuses. This is minor.
- `shownKeys` work on every read, and the Setup button being dropped at width 80: both are
  allowed by the Simplify notes and by D11.

# Follow-ups

**Decisions:** all three from verification are settled. The filter ignores notes shown only
on group headings (D17). Notes come before unknown entries on a tie (D18). A save from another
tab moves the Notes tab's selection to the saved note, as D9 says.

**Deferred work:**

1. Flaky or environment-dependent tests, all already in `docs/todo.md`:
   - `TestTimeout_CutJobsAreNeitherDoneNorFailed`;
   - `TestSetup_FailedSaveKeepsTheEdits`;
   - `TestRemappedUnknownAuthorityPointsToCAFile`.
2. One full `make test` run reported data races in about 20 tests in
   `internal/cli/integration/recon/procedures`; no package in this change is involved. Running
   `go test -race -count=3 ./internal/cli/integration/recon/...` didn't reproduce them. They are
   not in `docs/todo.md`.
3. Per-read indexes from note key to rows, so the filter and `shownKeys` don't call `RowShows`
   on every row (Simplify, skipped).

**Manual steps:**

1. Run `make build`, then `./nyx view <engagement dir>` on a real engagement in an 80×24
   terminal:
   - add an IP note from a Hosts row, and check its ports, URLs, Findings rows and the Notes tab;
   - check that `/` with a word of the note finds those rows;
   - click each tab with Other and Notes both present.

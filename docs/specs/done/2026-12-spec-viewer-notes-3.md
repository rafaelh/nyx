# Spec 3 of 3: Clickable footer hints in the viewer

## Goal

In `nyx view` I can use the mouse to do what the footer hints offer, for example starting a note
from the `+ Note` hint, without needing to know the key. Done when clicking any footer hint does
what pressing its key does.

Depends on: none. When spec 1 is in place, its `+ Note` hint is clickable like any other.

## Behaviours

**B1.** Every footer hint in the viewer can be clicked, and clicking it does what its key does at
that moment.

**B2.** A hint cut off for lack of room can't be clicked, and its key still works.

## Out of scope

- Review decision not taken up: what clicking a hint for two opposite keys (such as `↑/↓ Move`)
  does, and whether its halves are clicked separately. This is left to design.
- Clickable hints outside `nyx view`, such as in `nyx setup`.

# Design

## External facts

- bubbletea v2 mouse events carry zero-based cell coordinates, with (0,0) the top-left corner,
  and `tea.MouseClickMsg` is a button press. *Confirmed* from the module's own docs
  (`go doc charm.land/bubbletea/v2 Mouse`, fetched 2026-12-08). Tab clicks already rely on it.
- Terminals report clicks on the bottom two rows like any other row. *Assumed*: mouse cell-motion
  reporting covers the whole window, and no terminal is known to treat the last row differently.
- Some terminals draw East Asian ambiguous-width characters, which include `↑ ↓ ← →`, two cells
  wide. *Codebase*: the tab row already avoids `│` and `·` for this reason
  (`internal/term/screen/screen.go:197-199`). `layout.Measure` counts them as one cell
  (`internal/term/layout/measure.go:12`), and `golang.org/x/text/width` reports their kind
  (`measure.go:124`).

## Decisions

**D1 (codebase) Where the hit-test lives.** In `internal/term/screen`, beside `Hints`, as `TabAt`
is beside `TabRow` (`internal/term/screen/mouse.go:33`, `screen.go:183`). `Hints` and the new
hit-test share one layout function (say `hintPieces`). It gives each hint its gap, its click parts
and the span of each part. `Hints` joins the pieces and the hit-test walks them, as `joinPieces`
and `TabAt` do. Click parts split `Keys` on `/` only, and only where `Hints` paints the `/` as a
separator: not as a leading character, so `/ Filter` is one part. `+` doesn't split click parts,
so `ctrl+s` and `+` are one part each, though `Hints` still paints `+` in the help role. The
hit-test returns the hint's index and the key as drawn in the part under the column, or nothing.

**D2 (clear) Which hints a click is tested against.** The footer is rows `height-2` (line 1) and
`height-1` (line 2) (`frame.go:43-44`, `screen.ChromeLines`). `footerLines`
(`internal/viewer/modes.go:132`) is split so one function gives each line's hints and their
bindings after the spare drop. Drawing and the hit-test both use it, so a click is tested against
the hints the footer would draw from the current state. This is an assumption, not a guarantee.
bubbletea limits how often it redraws, so a message that arrives just before a click, such as a
finished read, can change the hints after the last frame was drawn. Tab clicks make the same
assumption. `/spec-develop` should record it under Known limitations.

**D3 (clear) A click presses the key through the key's own dispatch.** The binding lookup in
`onKey` (`modes.go:107-123`) moves into `press(key string) (tea.Cmd, bool)`. It clears
`said`/`refused` and the read notice as `onKey` does, finds the first binding of the mode in force
that names the key, and runs its `act`. `onKey` calls it and falls back to `spec.other` when no
binding took the key. A hint click calls `press` with the part's key name and returns its command.
So a click does what the key does at that moment: the sidebar's per-state bindings, the question
about unsaved changes, `esc` going back, and `c` toggling all follow, and `r`, `y` and saves return
their commands.

**D4 (judgement) Hints for two keys are clicked by halves.** This is the question the spec left to
design.
- Each key's cells press that key, the `/` between them does nothing, and the description belongs
  to the last key:
  - `↑/↓ Move`: `↑` moves up, and `↓ Move` moves down.
  - `←/→ Tabs`: `←` goes to the previous tab, and `→ Tabs` to the next. On line 1 of the tabs'
    footer `←` can't be clicked, because D8's two layouts never agree on it (amended by D12).
  - `[/] Heading`: `[` goes to the previous heading, and `] Heading` to the next.
  - `q/esc Quit` and `?/esc Close`: both halves do the same thing.
- A hint for one key is clickable across its key, the space and its description.
- The two-space gaps between hints do nothing.
- Why: every hint can be clicked, including its word. Each arrow does what it shows. The word
  takes the forward direction, which is the more common move.
- Rejected:
  - the whole hint pressing its first key, because `Move` could then only go up;
  - an inert description, because a hint whose word can't be clicked looks broken, and `Quit`
    must quit.

**D5 (judgement) From a drawn key to a key name.** A small table maps `↑ ↓ ← →` to `up down left
right`, and any other part is its own key name, such as `[`, `esc`, `ctrl+s` or `+`. A test walks
every hinted binding in every mode, including each sidebar state. Each part must map to one of
that binding's keys, and the first binding of the mode that names that key must be the hinted
binding itself, which is the one `press` will run. Rejected: a per-binding list of click keys,
which means more edits for the same result.

**D6 (clear, from B2) Only a hint drawn whole can be clicked.** These can't be clicked:
- a spare hint that was dropped, which is never drawn;
- a hint that `Fit` cuts with `…`, even when part of it shows;
- the `…` itself, and anything past the last hint.

Shown width is found as `TabAt` finds it, so a wide rune that makes `Fit` stop short is handled.
Keys don't change.

At the minimum 80 columns, every viewer footer line fits once `+ Note` is dropped. Line 1 is at
most 77 cells, and line 2 is at most 78. So in the viewer today, "cut off" means the spare drop.
The `…` case is tested in `screen`.

**D7 (clear, from B1) Footer clicks work in every mode.** This includes the chooser, the key
list, the sort list, the note picker, the filter field and the note sidebar. In the filter field
and the sidebar every other click is still ignored. This narrows spec 1's D14 ("every click is
ignored" while the sidebar is open) to the results, the tabs and the Setup button. Spec 1's
behaviour asks only that "clicks on the results do nothing", and its reason for D14 still holds,
because no sidebar hint shows setup (`notes.go:324-341`). The filter's "the mouse does nothing"
comment (`narrow.go:199`) changes to match.

**D8 (judgement) Ambiguous-width arrows.** In a terminal that draws `↑ ↓ ← →` two cells wide,
line 1 is drawn up to 4 cells to the right of where `layout.Measure` places it. A click on the
end of one hint could then press the next one. To prevent this, the hit-test lays the line out
twice: once with ambiguous-width runes as one cell, and once as two. It acts only when both
layouts put the same hint part under the column. Every hint keeps some clickable cells, because
the drift is at most 4 cells and the narrowest hint is 6, and a click where the layouts disagree
does nothing. Rejected:
- accepting the wrong key as a known limitation, which could take the user back to the chooser
  or quit;
- swapping the arrows for ASCII, which changes the footer's look and is outside this spec.

**D9 (codebase) What counts as a click.** An unmodified left press, `screen.LeftClick`
(`internal/term/screen/mouse.go:26`). The release keeps what the click said
(`internal/viewer/mouse.go:16-19`).

**D10 (codebase) A window that is too small.** Below 80×16 the viewer draws no footer and ignores
the mouse (`internal/viewer/mouse.go:21`).

**D11 (clear) Docs and help.**
- `README.md:63`: the mouse paragraph adds that footer hints can be clicked in `nyx view`.
- `docs/output.md`, "Keys and mouse controls": a row saying that clicking a footer hint does what
  its key does, and that a two-key hint is clicked by halves.
- The key list's existing `click` row (`internal/viewer/keylist.go:46`) adds "or a footer hint".
  It is not a new row, so the list's length stays the same.
- The comments on `onMouse` and `narrow.go:199` change to match.
- There is no hover styling.

**D12 (user) `←` gives way to the ambiguous-width check.** On the tabs' footer line 1,
`↑/↓ Move  ←/→ Tabs`, `←` is column 10 when ambiguous-width runes are one cell and columns 12–13
when they are two, so D8 never lets it be clicked. D8 stands: `←` does nothing when clicked,
`→ Tabs` still goes to the next tab, and any tab can be clicked in the tab row. The same holds for
any one-cell first key after an arrow hint: `q` in the chooser's `q/esc Quit` and `?` in the key
list's `?/esc Close`, whose other half does the same. The click-and-key
test asserts that clicking `←` does nothing. Rejected: checking only that the layouts agree on the
hint, which in a terminal that draws the arrows wide could press the opposite arrow.

## Files

- `internal/term/screen/screen.go`: `Hints` built from the shared hint layout (D1).
- `internal/term/screen/mouse.go`: the hint hit-test, with the ambiguous-width check (D1, D6, D8).
- `internal/term/screen/` tests: a new hint hit-test test file.
- `internal/viewer/modes.go`: `press` (D3), and the footer's hints per line for both drawing and
  clicking (D2).
- `internal/viewer/mouse.go`: footer rows handled in every mode, before the tab row and body
  checks (D7).
- `internal/viewer/keylist.go`, `internal/viewer/narrow.go` (comment), `README.md`,
  `docs/output.md` (D11).
- `internal/viewer/` tests: a new footer-click test file.

## Tests

**`screen` hit-test (pins B1 and B2).** Table tests:
- A one-key hint is clickable across its key, space and description. The gaps are not.
- `↑/↓ Move`: `↑` returns `↑`, the `/` returns nothing, and `↓ Move` returns `↓`.
- `/ Filter`, `+ Note` and `ctrl+s Save` each have one part.
- A line cut by `Fit`:
  - an earlier hint drawn whole can be clicked;
  - the hint that is partly shown can't be clicked, and neither can the `…`;
  - this holds when a wide rune makes `Fit` stop short of `width-1`.
- Ambiguous width (D8): on a line that starts `↑/↓ Move  ←/→ Tabs  / Filter`:
  - a column inside `/ Filter` in both layouts returns `/`;
  - a column that is `/ Filter` in one layout and the gap or the next hint in the other returns
    nothing.
- `Hints` draws exactly what it drew before. The existing footer frame tests in `viewer` and
  `setup` must still pass unchanged.

**Click and key do the same (pins B1).** The `viewer` package, table-driven. For each state:
- build two harnesses in that state;
- in one, click each drawn hint part, and in the other, press its key;
- run each returned command through the harness (`h.run`/`collect`), so a read, a save or a copy
  completes;
- compare the messages produced and the frames afterwards.

For each part other than quit, also assert that the frame or the command differs from before the
click. That stops a part where the key does nothing from passing for free.

Pick states where no key is at an edge: the selection is mid-list, and the heading has headings
before and after it. The states:
- the chooser;
- the tabs on a row, and on a heading in a grouped tab;
- the tabs opened from the chooser, where `esc Back` shows;
- `c` toggled, so the hint says `All rows`;
- the filter field;
- the sort list;
- the key list, scrolled away from its top;
- the note picker;
- the note sidebar while editing, while asking about unsaved changes, and at the save conflict.

`+ Note` on a row is in the table: clicking it starts a note, which is the goal's example. The
sidebar cases are a **mutation check** (data loss). Clicking `esc Close` or `ctrl+c Quit` with
unsaved text must ask first and not discard it. Clicking `ctrl+s Save` must write the note.

**Binding coverage (pins B1, D5).** For every mode's hinted bindings, including each sidebar
state, each drawn part maps to one of the binding's keys, and `press` would run that binding.

**Release keeps what a click said (pins B1).** Click `y Copy`, then send its release. The notice
still says what the copy did, as after the key.

**Sidebar: only the footer takes clicks (pins B1, D7).** A new test in the note-bar tests:
- with unsaved text, clicking `esc Close` asks about the unsaved changes;
- clicks on the results, the tabs and Setup still change nothing.

The existing `TestNoteBar_ClicksAreIgnoredAndSetupCantBeShown` is left as it is.

**Cut-off hint (pins B2).** Use a grouped tab at 80 columns, with a heading selected so that
`g Fold groups` and `y Copy` show:
- first assert that line 2 doesn't contain `Note`;
- clicks from the end of the last hint to the right edge change nothing, which covers where
  `+ Note` would be;
- `+` still starts a note on the heading.

**Checks that don't apply:**
- External dependencies: a click is an in-memory state change, and its command is the key's own.
  The read and save commands keep their existing error tests.
- A failing item in a batch: there is no batch.
- An interrupt part-way: there is no secret or cleanup on this path.
- A re-run: there is no stored state. A second click is a second key press.

## Conventions

- `CLAUDE.md`:
  - Australian English;
  - conventional commits;
  - `t.Parallel()` for independent tests.
- Specs 1 and 2 of this series (`docs/specs/done/2026-12-spec-viewer-notes-1.md` and `-2.md`): the
  binding table drives keys, footer and key list (spec 1, D14), and footer layout uses
  `spare`/`line2`.
- Commits:
  - `feat:` for `screen` and the viewer;
  - `docs:` for the README and the output guide.

## Handed to later specs

Nothing. This is the last spec of the series. Clickable hints in `nyx setup` stay out of scope.

# Implementation

## Develop

Base commit: 9702c9af2ed346b2766a0b8497e031b5e2b9afc7

`screen.Hints` and the new `screen.HintAt` share `hintPieces`, which gives each hint its gap,
cells and click parts as span ranges. `HintAt` finds the part under a column twice, once with
`layout.Measure` and once counting East Asian ambiguous-width runes as two cells, and answers
only when both agree, among the hints whose end is within what `Fit` shows. In the viewer,
`footer()` gives each line's hints and bindings after the spare drop, for both `footerLines` and
`clickFooter`. `onKey` and footer clicks both go through `press`, and `hintKey` maps the arrows to
their key names. `onMouse` handles the two footer rows before the tab row and body, in every mode.

Deviation: settling D4 against D8 (D12) showed that every one-cell first key after an arrow hint
can't be clicked. That covers `←` in the tabs' `←/→ Tabs`, `q` in the chooser's `q/esc Quit` and
`?` in the key list's `?/esc Close`. D12 records all three. The other half of `q/esc` and `?/esc`
does the same thing. The key list's `click` row now reads "Choose a tab, entry or footer hint; fold
or toggle details", so it stays one line at 80 columns.

External facts: as `## External facts` says; nothing turned out different.

Frozen test files: `internal/term/screen/hintat_test.go`, `internal/viewer/footerclick_test.go`,
`internal/viewer/notebar_test.go` (added `TestNoteBar_OnlyTheFooterTakesClicks`). None was
changed after freezing.

Invented signatures: `screen.HintAt(hs []Hint, width, x int) (int, string)`, which returns -1 and
"" for nothing, as `TabAt` returns -1, and `hintKey(drawn string) string` for D5's table.

Behaviours and their tests:
- B1 (every hint can be clicked and does what its key does): `TestHintAt_AOneKeyHintIsClickableAcrossItsKeySpaceAndDescription`,
  `TestHintAt_ATwoKeyHintIsClickedByHalves`, `TestHintAt_SlashPlusAndCtrlKeysAreOnePart`,
  `TestHintAt_AmbiguousWidthArrowsActOnlyWhereBothLayoutsAgree`, `TestHints_KeepsItsLook`,
  `TestFooterClick_DoesWhatTheKeyDoes` (12 states), `TestFooterClick_NoteStartsANote`,
  `TestFooterClick_TheSidebarKeepsUnsavedText`, `TestFooterClick_EveryHintedKeyPressesItsBinding`,
  `TestFooterClick_TheReleaseKeepsWhatTheClickSaid`, `TestFooterClick_TheKeyListSaysHintsCanBeClicked`,
  `TestNoteBar_OnlyTheFooterTakesClicks`.
- B2 (a cut-off hint can't be clicked and its key still works): `TestHintAt_OnlyAHintDrawnWholeCanBeClicked`,
  `TestFooterClick_ACutOffHintCantBeClicked`. The latter passed before the change, since no
  footer click did anything then.

Mutation checks (each broke the code at the `simplified` save point, then was restored):
- Clicking `esc` in the sidebar closes without asking (data loss): fails `TestFooterClick_DoesWhatTheKeyDoes`,
  `TestFooterClick_TheSidebarKeepsUnsavedText`, `TestNoteBar_OnlyTheFooterTakesClicks`.
- Clicking `ctrl+s` saves nothing (data loss): fails `TestFooterClick_DoesWhatTheKeyDoes`,
  `TestFooterClick_TheSidebarKeepsUnsavedText`.
- `HintAt` checks only the one-cell layout: fails the ambiguous-width and two-key `TestHintAt` tests
  and `TestFooterClick_DoesWhatTheKeyDoes`.
- A hint `Fit` cut is clickable: fails `TestHintAt_OnlyAHintDrawnWholeCanBeClicked`.
- `↓` not mapped to `down`: fails `TestFooterClick_DoesWhatTheKeyDoes` and `TestFooterClick_EveryHintedKeyPressesItsBinding`.
- Footer clicks only in the tabs: fails `TestFooterClick_DoesWhatTheKeyDoes`, `TestFooterClick_TheSidebarKeepsUnsavedText`
  and `TestNoteBar_OnlyTheFooterTakesClicks`.

Intermittent test: `TestProceduresTopic_SetupSkipTabListsProcedures` (`internal/cli`) failed once
under a full `make test` during verification. Alone with `go test ./internal/cli/ -run
'^TestProceduresTopic_SetupSkipTabListsProcedures$' -count=20 -race` it failed 0 of 20 times
with the change and 0 of 20 on the base commit. The final `make test` passed.

## Known limitations

- B1: `←` in the tabs' `←/→ Tabs`, `q` in the chooser's `q/esc Quit` and `?` in the key list's
  `?/esc Close` can't be clicked (D12). The other half of each still works, and so does the tab row.
- B1: a click is tested against the hints the footer would draw from the current state. If a
  message, such as a finished read, changed the hints after the last frame was drawn, the click
  is tested against the new hints. Tab clicks assume the same (D2).
- B1: that terminals report clicks on the bottom two rows like any other row is *assumed*, as
  `## External facts` says.

## Simplify

Fixed:

- `HintAt` and `TabAt` share `shownCells` for where Fit's "…" starts, instead of two copies.
- Hints and tabs share one `piece` type and `joinPieces`; `hintPieces` returns the parts beside
  them, so `HintAt` lays the hints out once and `lastPartFrom` became a local.
- `HintAt` measures each hint once, narrow and wide together, and finds a key from where it
  starts wide to where it ends narrow. That replaced `partAt`, `spansWidth` and the range check.
- The footer keeps a `spare` flag per hint instead of whole bindings, and `footerLines` lets
  `screen.Fit` handle an empty line.
- A footer click's rows come from `screen.BodyTop` and `room()`, as the frame draws them, not
  `m.height - 2`.
- Reflowed the README paragraph and shortened the output guide's footer hint row.

Skipped:

- Moving `ambiguousWide` into `layout`: a nit, and outside the change.
- Inlining `hintKey`: `footerclick_test.go` uses it.
- Efficiency of `footer()` per render and per click: about 10 hints, and no worse than before.

# Verification

## Result

- **B1 (every hint can be clicked and does what its key does): met, with D12's exceptions.**
  `onMouse` sends clicks on the two footer rows (`BodyTop + room() + 1` and the row below, as
  `frame.go` draws them) to `clickFooter` in every mode, before the tab row and body checks.
  `clickFooter` uses the hints `footerLines` draws (from `footer()`), and calls `press`, which is
  also how `onKey` runs a key. `TestFooterClick_DoesWhatTheKeyDoes` compares clicking with pressing
  in all 12 states the spec lists, and the binding coverage, release, `+ Note`, sidebar data-loss
  and sidebar-only-footer tests pass. Every hint keeps some clickable cells. However, `←` in
  `←/→ Tabs`, `q` in the chooser's `q/esc Quit` and `?` in `?/esc Close` can't be clicked
  (Known limitations, D12). The user chose this in D12, but `## Out of scope` doesn't record it,
  so B1 is only partly met for those halves. Under D8, some cells at a hint's edges also do
  nothing, for example the `↓` glyph itself in a terminal that draws arrows one cell wide (D8).
- **B2 (a cut-off hint can't be clicked and its key still works): met.** `HintAt` answers only for
  hints that end within what `Fit` shows, as `TabAt` does, and never for the `…`.
  `TestHintAt_OnlyAHintDrawnWholeCanBeClicked` covers `Fit`'s cut, including a wide rune.
  `TestFooterClick_ACutOffHintCantBeClicked` covers the dropped `+ Note`, and `+` still works.
- **Goal: met.** Clicking `+ Note` on a row starts a note (`TestFooterClick_NoteStartsANote`),
  and every footer hint in `nyx view` can be clicked. `nyx setup` is unchanged, as the spec's
  scope says.
- **Docs (D11):** the README, the output guide's controls table and the key list's `click` row
  mention footer hints, and the `onMouse` and `filterMode` comments match the code.
- **Frozen tests:** `git diff` shows no change to `hintat_test.go`, `footerclick_test.go` or
  `notebar_test.go` since they were frozen. Against the base, `notebar_test.go` only adds
  `TestNoteBar_OnlyTheFooterTakesClicks`. They pin what the spec's `## Tests` asks.
- **`# Implementation` claims:** they match the code, including the recorded deviation in the key
  list row's wording.
- **External facts:** the *assumed* fact that terminals report clicks on the bottom two rows is
  confirmed on the library side. bubbletea v2.2.0 enables button-event tracking with SGR
  encoding (`cursed_renderer.go:161`), and ultraviolet's SGR decoder applies no row limit
  (`decoder.go:1598-1610`). How real terminals behave is still unconfirmed, and is a manual step.
- **Checks:** `make test` (vet on all targets, race suite) and `make lint` pass before and after the
  review. `TestProceduresTopic_SetupSkipTabListsProcedures` (`internal/cli`) failed once under
  full `make test` load, then passed 18 runs on its own and a full `make test` rerun. It drives
  `nyx setup` by keys only, so this change doesn't affect it.

## Code review

Two batches, run in order: `internal/term/screen`, then `internal/viewer` with the docs.

- Fixed `ambiguousWide` (`screen/mouse.go`) counting an ambiguous-width character followed by
  U+FE0F as three cells in the wide layout, which shifted later hints by one. This touches B1
  and D8 for such labels, which no viewer hint uses today. Tested in `hintat_edge_test.go`.
- Fixed `HintAt` returning a hint with an empty key for `Keys` ending in `/`, which would have
  called `press("")`. This touches B1, and no viewer hint is affected. Tested in
  `hintat_edge_test.go`.
- Corrected comments: `shownCells` says it returns `width` for an uncut line, and `onMouse` again
  says the sidebar's wheel scrolls the side it is over, as `barWheel` does.
- The output guide's footer hint row now names every unclickable first key after an arrow (`q` in
  `q/esc Quit` as well as `←`), matching Known limitations (D11, D12).
- Left unfixed: the unclickable edge cells after arrow hints (D8, D12, by design), and `Hints`
  building click parts it discards (negligible cost; avoiding it would mean restructuring
  `hintPieces`).
- No fix was undone. Every file in the diff against the save point appears in a batch report.

# Follow-ups

**Decisions:**

1. Whether to accept that `←` in `←/→ Tabs`, `q` in the chooser's `q/esc Quit` and `?` in the
   key list's `?/esc Close` can't be clicked (B1, D12). The options:
   - (a) Accept it and record it under this spec's `## Out of scope`, with no code change.
   - (b) Let a click act when both layouts agree on the hint rather than the key, which D12
     rejected because it could press the opposite arrow. This changes `screen.HintAt` in
     `internal/term/screen/mouse.go`.
   - (c) Draw ASCII instead of the arrows in the footer, so both layouts agree everywhere. This
     changes the `short`/`label` of the arrow bindings in `internal/viewer` (the tabs, chooser,
     sort, key list and note picker modes' `keys` tables) and the frozen expectations in
     `internal/viewer/footerclick_test.go`.

   Recommendation: (a). The other half of each hint and the tab row still work, and the user
   already chose this in D12.

**Deferred work:**

1. `TestProceduresTopic_SetupSkipTabListsProcedures` (`internal/cli/procedures_topic_test.go`)
   failed once under full `make test` load ("the Skip tab does not show \"Subdomains from
   certificate transparency logs (crt.sh)\"") and passed on every rerun. It isn't in
   `docs/todo.md` yet. It belongs beside "Setup screen test" and "Other flaky or failing tests"
   there.

**Manual steps:**

1. In a real terminal, run `make build && ./nyx view <results directory outside the checkout>`
   and click footer hints on both footer lines: `↓ Move`, `→ Tabs`, `/ Filter`, `+ Note` on a row,
   and in the note sidebar `esc Close` with unsaved text (it should ask). This confirms that the
   terminal reports clicks on the bottom two rows.
2. Repeat in a terminal set to draw East Asian ambiguous-width characters two cells wide (for
   example, iTerm2: Profiles > Text > "Treat ambiguous-width characters as double width"; or
   GNOME Terminal: Preferences > Profile > Compatibility > Ambiguous-width characters: Wide).
   Check that `↓ Move` and `→ Tabs` still press the right key and that `←` does nothing.

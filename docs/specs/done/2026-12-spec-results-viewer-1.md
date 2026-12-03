# Spec 1 of 3: Results Viewer: read every output file (`nyx view`)

## Goal

Series goal: a person can read, fold and search everything `nyx recon` wrote for an engagement in
one full-screen terminal viewer that looks and is operated like `nyx setup`.

This spec: a person with a directory of `nyx recon` results can read every output file in one
full-screen viewer, `nyx view`, as aligned, coloured tables in themed tabs, instead of opening up to
27 CSV and text files one by one. It depends on no other spec.

## Behaviours

### Opening

- **B1.** `nyx view [directory]` is a top-level command that opens the Results Viewer on the given
  directory, or on the current directory when none is given. More than one argument is an
  `INVALID_INPUT` error (exit 2).
- **B2.** A directory is a results directory when it holds `.nyx/state.db` or at least one of the
  output files `nyx recon` writes (the files `docs/output.md` lists). Output files shared without
  `.nyx` therefore open too.
- **B3.** When the given directory is itself a results directory, the viewer opens on it, whatever
  its subdirectories hold. Otherwise its immediate subdirectories are looked at: when exactly one is
  a results directory the viewer opens on that one, and when several are it first shows a chooser.
  The chooser lists their names in name order with one selected, scrolls when the list is longer
  than the body, and includes a results directory that has no output files; enter opens the selected
  one, and q and ctrl+c quit; esc closes the key list (B12) when it is open, and otherwise quits. The
  chooser uses the same header, footer and minimum size as the viewer. (amended by D17)
- **B4.** When the directory does not exist, is not a directory, cannot be read, or neither is nor
  holds a results directory, the command draws nothing and exits 3 (`NOT_FOUND`) with a message that
  names the directory and a hint to run `nyx recon` or give the directory that holds its results.
- **B5.** Without a terminal on both stdin and stdout the command exits 2 with
  `nyx view needs a terminal for stdin and stdout` and a hint that names `nyx recon export`. This is
  checked after the arguments and before the directory. With `--json` an error is written as the
  JSON error, as for other commands; `--json` has no other effect.
- **B6.** The viewer is read-only. It reads only the `.csv` and `.txt` files directly in the results
  directory, lists directories to find it, and never opens the state database. It creates, changes
  and deletes nothing, takes no lock, sends nothing over the network and does not read the config
  file, so a missing or invalid config file does not stop it. It can be opened while `nyx recon` is
  running on the same engagement, and that run is not affected.
- **B7.** The files are read once, when the results directory is opened, and are shown as they were
  then.
- **B8.** Quitting exits 0. Signals behave as in `nyx setup` (exit 130, 143 or 129). After quitting,
  the terminal is restored and nothing of the viewer remains.

### Frame and movement

- **B9.** The screen follows `nyx setup`: a header line (bold `nyx view`, the results directory's
  name, then its path, cut at its start with `…` when too long), a tab row drawn as setup draws its
  tabs, a rule, the body, a notice row and two footer lines of key hints. It uses the alternate
  screen. Below 80×16 it shows only `Make the terminal at least 80×16`, and returns to the viewer
  when the window grows; a resize redraws to the new size.
- **B10.** The tabs, in order, and the files each shows, in order, are:
  - **Scope:** `scope.csv`, `candidates.csv`, `excluded.csv`
  - **Hosts:** `subdomains.txt`, `unresolved.txt`, `wildcard-excluded.txt`, `resolutions.csv`,
    `ips.csv`, `provider-hosts.csv`
  - **Web:** `web-services.csv`, `urls.csv`
  - **Services:** `open-ports.csv`, `email-posture.csv`
  - **Third parties:** `third-parties.csv`, `code-mentions.csv`
  - **Findings:** `risk-takeover.csv`, `risk-storage.csv`, `risk-sensitive-paths.csv`,
    `risk-email.csv`, `risk-ports.csv`, `risk-certificates.csv`, `risk-web-posture.csv`,
    `risk-eol-software.csv`, `risk-origin-exposure.csv`, `risk-abusive-network.csv`, then any other
    `risk-*.csv` in name order, then `storage-unattributed.csv`
  - **Changes:** `changes.csv`
  - **Other:** any other `.csv` or `.txt` file directly in the results directory whose name does not
    start with `.`, in name order. This tab is shown only when such a file exists. (amended by D5)

  Every file `nyx recon` can write appears in exactly one of the first seven tabs. The viewer opens
  on Scope. The tab row with all eight tabs fits in 80 columns. One of the first seven tabs with no
  files is still shown, with a marker on its name that reads without colour, and its body says no
  files were written for it.
- **B11.** ←/→ and tab/shift+tab switch tabs, wrapping. ↑/↓ and k/j move the selection one line,
  pgup/pgdn a page, and home/end to the first and last line of the tab. q and ctrl+c always quit.
  esc does the first of these that applies: closes the key list (B12); returns to the chooser, with
  the same directory selected, in a viewer opened from one; quits. esc never folds anything. The
  body scrolls to keep the selected line visible. When the tab has more lines than the body, a
  position indicator `n/N` is at the right end of the rule line: n is the selected line's place
  among the lines the tab currently shows (headings, rows and detail lines, but not folded content)
  and N is their number. Each tab keeps its selection and scroll position when left and returned to.
- **B12.** `?` opens a screen that lists every key and what it does; `?` or esc closes it. The footer
  always includes `? Keys` and otherwise shows the keys that apply to the selected line.

### Content

- **B13.** Each file that exists is a section of its tab: a heading with the file name and its row
  count (not counting a CSV's header line), then its rows. A TXT file is one value per line. A CSV
  file is a table: a header row taken from the file's own header line, and columns aligned across
  every row of that file.
- **B14.** No column is wider than a third of the body unless it is the only column drawn, and a
  cell wider than its column is cut with `…`. The `current` column is not drawn. When the columns do
  not all fit the width, columns are left out from the right, so `first_seen` and `last_seen`, the
  last two, are the first left out, and the header row says how many are hidden (for example
  `+7 columns`); every column remains readable in row detail (B19). Width is measured in terminal
  cells, so wide characters stay aligned.
- **B15.** Values are coloured by what their column holds, in nyx's existing Dracula-based palette
  (the one `nyx setup` and the console log use) at the detected colour depth: severity (high, medium
  and low each distinct at every depth including 16 colours, high the most prominent), hostnames,
  addresses and netblocks, URLs, HTTP status by class, yes/no and true/false values, dates and
  numbers. The confidence levels of `candidates.csv` are each distinct, and not in the severity
  colours. A column the viewer does not recognise is drawn uncoloured. Section headings and header
  rows are each distinct from data. A CSV row whose `current` cell is false is dimmed, except in
  `changes.csv`; TXT lines are never dimmed. With no colour (`NO_COLOR`, `TERM=dumb`) no colour or
  style escape sequence is written and the same structure reads through markers: `>` on the selected
  line, a mark on dimmed rows, the empty-tab marker of B10 and the fold markers of B18. (amended by
  D16)
- **B16.** Everything drawn from a file has terminal-acting characters removed, even when the file
  was changed after nyx wrote it, and so has every file name and directory name drawn, in the
  header, the chooser and the Other tab. A cell's leading `'` is not drawn when `=`, `+`, `-` or `@`
  follows it. A file that cannot be read, or a CSV that cannot be parsed, shows the problem in its
  section in place of rows, and the other sections work as usual.
- **B17.** The frame is drawn at once. While the files are still being read the notice row says
  `Working…`, and q and ctrl+c still quit.

### Folding

- **B18.** enter on a file section's heading folds it to the heading alone, and enter again unfolds
  it. Sections are unfolded when the viewer opens. The heading carries a marker that shows whether
  it is folded, and the two markers differ without colour.
- **B19.** enter on a CSV row unfolds its detail beneath it: every non-empty column of that row,
  including `current`, `first_seen`, `last_seen` and the columns hidden for width, as `name: value`,
  untruncated and wrapped to the width. A column nyx writes as a joined list (`hostnames` and
  `technologies`, joined with `;`, and the `found_by` of `urls.csv`, joined with `,`, are examples)
  is shown one item per line; every other value is shown whole, so free text that happens to hold a
  `;` or `,` (a page title, a DMARC or SPF record) is not split. The selection moves through a
  detail's lines like any others, so a detail longer than the screen can be read, and enter on the
  row or on any line of its detail folds it. enter on a TXT line does nothing.

### Help

- **B20.** `nyx --help` lists `view` with an example, `nyx view --help` describes the directory
  argument and names the `?` key, and `docs/output.md` gains a section `## Viewing the results` that
  describes the command, its tabs and its keys.

## Out of scope

- Grouping rows, fold-all keys and heading jumps (spec 2); filter, current-only, sort and reload
  (spec 3).
- Editing, deleting or exporting anything from the viewer.
- Reading the state database: the viewer shows the files as they are on disk.
- Mouse support and horizontal scrolling: row detail is how wide rows are read.
- A choice of colour themes: nyx's existing palette is already Dracula-based.
- The end-of-run summary, the console log and anything else that is not in an output file.
- An `-e <engagement>` flag, or defaulting to the configured `output_dir`: the viewer takes a
  directory and never reads the config, so a broken config cannot stop it.
- Placing the command under `nyx recon`: it is top-level, beside `nyx setup`.
- Requiring `.nyx/state.db`: the user guide tells people to share the output files without it.
- Hiding files the viewer does not know: they go in the Other tab, so nothing nyx wrote is invisible.
- Time limits for large files: wall-clock tests are fragile, so only responsiveness is specified.
- Abbreviated or shorter tab names to keep setup's 60-column minimum: the viewer asks for 80
  columns instead.
- Showing the spreadsheet-safety quote as it is on disk: the viewer shows the value as nyx observed
  it.
- A footer-only key display: the `?` key list covers the keys two footer lines cannot.

# Design

## External facts

- **Bubble Tea v2 key names** (`charm.land/bubbletea/v2`, go.mod v2.2.0): `KeyPressMsg.String()`
  gives `up`, `down`, `left`, `right`, `tab`, `shift+tab`, `pgup`, `pgdown`, `home`, `end`,
  `enter`, `esc`, `ctrl+c`, and the key's own text for a printable key (`?`, `q`, `j`, `k`).
  *From source* (ultraviolet `Key.String` returns `Text` for a printable key; its name table maps
  `KeyPgUp` to `pgup`, `KeyPgDown` to `pgdown`, `KeyHome` to `home` and `KeyEnd` to `end`) and
  *confirmed by existing code*: setup's `browseKey` and its tests use these strings. The module cache
  held v2.1.1's source. A model test pins each key the viewer uses.
- **Bubble Tea program options**: `tea.WithContext`, `WithoutSignalHandler`, `WithoutCatchPanics`,
  `WithColorProfile`, `WithWindowSize`, and `View.AltScreen`. *Confirmed by existing code*
  (`internal/setup/run.go`, `safe.go`).
- **`encoding/csv`**: with `FieldsPerRecord` 0 the first record sets the field count, and a record
  with any other count is `ErrFieldCount`. An empty input gives `io.EOF` on the first `Read`. Fields
  that contain `,`, `"` or a newline are quoted. *From docs* (Go standard library).
- **What `nyx recon` writes**: 27 files (`output.Default()`, `internal/recon/output/output.go:208`,
  with `findings.Files()`). Each CSV ends with `current,first_seen,last_seen`, changes.csv included;
  `current` is `true`/`false` and the dates are `YYYY-MM-DD`. A TXT file holds current rows only and
  gets no `'`. A CSV cell goes through `sanitize.Text` and then gets a `'` when it starts with `=`,
  `+`, `-` or `@` (`csvSafe`, output.go:198). A file with no rows is removed. *Confirmed by reading
  the code*. A test pins the tables of D3, D11 and D15 against `output.Default()`.

## Decisions

- **D1. Shared frame package (user).** Setup's stateless frame helpers move to a new
  `internal/term/screen`, which setup and the viewer both use:
  - the styled span line and `Fit`/`take` (cut at the end with `…`, styles applied after the cut);
  - `FitTail` (cut at the start with `…`), `Hints` (footer hints) and `Rule`;
  - `TabRow`: brackets and separators only. It takes each tab's label spans and an optional span
    that replaces a non-selected tab's closing blank. Each caller places its own markers and
    position (setup's `*`/`!` inside the tab, and its position on the tab row; the viewer's `∅`
    in the closing slot, and its `n/N` on the rule);
  - `TooSmall(msg, width)`;
  - `Profile(palette.Depth)`;
  - the panic-safe root, guard and `Safe` wrapper from `setup/safe.go` and `run.go`. They become
    generic over an inner model with `Init`, `Update`, `View` (content and cursor) and a
    `Scrub(string) string`: setup scrubs keys, and the viewer scrubs nothing.

  Setup's frames stay byte-identical. **Before moving any code**, add a golden test in
  `internal/setup` that scripts a session over every tab and dialog. It captures each full frame at
  `None`, `Color16` and `TrueColor`, and at widths 60 and 100. It must pass before and after the
  move, and it stays afterwards. The setup tests that build the unexported `root`, `guard`, `safe`
  and `panicMsg` move to `internal/term/screen`: `TestRoot_APanicInViewIsRecovered` and
  `TestSafe_ACommandsPanicBecomesAMessageThatRepanicsInUpdate` (run_test.go:274, :285).
  `gh_test.go:87`'s `opening` calls the new constructor.
- **D2. Packages.** `internal/viewer` holds the Bubble Tea model: frame, tabs, lines, keys, the
  chooser, the key list, column layout and colour roles. `internal/viewer/results` finds the
  results directory, and reads and parses the files into sections. It does file I/O and no
  terminal work. The model gets its reading through `viewer.Options.Read` (default
  `results.Read`), so a model test can block it or run it synchronously. `internal/cli/view.go`
  holds the command. CLAUDE.md gains a `viewer/` group in the package list and a flow sentence:
  `nyx view` skips the runner and the config, going `internal/cli/view.go` → `internal/viewer`
  (model) → `internal/viewer/results` (find, read, parse).
- **D3. One file table.** `results` owns the single ordered file→tab table: the 26 named files,
  the `risk-*.csv` rule in Findings and the Other rule. `Find` builds its known-name set from that
  table (the 27 names, since `storage-unattributed.csv` and the 10 named `risk-*` files count), and
  the viewer reads the tab names and order from it. A test in `results` imports
  `internal/recon/output` (test-only) and checks that every `output.Default()` name falls in
  exactly one of the first seven tabs.
- **D4. Command and check order.** `newViewCommand` is added to `newRoot` (`internal/cli/help.go`)
  after setup. It uses `Use: "view [directory]"`, `Args: cobra.ArbitraryArgs` and
  `RunE → inv.start(c, runView(...))`. `runView` works in this order:
  1. `inv.problems()`, then more than one positional argument is `INVALID_INPUT` with
     `Input{"argument": …}` and hint `nyx view --help`.
  2. Terminal: `d.StdinIsTTY() && inv.st.out.Terminal`, else `INVALID_INPUT`, message `nyx view
     needs a terminal for stdin and stdout`, hint `read the output files directly, or use nyx recon
     export for JSON lines`.
  3. `results.Find` on the argument, or `d.Getwd()`, made absolute. On failure it returns
     `clierr.NotFound`, with message `no nyx recon results in <dir>` (or `cannot read <dir>: <reason>`)
     and hint `run nyx recon, or give the directory that holds its results`.
  4. `viewer.Run`, wired as `runSetup` wires `setup.Run`: `In`/`Out`/`Env`/`Depth`/`WindowSize`,
     `OnProgram` setting `inv.beforeHardExit`, and the context. Signals therefore exit 130, 143 or
     129 through `Execute`, and a context error returns as setup's does.
- **D5. Dot-files (user).** `.csv`/`.txt` names that start with `.` are skipped everywhere. B10 is
  amended. Dot-named subdirectories are still looked at (B3 is unchanged).
- **D6. Find.** A directory is a results directory when one of these holds:
  - `os.Stat("<dir>/.nyx/state.db")` succeeds. The file is never opened.
  - `os.ReadDir` lists a known name for which `os.Stat` reports a regular file. Stat follows
    symlinks and excludes FIFOs and directories.

  `Find` returns one of three results:
  - the directory itself, when it is a results directory;
  - else its immediate subdirectories that are results directories (stat follows symlinked
    directories, and unreadable ones are skipped), in byte order of name. With one, the viewer opens
    it. With several, it shows the chooser;
  - else `NotFound`. A path that is missing or not a directory, or a directory that can't be read,
    is also `NotFound`.
- **D7. Reading.** Opening a results directory starts `Read` as a `tea.Cmd`, tagged with an open
  generation; a stale result (after esc back to the chooser) is dropped.
  - The notice row says `Working…` until the result arrives. Meanwhile every key acts on what is
    shown: tabs switch, and an empty body ignores movement and enter. q and ctrl+c quit, and esc
    acts as in B11.
  - `Read` checks the context between files.
  - Each open from the chooser reads again and starts fresh, with sections unfolded and selections at
    the top. Files are read in the tab table's order.
  - A file that `ReadDir` listed but that has gone by the time it is read (ENOENT) is treated as
    absent.
- **D8. Parsing.** A file is read whole.
  - **CSV:** `encoding/csv` with default `FieldsPerRecord`. A UTF-8 BOM is stripped from the
    first header name. Every header name and cell goes through `sanitize.Line`. A cell's leading
    `'` is then dropped when `=`, `+`, `-` or `@` follows it.
  - **TXT:** split on `\n`, with a trailing `\r` trimmed; the final newline does not make a line.
    Each line goes through `sanitize.Line`.
  - **Widths:** each cell's display width is measured once (`layout.Measure`).
  - **Errors:**
    - A read or parse error replaces the section's rows with one line, `cannot read: <reason>` or
      `cannot parse: <reason>`. The reason is the underlying error, without the path, sanitised
      (for example `permission denied`, or `record on line 12: wrong number of fields`). The heading
      then shows the file name and no count.
    - A 0-byte CSV is a section with `0 rows`, no header row and no lines.
  - **Names:** every file name and directory name drawn goes through `sanitize.Line`.
- **D9. Lines and selection.**
  - **Line slice:** each tab has a flattened slice of small refs `{kind, section, row, detail}`.
    The slice is rebuilt after a read, a fold, an unfold or a resize. Only the visible window is
    rendered.
  - **Selectable lines:** section headings, CSV rows, TXT lines and detail lines. The column header
    row, a problem line and the empty-tab message are drawn but not selectable.
  - **Position indicator:** `n/N` counts the selectable lines. It is shown when the tab's drawn
    lines exceed the body height. For example, a tab with one heading, a header row and 9 rows draws
    11 lines; in a 10-line body it shows `n/10`.
  - **Selection:** it is kept by identity and found again after each rebuild. If it is no longer
    shown, it falls back to the nearest shown ancestor (a detail line's row, then the row's section
    heading). A detail line's wrap index is clamped after a resize. Enter on a detail line folds
    the detail and selects its row.
  - **Scroll:** the scroll top changes only as much as it must to keep the selection visible. Each
    tab keeps its selection and scroll.
- **D10. Column layout.**
  - **Gutter and indents:** the gutter is 2 cells, the pointer and then the dim mark. Headings start
    at column 2 (`▾ scope.csv  3 rows`; `1 row` singular), and table rows at column 4. The table
    width is W = width − 4.
  - **Column widths:** a column's natural width is the widest of its header and cells, capped at
    ⌊W/3⌋. Columns are 2 cells apart, and `current` is never drawn.
  - **Hiding columns:** columns are added left to right while each fits at its capped width. Once
    one is hidden, room is reserved for `  +N columns` (`+1 column` singular) at the right end of
    the header row. The first column that does not fit is hidden, and so is every column after it.
  - **Only one column:** when only one column would be drawn, it is uncapped, up to W.
  - **Cutting:** a cell wider than its column is cut with `…` (`screen.Fit`).
- **D11. Row detail and list columns.**
  - **Layout:** detail lines start at column 6. They show `name: value` for every non-empty column,
    in file order, `current`, `first_seen` and `last_seen` included. Values are wrapped to the width
    with a hanging indent under the value's start. A list column gives one item per line: the first
    on the name's line and the rest aligned under it. Values keep their column's colour role.
  - **List columns:** `results` owns this table, file-qualified. Everything else is shown whole,
    including the free text in `risk-takeover detail` (joined with `"; "`), `spf`, `dmarc`,
    `title`, `banner` and `resolutions value`. Nothing in the Other tab is split. The lists and
    their separators:

    | Separator | File | Columns |
    |---|---|---|
    | `;` | ips.csv | `hostnames`, `provider`, `service`, `srv_ports` |
    | `;` | provider-hosts.csv | `provider`, `service` |
    | `;` | resolutions.csv | `source` |
    | `;` | open-ports.csv | `hostnames`, `source` |
    | `;` | web-services.csv | `technologies`, `tls_sans`, `insecure_cookies`, `version_disclosure`, `analytics_ids`, `pixel_ids`, `favicon_hash`, `copyright` |
    | `;` | email-posture.csv | `mx`, `dkim_selectors`, `mx_self_hosted` |
    | `;` | candidates.csv | `sources` |
    | `;` | code-mentions.csv | `hostnames` |
    | `;` | storage-unattributed.csv | `first_keys`, `generated_from` |
    | `;` | risk-storage.csv | `first_keys`, `referenced_by` |
    | `;` | risk-ports.csv | `hostnames` |
    | `;` | risk-eol-software.csv | `hostnames` |
    | `;` | risk-abusive-network.csv | `hostnames`, `drop_networks`, `drop_asn`, `networks`, `asn` |
    | `;` | risk-origin-exposure.csv | `found_by` |
    | `;` | risk-takeover.csv | `type` |
    | `;` | risk-certificates.csv | `type` |
    | `,` | urls.csv | `found_by` |
- **D12. Markers (user).**
  - `>`, the selection, is in gutter cell 1.
  - `·`, a dimmed row (exactly the rows B15 dims, so never a `changes.csv` row), is in gutter
    cell 2.
  - `▾` marks an unfolded heading and `▸` a folded one.
  - `∅` follows an empty tab's name. On a non-selected tab it takes the closing blank. On the
    selected tab it goes after `]`.

  With all eight tabs and seven empty markers, the tab row takes 77 cells, or 78 when the selected
  tab is empty.
- **D13. Frame, footer and key list.**
  - **Header:** `nyx view` (bold), two spaces, the results directory's base name, two spaces, then
    its absolute path through `FitTail`.
  - **Notice row:** `Working…`, or blank.
  - **Footer line 1:** `↑/↓ Move  ←/→ Switch tab  ? Keys`, then `esc Back` in a viewer opened from
    the chooser or `q Quit` otherwise.
  - **Footer line 2:** the keys for the selected line: `enter Fold` or `enter Unfold` on a heading,
    `enter Details` or `enter Hide details` on a CSV row, and `enter Hide details` on a detail line.
    It is blank on a TXT line or an empty tab.
  - **Size:** the minimum is 80×16, and the message is `Make the terminal at least 80×16`.
  - **Key list:** `?` replaces the body with the key list, and the footer becomes
    `↑/↓ Scroll  ?/esc Close`. It scrolls when it is taller than the body, and works in the chooser
    and the viewer alike.
- **D14. Chooser.**
  - **Header:** the same as the viewer's, but for the given directory.
  - **Body:** the tab row is blank, then the rule, then the subdirectory names (sanitised), each
    with `>` on the selection. The list scrolls.
  - **Footer:** `↑/↓ Move  enter Open  ? Keys  q/esc Quit`.
  - **esc from a viewer:** it returns with the same name selected.
- **D15. Colour roles.** A new foreground-only `palette.Viewer` group in `internal/term/palette`,
  built with `fgOnly` (the 256-colour value is derived from the RGB). Its roles and 16-colour codes:

  | Role | Colour | 16 |
  |---|---|---|
  | heading (bold) | setup's `name` | 1;96 |
  | header (bold) | white | 1;37 |
  | severity-high (bold) | Dracula red | 1;91 |
  | severity-medium | Dracula orange | 33 |
  | severity-low | Dracula cyan | 36 |
  | confidence-high | green | 92 |
  | confidence-medium | violet | 95 |
  | confidence-low | lavender | 37 |
  | host | blue | 94 |
  | address | pink | 35 |
  | url | cyan | 96 |
  | status-2xx | green | 32 |
  | status-3xx | blue | 34 |
  | status-4xx | orange | 33 |
  | status-5xx | red | 91 |
  | yes | green | 32 |
  | no | red | 31 |
  | date | grey | 37 |
  | number | amber | 93 |
  | faint | setup's faint | 90 |

  - **Severity:** low is cyan rather than the console log's yellow. At 16 colours, yellow and bright
    yellow look alike in Dracula terminal themes. Severity high, medium and low have different
    hues, and high is bold. Confidence uses none of the severity colours.
  - **Choosing a role:** the role is chosen by column name: severity for `severity`, confidence for
    `candidates.csv confidence`, host for `host`, `hostname`, `hostnames`, `name` and `target`,
    address for `ip`, `address`, `registrant_netblock` and `asn`, url for `url`, `final_url` and
    `redirect`, status for `status`, yes and no for `confirmed`, `self_hosted`, `hsts`,
    `directory_listing`, `public`, `in_scope`, `port_eligible`, `resolves`, `exists`, `listable`
    and `current` (yes/true and no/false; any other value, such as `unknown`, is plain), date for
    `first_seen`, `last_seen`, `tls_expiry`, `end_date`, `historical_first_seen`,
    `historical_last_seen`, `shodan_last_seen` and the four `*_updated` columns of
    `risk-abusive-network.csv`, and number for `port`, `evidence_count`, `spf_lookups`, `depth`,
    `object_count` and `size`.
  - **Mixed columns:** these take their role from the row's own type. `scope.value`,
    `candidates.value` and `resolutions.value` use the row's `type`: hostname or root gives host;
    cidr, netblock, asn, A or AAAA gives address. `changes.key` uses `kind`. Only `excluded.value`
    is classified by content: a `netip` address or prefix, or `AS\d+`, gives address; a name with a
    dot that is a valid hostname gives host; anything else is plain.
  - **Unrecognised values:** a column with no role, or a value its role doesn't recognise, is plain.
  - **Dimmed rows:** a dimmed row is drawn entirely in faint, with no column roles.
  - **The tables are tied to the code:** a test checks every (file, column) pair named in D11 and
    D15 against `output.Default()`'s columns, plus `current`, `first_seen` and `last_seen`.
  - **Palette sheet:** if `report.Sheet` lists foreground groups, Viewer is added there.
- **D16. No colour (user).** B15 is amended to forbid colour and style sequences only. The
  alternate screen and redraws stay. The test asserts that no `\x1b[…m` appears in the frames at
  depth `None`.
- **D17. Chooser esc (user).** In the chooser, esc closes the key list first, as in the viewer. B3
  is amended.
- **D18. esc never folds (user).** B11 stands as written.
- **D19. Help, completion, docs.**
  - **Help text:** `Short`, plus a `Long` that names the directory argument (default: the current
    directory; one level of subdirectories is searched) and the `?` key.
  - **Example:** `  nyx view\n  nyx view ./output/acme`.
  - **command_tree_test:** `command_tree_test.go:191`'s exemption of `nyx setup` from the
    "opening example has `--json`" rule is extended to `nyx view`.
  - **Completion:** `completion.go` gets a `"nyx view"` case. Its `ValidArgsFunction` completes
    directories for the first argument (`ShellCompDirectiveFilterDirs`) and offers nothing after
    it. `completion_test.go:81`'s top-level list gains `view`.
  - **User guide:** `docs/output.md` gains `## Viewing the results`, covering the command, the
    directory rules, the tabs and their files, the keys, and the read-only promise. README.md gets
    one line that links to it.
- **D20. No config, no lock, no network.** `runView` calls neither `loadSettings` nor
  `noteNoConfig`, opens no engagement, and imports no egress. The boundary test already forbids
  `net*` in the new packages.
- **D21. Unlisted types fall back to the value (user, settled after verification).** In a mixed
  column, a row whose type names no role in D15 (a `resolutions.csv` CNAME, NS or MX value, a
  `changes.csv` key of kind `candidate` or `excluded`) is coloured by the value's content, as
  `excluded.value` is. A file with no type column stays plain. Pinned by
  `TestRoles_AnUnlistedTypeFallsBackToTheValue`.
- **D22. `t.Chdir` tests and `nolint` (user, settled after verification).** CLAUDE.md now says a
  test that calls `t.Chdir` explains why it is not parallel in a comment, as the linter already
  exempts it and `nolintlint` rejects an unused directive; `emptyDir` tests keep the directive.

## Files

- New: `internal/term/screen/` (D1), with tests moved from `internal/setup/run_test.go`.
- Changed: `internal/setup/{view,style,run,safe,tabs}.go`, which use screen. They gain the golden
  frame test, written first, and `gh_test.go`'s `opening` changes.
- New: `internal/viewer/` (model, frame, tabs, lines, layout, detail, colour, chooser, keylist,
  run) and `internal/viewer/results/` (table, find, read, parse).
- Changed: `internal/term/palette/palette.go` (the Viewer group) and its tests, and
  `internal/recon/report/sheet.go` if it lists groups.
- New: `internal/cli/view.go`. Changed: `internal/cli/help.go` (`AddCommand`) and
  `internal/cli/completion.go`.
- Changed tests: `internal/cli/command_tree_test.go` and `internal/cli/completion_test.go`.
- New tests: `internal/cli/view_test.go`, `internal/cli/view_docs_test.go`, and a child-process
  signal test under `TestChildProcesses`.
- Docs: `docs/output.md`, `README.md` and `CLAUDE.md`.

## Tests

The harness tests (`internal/cli/view_test.go`) drive `cli.Execute` with scripted stdin,
`StdinIsTTY` and `WindowSize`. Before pressing content keys, they wait for a frame without
`Working…`. The model tests (`internal/viewer`) run `Read` synchronously, or block it, through
`Options.Read`. The external dependency is the file system; Bubble Tea is in-process. A crash
mid-way can leak nothing and leave nothing behind, because the viewer writes nothing and holds no
secret. Re-running is the same as the first run, because the viewer is read-only.

Each behaviour and the tests that pin it:

- **B1:** no argument opens the current directory, a test uses `t.Chdir` (not parallel, with a
  `//nolint:paralleltest` and the reason). One argument opens that directory. Two arguments give
  exit 2 `INVALID_INPUT`, with `--json` too.
- **B2:** these each open:
  - a directory with only `scope.csv`;
  - one with only `subdomains.txt`;
  - one with only `.nyx/state.db`, with every tab empty;
  - one whose only known name is a directory (`scope.csv/`), which is not a results directory;
  - a symlink to a known file.
- **B3:**
  - a results directory that has results subdirectories opens on itself;
  - one results subdirectory opens directly;
  - three give the chooser in name order (one has only `.nyx/state.db`), and an unreadable
    subdirectory is skipped;
  - the chooser scrolls with 20 entries in a 16-line terminal;
  - enter opens, and esc returns with the same name selected;
  - q, esc and ctrl+c quit;
  - with the key list open in the chooser, esc closes it.
- **B4:** a missing path, a regular file, an unreadable directory (chmod 000; skipped when run as
  root) and an empty directory each exit 3 `NOT_FOUND`. The message names the directory, the hint is
  as stated, and stdout shows no alt-screen sequence.
- **B5:**
  - not a TTY on stdin, and not on stdout, each exit 2 with the message and a hint that names
    `nyx recon export`;
  - `--json` gives the JSON error;
  - order: two arguments with no terminal gives the argument error, and no terminal with a missing
    directory gives the terminal error.
- **B6 (mutation check):**
  - an invalid config file and a missing one each still open;
  - after a session, a recursive listing of the directory, with mtimes and sizes, is unchanged,
    and `.nyx/state.db` is unchanged;
  - the harness's UDP/HTTP/TCP canaries see nothing;
  - the viewer opens while a test holds the engagement lock through `internal/flock`;
  - `results.Find` and `Read` are given a directory whose `state.db` has mode 000 and still work,
    which proves it is never opened.
- **B7:** after the first frame, a test rewrites `scope.csv` with more rows, and the frame's count
  is unchanged.
- **B8:** quit exits 0, and the output ends with the alt-screen leave sequence. A child-process
  test under `TestChildProcesses` checks that SIGINT, SIGTERM and SIGHUP give 130, 143 and 129.
- **B9:** model tests cover:
  - the six chrome lines;
  - the path cut at its start with `…`;
  - 79×16 and 80×15 show only the message, and growing to 80×16 restores the frame;
  - a resize redraws at the new width.
- **B10:**
  - tab and file order with every file present;
  - the `output.Default()` coverage test (D3);
  - Other appears only with an unknown file, in name order, and `._scope.csv` is not listed;
  - the `∅` marker on an empty tab and its body message;
  - the tab row fits 80 cells with all eight tabs, seven empty, at every selection;
  - the viewer opens on Scope.
- **B11:**
  - each movement key, wrapping, and pgup/pgdn/home/end;
  - n/N: 9 rows, a heading and a header in a 10-line body show `n/10`, and folded content is not
    counted;
  - each tab keeps its selection;
  - esc closes the key list, then returns or quits.
- **B12:** `?` opens the key list and `?`/esc close it. It lists every key from B11, B18 and B19.
  The footer always holds `? Keys`, and its second line changes with the kind of selected line.
- **B13:** heading counts (singular and plural; a header line is not counted), alignment across
  rows, and TXT one value per line.
- **B14:**
  - the third-of-body cap, and the single-column exception;
  - columns hidden from the right, with `+N columns` and `+1 column`;
  - `current` is never drawn, and `first_seen`/`last_seen` are hidden first;
  - CJK cells stay aligned;
  - `…` cuts.
- **B15:**
  - each role at `Color16`, `Color256` and `TrueColor` on a sample row of every file;
  - high, medium and low have different SGR at 16 colours, high is bold, and confidence shares
    none of their codes;
  - an unknown column is plain;
  - a non-current row is faint with `·`, but not in `changes.csv`, and a TXT line is never dimmed;
  - at `None`, no `\x1b[…m`, and `>`, `·`, `∅`, `▾` and `▸` are present.
- **B16 (mutation check):**
  - a cell, header name, TXT line, file name (in Other) and directory name (in the chooser and
    header) each containing ESC, CSI, OSC, BEL, bidi controls and a newline are drawn without them;
  - `'=1`, `'+1`, `'-1` and `'@x` drop the quote, and `'x` and a TXT `'=1` keep it;
  - an unreadable file (mode 000) and a CSV with a wrong field count show the problem in their own
    section only, while the other sections work and the heading shows no count;
  - a 0-byte CSV shows `0 rows`;
  - a BOM header is handled;
  - a file removed between listing and reading is absent.
- **B17:**
  - with `Options.Read` blocked, the first frame has the full chrome and `Working…`;
  - q, and ctrl+c, each quit while it is blocked;
  - esc back to the chooser then drops the stale result (the generation check).
- **B18:** enter folds and unfolds a section. The markers differ at `None`. Sections are unfolded
  at open.
- **B19:**
  - the detail lists every non-empty column, including hidden ones and `current`, `first_seen`
    and `last_seen`, and leaves out empty ones;
  - `hostnames` (`;`) and `urls.csv found_by` (`,`) are one item per line, and a `dmarc` value
    with `;` and a `title` with `,` stay whole;
  - long values wrap;
  - the selection moves through the detail lines, and a detail longer than the body can be scrolled
    to its end;
  - enter on a detail line folds and selects the row;
  - enter on a TXT line does nothing;
  - after a resize, the selection on a wrapped detail line is kept or falls back (D9).
- **B20:**
  - `nyx --help` lists `view` with its example;
  - `nyx view --help` names the directory argument and `?`, and fits in 80 cells
    (`TestHelp_EveryScreenFitsEighty` covers it);
  - a doc test reads `docPage("output.md")` and checks that `## Viewing the results` names the
    command, each tab and the keys;
  - completion offers directories.
- **D1:** the setup golden frames pass before and after the extraction, and the moved
  root/safe tests pass in `screen`.

The behaviours that get a **mutation check** in `/spec-develop` are B6 (read-only: nothing written,
no lock, no network, the state database never opened) and B16 (terminal-acting characters from
untrusted files).

## Conventions

- CLAUDE.md:
  - Australian English (`colour`, `sanitise`);
  - every test calls `t.Parallel()` first, except those that change directory, which say why;
  - only `internal/egress` does network I/O;
  - `cli.Execute` alone writes errors and picks exit codes;
  - the error and exit-code contract is stable (`NOT_FOUND` 3 and `INVALID_INPUT` 2 already
    exist);
  - conventional commit prefixes.
- Setup's frame conventions (`internal/setup/view.go`): styles are applied after the width cut, and
  the chrome is six lines.

## Handed to later specs

- **Spec 2:**
  - grouping (`results` keeps the parsed header, so a grouping column can be found);
  - group headings as a new selectable line kind in D9's refs;
  - `z`/`g`/`Z` and `[`/`]`.

  D9's fallback rule (nearest shown ancestor) is the one spec 2 needs when a group folds.
- **Spec 3:**
  - the filter, current-only, sort and `r` reload, which re-reads through `Options.Read` with a new
    generation;
  - the notice row's precedence;
  - the fuller esc chain (D18 leaves it as B11).

# Follow-ups

Decisions (settled after verification):
- Hostnames in mixed columns of unlisted types: coloured by content (D21).
- CLAUDE.md's rule for non-parallel `t.Chdir` tests: reworded (D22).

Deferred work (now in `docs/todo.md`):
- Emoji with U+FE0F measured as one cell (B14): under Suspected bugs.
- Doc tests and links that read the removed `docs/configuration.md` and `docs/commands.md`: under
  Suspected bugs.
- Column semantics declared once beside the writer; the dimming rule moved into `results`; the
  engagement's state path shared; refactors blocked only by frozen tests: under Architecture.

Manual steps:
- Run `go test ./internal/cli/ -run 'TestChildProcesses/ViewOnAPty' -count=1` (or the whole
  `TestChildProcesses`) on Linux, where the pty signal test for `nyx view` (SIGINT, SIGTERM and
  SIGHUP give 130, 143 and 129) runs; it is skipped on macOS and was not run here.

# Implementation

## Develop

Base commit: e036289dda2d88a976522dc65fb63dd5806637b6

Failing before the change: `go test ./... -count=1` fails the same 20 doc tests in `internal/cli`
on the base commit and with the change (identical lists; for example
`go test ./internal/cli/ -run 'TestSetup_DocsDescribeTheCommand|TestDNSDocs_SetupKeepsTheDNSSettings|TestThreatDocs_SetupPage' -count=5`
fails 5/5 on each side). They read `docs/configuration.md` and `docs/commands.md`, which e036289
removed. Added to `docs/todo.md` under Suspected bugs.

Frozen test files (staged): `internal/setup/frames_golden_test.go` and
`internal/setup/testdata/frames/*`, `internal/term/screen/{frame,root}_test.go`,
`internal/viewer/results/{find,helpers,parse,read,readonly,table}_test.go`.

External fact checked: the Dracula Classic palette (https://draculatheme.com/spec) gives red
`#FF5555`, orange `#FFB86C` and cyan `#8BE9FD`, used for the three severity roles.

Frozen test changed with the user's agreement: `TestView_TwoArgumentsExitTwo` and
`TestView_ChecksInOrder` checked `hasInput("argument")` on a human-mode error, which the harness
never fills (only the JSON branch parses `input`). They now check it only under `--json`, and
`ChecksInOrder`'s two-argument case runs with `--json`. The plain-help goldens `help-root.txt` and
`help-help.txt` were regenerated: the only change is the `nyx view` example and command block.

Frozen tests changed with the user's agreement (step 7, viewer model):
`TestTabs_EightTabsFitEightyColumns` measured the tab row after trimming trailing blanks, so it lost
the last tab's closing blank; it now measures the row as drawn. `TestLayout_WideCharactersStayAligned`
looked up "note" in a section named `notes.csv` (the heading matched first); the fixture is now
`wide.csv`. `TestView_OpensAResultsDirectory/only subdomains.txt` waited for a Hosts-tab host while
the viewer correctly opens on Scope; it now waits for Scope's empty-tab message and presses → first.
`TestView_ChangesNothingAndContactsNothing` looked for every visited file name whole in the raw
output stream, which Bubble Tea's cell-diffing renderer does not guarantee; the name check is gone
(every file is read once at open, so tab visits add no reads) and the detail check stays. The
worker's `tea.ClearScreen` on each tab switch, added only for that check, was removed with it.

How it was built:
- **Frame extraction (D1).** The setup golden test (`frames_golden_test.go`: one session over
  every tab, mode and dialog at None/Color16/TrueColor and widths 60/100) passed before any code
  moved and passes unchanged after. `internal/term/screen` holds `Line`, `Fit`, `FitTail`, `Hints`,
  `Rule` (with a right-hand end for `n/N`), `TabRow`/`Tab.Mark`, `TooSmall`, `Profile`, and the
  panic-safe generic `Root`, `Safe` and `Run`. Setup's model gained exported `Init`, `Update`,
  `View` and `Scrub`. The two root/safe tests moved to `screen`.
- **`internal/viewer/results`** (table, find, read, parse): the one ordered file→tab table,
  `Find`, `Read` (with an unexported `read(ctx, dir, afterList)` test hook) and `ListSeparator`.
  Tested directly against temporary directories (`find_test.go`, `parse_test.go`,
  `read_test.go`, `readonly_test.go`, `table_test.go`, the last tying the tables to
  `output.Default()`).
- **`internal/viewer`**: the model, chooser, key list, column layout, detail and colour roles, with
  `palette.Viewer`. Model tests drive `newModel` directly with `results.Results` values and
  `Options.Read` run synchronously or blocked; `colour_test.go` runs every `output.Default()` CSV
  through the model at each depth. The palette sheet golden
  (`internal/cli/testdata/plain/palette-sheet.txt`) gained the `viewer` group.
- **`nyx view`** (`internal/cli/view.go`): wired as D4; harness tests in `view_test.go` drive
  `cli.Execute` with scripted keys; the pty signal test (`view_pty_linux_test.go`) is Linux-only,
  like setup's, and was not run on this macOS machine. Docs: `docs/output.md`
  `## Viewing the results`, a README line, and CLAUDE.md's package list and flow.

Choices the design left open: the NOT_FOUND error carries `Input{"directory": …}`; a `Getwd`
failure exits 3 with `cannot find the current directory: …`; the empty tab says `No files were
written for <tab>.`; the header row's names are one bold span; Read leaves out any entry that does
not stat as a regular file, named ones included; Other is dropped when all its files vanish between
listing and reading; `NotFoundError.Error` sanitises the directory.

Mutation checks (each edit made by hand, the tests run, the file restored by hand):
- B16: removing `sanitize.Line` from CSV cells (3 tests fail), from header names (2), from TXT lines
  (1), from file names (1, the Other-tab test), from the chooser's names and from the header's
  directory (1 each, `TestChooser_NamesAreDrawnWithoutTerminalControls`); never dropping the
  spreadsheet quote (1).
- B6: opening `.nyx/state.db` instead of stat-ing it (`TestFindAndRead_WorkWhenTheStateDatabaseCannotBeOpened`);
  writing a file in `Read` (3, including `TestView_ChangesNothingAndContactsNothing`); loading the
  config file in `runView` (`TestView_OpensWhateverTheConfigFile`); taking the engagement lock in
  `runView` (4 view tests).
- After simplify, `Find` stat-ed `.nyx/state.db` before listing a subdirectory, so a subdirectory it
  could not list was offered as a choice, against D6. Fixed, with
  `TestFind_AnUnlistableSubdirectoryWithAStateDatabaseIsSkipped`, which fails on that ordering.

Intermittent under load: `TestChildProcesses/GHTokenCrashInJobTx` failed once in `make test` (the
fake gh timed out after 15 s), then passed in two more `go test -race ./internal/cli/` runs.
`go test ./internal/cli/ -run 'TestChildProcesses/GHTokenCrashInJobTx' -count=10 -race` fails 0/10
with the change and 0/10 on the base commit. Added to `docs/todo.md`.

## Known limitations

- B19 / B14: a name or value wider than the body with no spaces is split by cell width in a
  detail line.
- B16: two Other-tab names that sanitise to the same text show as two sections with the same
  heading. A header name keeps a leading `'` before `=`, `+`, `-` or `@` (only cells drop it).
- B6: that the state database is never opened is proven only where opening it would fail (mode
  000) or leave a trace; a read that ignored its error and changed nothing would not be seen.
- B8: the SIGINT/SIGTERM/SIGHUP exit codes are tested on Linux only (pty), as for `nyx setup`.
- B14: `layout.Measure` counts an emoji written with U+FE0F as one cell (see Follow-ups).

## Simplify

Applied (by a worker, behaviour unchanged): `screen.PaintIn`/`StrongIn` for any palette group; one
scrubbed-panic helper shared by screen's root and setup; one cli helper for the window size and the
`OnProgram` hook of setup and view, and view.go's unreachable error fallback removed; one exported
cut helper behind the viewer's cell cut and detail splitting, and cell padding through
`layout.PadRight`; derived and redundant viewer state removed; one movement helper and one
keep-in-view helper; each section's natural widths and styles computed once, with relayout split
from flatten; `results` filters by name before stat and avoids redundant stats; `dnsname.IsHostname`
shared by `layout` and the viewer; setup's role names as `screen` constants.

Skipped, and why (each now under `# Follow-ups`):
- Frozen tests pin them: embedding `screen.Options` in `viewer.Options`/`setup.Options`
  (`Options{Width: …}` literals); renaming setup's `viewCursor`/`update`/`scrub` to the interface
  names; unexporting `screen.Safe`/`Err`/`Profile` and flattening `guard` into `Root`; moving
  `roleColumns()` into the test; the test-helper copies (`startView` of `startSetup`, the viewer's
  `sgr` of `fixture.SGR`, `viewSession.run`'s timeout of `execRootTimeout`).
- Larger than this spec: declaring each output column's list separator and kind (host, address,
  date, …) and the inverse of `csvSafe` beside the writer in `internal/recon/output`, so the
  viewer's `listTable`, colour tables and `cleanCell` derive from it; moving the "dim a row whose
  `current` is false, except in changes.csv" rule from the frame into `results`; sharing the
  engagement's `.nyx/state.db` path with `engagement`.
- Not material: per-frame style lookup (about 100 µs a frame).

# Verification

## Result

The implementation is the 83 files that differ from e036289 (after `git add -N` on seven untracked
files: `internal/knowledge/dnsname/ishostname_test.go`, `internal/term/screen/{helpers_test,move,roles}.go`,
`internal/viewer/results/{fixedtabs,unlisted}_test.go` and `internal/viewer/shape_test.go`). The frozen
test files are unchanged since they were staged. `go build`, `make lint` (0 issues) and `go vet` for all
four targets pass; `go test` passes in every changed package except the 20 `internal/cli` doc tests that
also fail on the base (the same list as `## Develop` gives). Besides reading the code, the model was run
by hand over a real 21-file results directory at 100×30 (every tab, a detail on each, 200 page-downs):
reading took about 20 ms and paging about 30 µs a key.

The goal is met: one full-screen viewer shows every output file as aligned, coloured tables in themed
tabs, framed and operated like `nyx setup`.

- **B1–B5 (opening):** met. `view [directory]` is top-level after setup; two arguments, no terminal (on
  either side) and the check order give exit 2 as designed; a missing path, a file, an unreadable or empty
  directory give exit 3 `NOT_FOUND` naming the directory, with nothing drawn. `Find` follows D6 (stat of
  `.nyx/state.db`, a known name that stats as a regular file, one level of subdirectories in byte order,
  unlistable ones skipped). Checked by hand with the built binary too.
- **B6–B8 (read-only, read once, quit):** met. `runView` loads no config, opens no engagement and takes
  no lock; `results` only lists, stats and reads the `.csv`/`.txt` files, once per open. Quit is exit 0
  through `screen.Run`, with setup's signal wiring (`fullScreen().OnProgram`). The signal exit codes are
  tested on Linux only (Known limitations).
- **B9–B12 (frame and movement):** met. Header, tab row, rule with `n/N`, body, notice and two footer
  lines; 80×16 minimum; the eight tabs in D3's order from the one table, `∅` on an empty tab; every key of
  B11 with wrapping tabs, the esc chain, per-tab selection and scroll; `?` key list.
- **B13–B16 (content):** met, with one correction (below). Counts, alignment in cells, the third-of-body
  cap and the single-column exception, `+N columns`, `current` never drawn, the colour roles of D15 at each
  depth, dimmed non-current rows except in `changes.csv`, no SGR at `None`, sanitising of every cell,
  header, line, file and directory name, the spreadsheet quote, and per-section problems. A TXT heading
  counts `lines` rather than `rows`, which reads naturally and still gives the count.
- **B17 (Working…):** met; reads run as a command tagged with a generation, and a stale one is dropped.
- **B18–B19 (folding and detail):** met, with the limitation already listed (an unspaced value wider than
  the body is split by cell width).
- **B20 (help and docs):** met: root help and `nyx view --help`, completion of directories,
  `## Viewing the results` in `docs/output.md`, the README link and CLAUDE.md's package list and flow.
- **External facts:** the Bubble Tea key names were confirmed in the pinned ultraviolet source
  (`v0.0.0-20261125122737-8ed499892fb4`, `key.go`: `pgup`, `pgdown`, `home`, `end`, `enter`, `esc`, and
  `Key.String` returning a printable key's text).

Corrected during verification:
- **B15:** in a mixed column, a row whose type is an address but not one of D15's literal names was drawn
  plain: every `changes.csv` row of kind `address` (3,168 of them in the sample directory) and the
  `A-historical`/`AAAA-historical` rows of `resolutions.csv`. `roleOfType` (`internal/viewer/colour.go`)
  now gives them the address role, and `TestRoles_StatusLevelsTypesAndContent` in `more_test.go` pins it.

## Code review

`/code-review high --fix` over every file that differs from the base found no correctness bugs.
Three nits: the user guide and `nyx view --help` said a row's detail shows every column, but empty
ones are left out (fixed: "every non-empty column"); hostnames of record types and change kinds D15
does not list were drawn plain (settled as D21 and fixed); and CLAUDE.md's `//nolint:paralleltest`
rule cannot be followed for a `t.Chdir` test (settled as D22). It ruled out a hang on a named pipe
in the directory, and checked the stale-read generation, selection restore and column cuts.


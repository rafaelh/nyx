# Spec: Notes from the CLI

## Goal

An AI agent with shell access to nyx can use the CLI alone to record what it learns about an
engagement's assets, technologies and findings as notes. It can also read back notes left by the
user or by other agents. The user sees these notes in `nyx view` the same way as notes they wrote
themselves. Done when an agent's note on an IP, written from the CLI, shows in `nyx view` on that
IP's rows and in `nyx recon asset` for that IP, and a second agent note on the same IP is added
after the first without changing it.

Depends on: `done/2026-12-spec-viewer-notes-1.md` and `-2.md` (notes, their kinds, how values
compare and where notes show) and `done/2026-12-spec-agent-reference.md` (the query commands, the
agent guide and their output rules).

## Behaviours

**B1 Write.** Given an engagement, a kind, a value of that kind and some text, nyx adds the text
to that value's note.

- The kind is always named, never guessed. It is one of the kinds the viewer supports: hostname,
  IP, IP:port, URL, finding (by category and asset), technology (name, plus version when one is
  known), ASN or netblock.
- If the value has no note, nyx creates one. If it has a note, nyx adds the new text after the
  existing text, separated by a blank line, and leaves the existing text unchanged. Either way the
  last-changed time is updated.
- Values match the way the viewer compares them, so `WWW.Example.com` finds the note on
  `www.example.com`.
- A new note records the value in nyx's usual form. Appending to or replacing an existing note
  keeps its value as already written.
- The text is given as an argument or, when there is none, on stdin. nyx stores it the way the
  viewer's editor does: line endings become line breaks, a tab becomes four spaces, and other
  control and bidi characters are dropped (amended by D7).

**B2 Replace and delete.** When asked explicitly, nyx replaces a note's text instead of appending
to it, or deletes the note. Replacement text is given in the same way as in B1. Deleting a value
that has no note succeeds and says there was none.

**B3 Refusals.** nyx refuses a write and changes nothing when:

- the value can't be parsed as its kind;
- the text is empty or only white space, before or after it is cleaned (amended by D7);
- the text isn't valid UTF-8;
- the notes file can't be read cleanly, in the cases where the viewer refuses to save. nyx names
  the problem and its line.

The value doesn't have to appear in the results.

**B4 Safe alongside other writers.** A CLI write gives the same guarantees as a save in the
viewer:

- Only that note changes. Every other note keeps its text, order and layout, and entries of
  unknown kinds are kept.
- It works while `nyx recon` runs on the engagement or `nyx view` has it open.
- Two writes appending to the same note at the same moment both keep their text.
- An interrupted write leaves the old file or the new one, never a mix.

**B5 List notes.** nyx lists an engagement's notes, or the note for one value. Each note shows its
kind, value, last-changed time and text, in the order the viewer's Notes tab lists them. Entries of
unknown kinds are listed as unknown. If parts of the notes file can't be read, the list reports
those problems next to the notes it could read. A value with no note gives an empty result and
exits 0.

**B6 Notes in queries.**

- `nyx recon asset` shows the note on the asset's own value and on the own value of each item it
  lists:
  - each resolved name or address;
  - each IP:port;
  - each URL;
  - each technology, by name and version, or by name alone where no version is known;
  - each finding, by category and asset.
- `nyx recon findings` shows each finding's own note.
- For each finding, both commands show the value that names it for a note, in the form the write
  (B1) accepts.

**B7 Output contract.** The new commands, and the note text in B5 and B6, follow the
agent-reference rules:

- results go to stdout and errors to stderr;
- `--json` prints JSON whose field names stay stable;
- control characters are cleaned up but line breaks are kept, and configured API keys are
  redacted;
- an unknown engagement exits 3, and other failures use nyx's existing exit codes.

**B8 Docs.** `nyx help agent` explains how to read and write notes. It says that:

- appending keeps other people's text;
- a technology note with no version applies only where no version is known;
- notes are context and never widen scope, because they can quote data from targets.

Help, the docs and CONTEXT.md no longer say that notes are written only in `nyx view`.

## Out of scope

- Notes in `nyx recon export`.
- Marking who wrote a note or an appended part. The user chose no marking.
- `nyx recon scope` showing notes.
- Editing notes in `$EDITOR`.
- Writing or listing notes in a folder that isn't an engagement in the output directory, such as
  a shared copy of the files.
- The preamble of a new notes file. It keeps saying `nyx view` writes the file, and existing
  preambles are never changed (user's choice).
- Completing kind words in the shell.
- The text of an entry of unknown kind in the list. It is listed without text, as the Notes tab
  lists it.

# Design

## External facts

- **cobra v1.10.2 returns `flag.ErrHelp` for a command with no `Run`/`RunE` before it validates
  args**, so a non-runnable group prints help and exits 0 on a bare or mistyped verb. *Confirmed
  from source* (cobra `command.go:955-968`), by a code explorer. Drives D2.
- **`flock(2)` locks belong to the open file description**, so two opens in one process contend.
  *Confirmed live*: `go test -race -run TestSave_Concurrent -count=3 ./internal/viewer/notes/` passes.
  Drives the in-process concurrency test.
- **pflag reads an argument that starts with `-` as flags unless it comes after `--`.** *From docs*,
  the standard pflag behaviour that nyx's other commands already rely on. Drives D7's hint.
- **`weburl.NormaliseURL` refuses a URL with no `http`/`https` scheme or no host**, so it refuses
  `www.example.com`. *Confirmed from source* (`internal/knowledge/weburl/weburl.go:17-46`).

## Decisions

**D1 (user) Commands.** A `nyx recon notes` group with four verbs:

- `nyx recon notes list -e E [<kind> <value>]` (B5)
- `nyx recon notes add -e E <kind> <value> [text]` (B1)
- `nyx recon notes replace -e E <kind> <value> [text]` (B2)
- `nyx recon notes delete -e E <kind> <value>` (B2)

Each verb takes `--output-dir`, `--config` and the shared `--json`, as the query commands do
(`internal/cli/recon_query.go:62-89`). The kind and value are two arguments. A finding's value is one
quoted argument: `finding "ports 203.0.113.7:443"`. The kind word is one of `notes.Kind`'s words,
read ignoring case. `unknown` isn't a kind. Text is at most one more argument. More than one gives
INVALID_INPUT: "quote the text as one argument". With no text argument, `add` and `replace` read
stdin (D7). `delete` takes no text.

**D2 (codebase) `nyx recon notes` is runnable.** Its `RunE` returns INVALID_INPUT naming the four
verbs, with the hint `nyx recon notes --help`. A bare `nyx recon notes` says a verb is missing, and
`nyx recon notes bogus` says the verb is unknown. `unknownCommand` hard-codes the hint `nyx --help`
(`classify.go:309-314`), so override it as `help.go:90-91` does. The group has `Args:
cobra.ArbitraryArgs` and an explicit local `-h`, as `recon_query.go:85` has, so its help gets a
`Flags:` block. A non-runnable group would print help and exit 0 on a typo (External facts).
`completion.go` adds the verbs to the case for `nyx recon list`, `scope` and `asset`
(`noFiles` plus `dirValues(c, "output-dir")`), and a case for the group.

**D3 (user) Notes are inline in the query JSON (B6).**

- `query.AssetView` gains `notes`, the notes on the asset's own value.
- `query.AssetEntry` gains `notes`, the notes on the entry's own values (D5). It is always `[]` for
  providers.
- `query.Finding` gains:
  - `note_value`: `{"kind": "finding", "value": "<category> <asset>"}`, or `null` when the finding
    has no asset with a key;
  - `notes`: the finding's note, 0 or 1 of them.
- A note is `{"kind", "value", "changed", "text"}`. `changed` is the parsed time as RFC 3339, or
  `null` when it has none. `text` keeps its line breaks.
- `notes` is a list everywhere, so an agent reads one shape.
- No existing field changes. The verdict already has `note` (`query/verdict.go:33`), and the recon
  envelope has procedure `notes`. The new keys are `notes` and `note_value`, and docs/output.md says
  they differ from those.

**D4 (user) A problem in `notes.md` gives exit 7 (PARTIAL) in `notes list`, `asset` and
`findings`.**

- The readable notes are still shown.
- Each problem is an entry in `meta.errors`: code INVALID_INPUT, message `notes.md line N: …`.
  The final error is PARTIAL, unless the answer already has a final error.
- When `notes.md` can't be read (permission, or not a regular file):
  - `asset` and `findings` treat it the same way: an entry in `meta.errors`, and PARTIAL;
  - `notes list` returns a plain error (UNEXPECTED, exit 1), because it has nothing to list.
- A missing `notes.md` means no notes and no problem.
- `scope` doesn't read notes.
- A write refused for a problem in the file is not partial. It is INVALID_INPUT (D8). The user's
  question named only the three reading commands.

**D5 (judgement) The own values of each item (B6),** worked out in `internal/recon/query`:

| Item | Own values |
|---|---|
| the asset | hostname `it.Host`, IP `it.Addr`, or URL `it.URL` |
| Resolutions entry | each of the entry's `Assets` that `notes.Classify(v, "")` gives as a hostname or IP |
| Open ports entry | `open-ports.csv` `ip` and `port` as IP:port |
| Web services entry | the row's `url` as a URL |
| Technologies entry | `technologies.csv` `technology` and `version`, or the name alone when `version` is empty, as `results.technologyOf` makes it (exported) |
| Providers entry | none |
| finding from a risk row | `results.FindingOfRow(sec, row).Value`, the viewer's own finding value |
| storage-unattributed finding | `storage <url>` when the record has a URL (`query/findings.go:191`, built from records, not rows) |

Implied values are not included, so a URL entry doesn't show its host's note. Notes are matched by
`notes.Key`, the viewer's comparison (viewer-notes-1 D8).

**D6 (judgement) The `notes` package API.** `internal/viewer/notes` stays where it is. `query`
already imports `viewer/results`.

- `ParseKind(word) (Kind, bool)`: `kindOf`, exported.
- `NewValue(kind, text) (Value, error)` is the value in nyx's usual form, or the reason it isn't a
  value of that kind:
  - hostname: `dnsname.Normalise`;
  - IP: the canonical `netip` form;
  - IP:port: `ipaddr.OfPort`, then `AddrPort.String()`;
  - ASN: `input.ParseASN`;
  - netblock: the masked prefix;
  - technology: the name or `name:version`, trimmed, keeping case;
  - finding: the known category in lower case, then the asset in canonical form by category
    (viewer-notes-1 D9):
    - takeover: a normalised hostname, else the bucket label as given;
    - web-posture, certificates and sensitive-paths: `Origin`;
    - email: hostname;
    - ports: IP:port;
    - eol-software: IP:port, else `Origin`;
    - origin-exposure: `<host> <addr>`;
    - abusive-network: IP;
    - storage: the URL from `NormaliseURL` when it normalises, else as given;
  - URL: the URL from `weburl.NormaliseURL`.

  It refuses a value that holds CR or LF, isn't valid UTF-8, or changes under `sanitize.Text`
  (an escape or bidi control would otherwise reach a heading).
- **A URL that doesn't normalise.** The viewer keys any URL text exactly (`key.go:151-159`), so a
  note on such a URL can exist. The CLI refuses one only when it would create a note: `add` or
  `replace` with no existing entry. `list`, `delete`, and `add` or `replace` on an existing entry
  accept any text that has a key. The verb asks `notes` whether the entry exists and creates it only
  when `NewValue` accepts the URL. `Update` takes a flag that refuses to create the entry, so the
  check and the write happen under one lock.
- `Read(dir) (File, error)`: `results.readNotes` moves here unchanged, with its stat, its refusal of
  a file that isn't regular, and its messages. `results` calls it.
- `(File) Ordered() []Listed`: the Notes tab's order (viewer-notes-2 D7 and D18). `results.NotesTab`
  uses it.
- `Update(ctx, UpdateRequest{Dir, Value, Op, Text, Now, Rename}) (Entry, Outcome, error)`.
  - `Op` is Append, Replace or Delete. `Outcome` is Created, Appended, Replaced, Deleted, Unchanged
    or Absent.
  - Save's body becomes a shared `apply` that runs a `decide(cur Entry, exists bool) (text string,
    err error)` under the directory lock. Save passes its snapshot check as `decide`. Update passes
    append, replace or delete.
  - **Append** computes the new text from disk under the lock: `cur.Text + "\n\n" + text`, or `text`
    alone when `cur.Text` is empty (a hand-written heading with no text, `format.go:213`). This gives
    B4's concurrent appends.
  - An existing entry is re-rendered with its value on disk, `cur.Value`, so "keeps its value as
    already written" (B1) holds. This applies to the viewer's Save too. No test asserts that the
    heading is rewritten. The kind word is still written in its usual form (`format.go:283`).
  - Replace with the same text writes nothing (Unchanged). Delete with no entry writes nothing
    (Absent).
  - Empty text for Append or Replace is refused before the lock is taken.
- `apply` refuses a `notes.md` that isn't a regular file, rather than opening it (a named pipe would
  hang). That settles the `docs/todo.md` item "Saving a note opens any `notes.md`", which is removed.
- The lock-timeout message becomes "another nyx is saving notes.md". No test asserts the old text.

**D7 (user: cleaning; judgement: the rest) Text input.**

- **Stdin.** It is read only when no text argument is given.
  - When `StdinIsTTY()` is true, the verb gives INVALID_INPUT ("give the text as an argument or on
    stdin") instead of waiting.
  - Otherwise it reads in a goroutine and selects on `ctx.Done()`, as `readLines` does
    (`lookup.go:53-95`), so a pipe left open can't hang the command.
  - Stdin is capped at 1 MiB, and more is INVALID_INPUT.
- **Checking and cleaning.** Invalid UTF-8 is checked on the raw text (B3). The text is then cleaned
  as the viewer's paste cleans it, and text that is empty after cleaning is refused (B1 and B3
  amended):
  - `\r\n`, `\r`, U+2028 and U+2029 become `\n`;
  - a tab becomes four spaces;
  - other control and bidi characters are dropped.

  The mapping moves from `screen.Area.Paste` (`internal/term/screen/area.go:90-104`) into a
  `sanitize` function that both use.
- **Text that starts with `-`.** A Markdown bullet such as `- port 22 open` is read by pflag as
  flags. The verbs' flag error adds the hint "put -- before the text, or pipe it on stdin".
  `nyx help agent` says the same.

**D8 (codebase) The write path opens no state database.**

- It calls `input.EngagementName` and `probeEngagement`, as the queries do. An unknown engagement
  exits 3, and a folder that isn't an engagement exits 2. Then it calls `notes.Update`.
- It works during a run, because the directory flock never contends with the run locks
  (viewer-notes-1 D12). It works with the viewer open, because the viewer's snapshot check sees the
  CLI's change.
- `Now` is `inv.d.Clock().In(inv.d.Location)`, as the viewer's save uses (`view.go:114`), written to
  the second.
- Errors:

| Cause | Code (exit) |
|---|---|
| a bad kind, value, text or argument count (collected in `clierr.Problems`, so all are reported together) | INVALID_INPUT (2) |
| a problem in `notes.md`: names the first problem and its line, hint `nyx recon notes list -e E shows every problem` | INVALID_INPUT (2) |
| the lock wait timed out | LOCKED (1) |
| `notes.md` can't be read, or the write fails | UNEXPECTED (1) |
| a signal | the context's cause |

**D9 (judgement) Output** goes through `inv.writeAnswer`, which cleans and redacts.

- **Meta.** `list` has `{engagement, count, errors}`. The writes have `{engagement}`.
- **List data** is `{"notes": [...]}` in `Ordered` order. An entry of unknown kind is
  `{"kind": "unknown", "value": <heading>, "changed", "text": ""}`. A list for one value has 0 or 1
  notes, and exits 0 when it has none.
- **Write data** is `{action, kind, value, note}`.
  - `action` is `created`, `appended`, `replaced`, `deleted`, `unchanged` or `none`.
  - `kind` and `value` are the note's value as stored: its value on disk, or the new value's usual
    form.
  - `note` is the note as it now is, or `null`.
- **Text output.**
  - A write prints one sentence, such as "Added to the note on IP 203.0.113.7." or "There was no note
    on IP 203.0.113.7, so nothing was deleted.", then the note.
  - A list prints `Engagement: E`, then any problems, then each note as
    `<kind> <value> (changed <time>)` with its text indented. When there are none, it prints
    "No notes." or "No note on <kind> <value>.".
  - `asset` and `findings` print each item's notes indented under its line, as
    `note on <kind> <value> (changed …):` followed by the text.
  - Every finding with a note value also prints `note value: finding <category> <asset>` under its
    line, so text mode shows B6's value too.

**D10 (codebase) Line breaks in JSON (B7).** `cleanJSON` cleans every string with `sanitize.Text`,
which drops `\n` (`clean.go:16,113`). The cleaner tracks where it is. It cleans with `cleanLines`,
which keeps `\n`, still strips controls and redacts, only a `text` string directly inside an object
that is an element of a `notes` array or the value of a `note` key. The rest is cleaned as now. A
`text` column in an asset row's `row`, or a `text` key anywhere else, is not affected.

**D11 (judgement) How queries read notes.** `runEngagementQuery` reads `notes.Read(dir)` once,
outside `db.View`, and passes the result in `query.Options.Notes`. The model indexes it by key. One
helper, which `asset` and `findings` call and `scope` doesn't, adds the notes problems to
`meta.errors` and sets PARTIAL. The read takes no lock, because notes.md is replaced by an atomic
rename, so a reader sees the old file or the new one.

**D12 (clear) Docs (B8).**

- `nyx help agent` gains a Notes section and lists the notes commands. It covers:
  - how to list, add, replace and delete a note;
  - that adding keeps other people's text;
  - that a technology note with no version applies only where no version is known;
  - that notes are context and never widen scope, because they can quote target data;
  - `--` or stdin for text that starts with `-`.
- docs/output.md, "Querying an engagement": the commands table, the exit table, and the envelope
  fields `notes` and `note_value`, noting that `notes` here isn't the recon envelope's procedure
  notes. The writes take a short lock and write `notes.md`, unlike the queries.
- docs/output.md, "Notes": a part on notes from the command line.
- `CONTEXT.md`: the Note entry.
- `docs/architecture.md`: `viewer/notes` is written by both the viewer and the CLI.
- The Long help in `internal/cli/view.go` and its golden.
- `README.md`, if it says notes are written only in the viewer.
- The preamble doesn't change.

## Files

- `internal/viewer/notes`:
  - `kind.go`: `ParseKind`;
  - a new `value.go`: `NewValue`;
  - `save.go`: `apply`, `Update`, the regular-file check and the lock message;
  - a new `list.go`: `Ordered`;
  - a new `read.go`: `Read`.
- `internal/viewer/results`:
  - `read.go`: uses `notes.Read`;
  - `notestab.go`: uses `Ordered`;
  - `offers.go`: exports `technologyOf`.
- `internal/term/sanitize`: the paste-cleaning function. `internal/term/screen/area.go` uses it.
- `internal/recon/query`:
  - `model.go`: `Options.Notes` and the key index;
  - `asset.go`: notes on `AssetView` and `AssetEntry`;
  - `findings.go`: `note_value` and `notes` on findings, and the storage value;
  - a new `notes.go`: the `Note` type and lookup helpers.
- `internal/cli`:
  - a new `recon_notes.go`: the group, the verbs, stdin reading and output;
  - `recon_query.go`: reads notes and adds PARTIAL;
  - `recon_query_asset.go` and `recon_query_findings.go`: text output;
  - `clean.go`: D10;
  - `help.go`: registers the group;
  - `completion.go`;
  - `agent_topic.go`;
  - `view.go`.
- Tests and goldens:
  - `command_tree_test.go`: `reconSubcommands` and the `checkCommandHelp` paths;
  - `completion_topics_test.go` and `completion_test.go`;
  - `help_plain_test.go`;
  - `testdata/plain/help-recon.txt`, `help-agent.txt` and the view help golden;
  - `agent_topic_test.go`.
- Docs: `docs/output.md`, `CONTEXT.md`, `docs/architecture.md`, `docs/todo.md`, and `README.md` if
  needed.

## Tests

**`notes` unit tests** (`internal/viewer/notes`):

- `NewValue`, by kind:
  - its canonical forms: `WWW.Example.com.` becomes `www.example.com`, an IPv4-mapped IPv6 address
    is canonicalised, and each finding category's asset is canonicalised;
  - its refusals: a bad IP, a URL with no scheme, an unknown finding category, an empty technology
    name, CR or LF, invalid UTF-8, and an ESC in a technology name.
- **The drift table.** For every kind and finding category, `NewValue(k, x).Key()` equals
  `Value{k, x}.Key()`. For each category's `FindingOfRow(...).Value`, `NewValue` accepts it with the
  same key. This keeps `NewValue` and `findingKey` in step.
- `Update`:
  - creating a note in a new file writes the preamble and the entry;
  - append puts the new text after a blank line, leaves the existing text unchanged and updates
    `changed:`;
  - append matches a value that differs in case and keeps the heading on disk;
  - appending to an entry with empty text adds no leading blank lines;
  - replace replaces the text, and replace with the same text writes nothing (the file's bytes and
    mtime are unchanged);
  - delete deletes the entry, and delete with no entry writes nothing and returns Absent;
  - empty text is refused;
  - a file with a problem is refused with its line, and the file is left untouched;
  - a `notes.md` that is a named pipe is refused without hanging;
  - other entries and unknown entries are kept byte for byte;
  - **B4:** eight goroutines each appending to the same note keep every text;
  - a failed `Rename` leaves the old file and no temp file, and a retry gives the same result as one
    that never failed;
  - the refusal to create a URL entry: it is refused with no entry, and accepted on an existing one.
- `Save` keeps the value on disk when editing.
- `Ordered` gives the Notes tab's order. `NotesTab`'s tests still pass.

**`cleanJSON`:** a note's `text` keeps `\n`. Other strings still lose it, including a `text` key in
`row` and in `meta.errors`. Controls are stripped and keys are redacted inside note text.

**Integration tests** (`internal/cli/integration/recon`, `clitest.New`):

- **The goal.**
  - `notes add` an IP note. It shows in `nyx recon asset` for that IP, in JSON and in text.
  - `results.Read` on the folder shows it on that IP's rows and in the Notes tab.
  - A second `add` appends, and leaves the first text as it was.
- Each verb's text and `--json` output.
- **Stdin:**
  - text from stdin;
  - a TTY stdin is refused;
  - an open pipe is abandoned when the context is cancelled;
  - more than 1 MiB is refused.
- **Arguments:**
  - more than one text argument is refused;
  - text that starts with `-` fails with the `--` hint, and works after `--`;
  - an unknown engagement exits 3;
  - a bad kind and a bad value exit 2, both reported together;
  - a bare or mistyped `nyx recon notes` exits 2.
- **A problem in `notes.md`:**
  - a write exits 2 and names the line;
  - `list` exits 7, with the notes it could read and `meta.errors`;
  - `asset` and `findings` exit 7, with the full answer.
- **List:**
  - the order, and entries of unknown kind;
  - one value with no note gives an empty result and exits 0.
- **Asset** notes:
  - on its own value, a resolution, an IP:port and a URL;
  - on a technology with a version and on one without; the note without a version doesn't show on
    the row that has one;
  - on a finding.
- **Round trip.** Every `note_value` from `findings`, JSON and text, is accepted by `notes add`, and
  the note then shows on that finding.
- **Redaction.** A configured key in a note's text is redacted by every command.
- **Cleaning.** Control characters are cleaned and line breaks kept, in text and in JSON. Text with
  an ESC is stored without it.
- **`TestQuery_ReadOnly`** (`query_readonly_test.go:17-28`) gains `notes list` (whole file and one
  value), and `asset` and `findings` over an engagement with a `notes.md`. The directory stays
  byte-identical.

There is no process test for a write during a run. The write path is `apply`, the same as `Save`,
which opens no database and takes no engagement lock, and `TestSave_AlongsideARun`
(`save_test.go:561`) already covers it.

**Mutation check in `/spec-develop`:**

- `Update`'s append and splice (B4: data loss);
- the lock around appending (B4: concurrent appends);
- `cleanJSON`'s note-text path and redaction (B7: a leaked key).

## Conventions

- `CLAUDE.md`:
  - Return errors to `cli.Execute`.
  - Preserve exit codes and JSON field names, and add fields only.
  - Australian English.
  - Read keys through `internal/config`, and redact with its `Redactor`.
  - Use `internal/flock` for locks.
  - Put command behaviour tests in `internal/cli/integration` with `clitest.New`.
- **viewer-notes-1:** D1 (the format), D8 (the keys), D9 (finding assets), D11-D13 (save, lock and
  conflict), D19 (lock errors) and D24 (file mode).
- **viewer-notes-2:** D7 and D18 (the Notes tab's order).
- **agent-reference:** D7 (the read path), D14 (the JSON envelope), D15 (partial failures) and D22
  (cleaning).

# Implementation

## Develop

Base commit: ea52d853acbddb844b26985f7995ec5b35ef0dd0

Tests were written first by four test writers (notes package; `nyx recon notes`; notes in
`asset`/`findings` and `cleanJSON`; help, completion and docs), frozen, then made to pass by three
workers (notes package with `sanitize.Paste` and the `results` refactor; the query package with
`recon_query*.go` and `clean.go`; `recon_notes.go` with help, completion, the agent guide and docs).
I wrote the shared `query.Note`, `NewNote` and `NewListedNote` before the workers started.

Deviations from the plan:

- Invented names: `UpdateRequest.MustExist`, `notes.ErrNoNote`, `notes.ErrLocked` (the CLI maps it
  to LOCKED with `errors.Is`), `notes.Listed` (flat: `Unknown`, `Value`, `Heading`, `Changed`,
  `Text`), `sanitize.Paste`, `query.UnknownKind`, and the agent guide's JSON section id `notes`.
- `NewValue(IP, "::ffff:192.0.2.1")` gives `192.0.2.1`, nyx's usual unmapped form, as `Key` does.
- `replace` on a value with no note creates it (action `created`).
- `Update` normalises line endings and trims text as `Save` does; the CLI cleans controls first.
  `MustExist` has no effect on `delete`.
- A `notes.md` that can't be read at all is one `meta.errors` entry with code UNEXPECTED_ERROR in
  `asset` and `findings` (D4 names no code for it); each problem inside the file is INVALID_INPUT.
  The PARTIAL error names the first problem, with the hint `nyx recon notes list -e E shows every
  problem`. In text mode the problems show only in that stderr error.
- The `--` hint is a command annotation that `parseError` reads, on `notes add` and `replace` only.
- Stdin is read only once the arguments and engagement check out, so a stdin problem (too long,
  invalid UTF-8, empty after cleaning) is reported alone; a terminal stdin is collected with the rest.
- A storage-unattributed finding's `note_value` is the `NewValue` form of `storage <url>` when it
  normalises, so it is the value `notes add` stores.
- `notes/read.go` repeats `results.reason`, which is unexported, so the messages stay identical.
- No external fact differed.

Behaviours and the tests that pin them:

- B1 Write: `TestParseKind`, `TestNewValue_Canonical`, `TestNewValue_SameKey`,
  `TestNewValue_AcceptsFindingValues`, `TestUpdate_CreatesInANewFile`, `TestUpdate_Append`,
  `TestUpdate_AppendMatchesCase`, `TestUpdate_AppendToEmptyText`, `TestUpdate_LineEndingsBecomeLineBreaks`,
  `TestSave_KeepsTheValueOnDisk`, `TestPaste`, `TestNotesCLI_GoalAgentNoteOnAnIP`, `TestNotesCLI_VerbsJSON`,
  `TestNotesCLI_VerbsText`, `TestNotesCLI_MatchesAsTheViewerDoes`, `TestNotesCLI_TextFromStdin`,
  `TestNotesCLI_CleansText`.
- B2 Replace and delete: `TestUpdate_Replace`, `TestUpdate_Delete`, `TestUpdate_DeleteIgnoresTextAndMustExist`,
  `TestNotesCLI_VerbsJSON`, `TestNotesCLI_VerbsText`, `TestNotesCLI_URLThatDoesNotNormalise`.
- B3 Refusals: `TestNewValue_Refused`, `TestUpdate_EmptyTextRefused`, `TestUpdate_ProblemRefused`,
  `TestUpdate_BadRequestRefused`, `TestUpdate_MustExist`, `TestNotesCLI_TextRefused`,
  `TestNotesCLI_BadKindAndValueReportedTogether`, `TestNotesCLI_MoreThanOneTextArgument`,
  `TestNotesCLI_ArgumentCounts`, `TestNotesCLI_TerminalStdinRefused`, `TestNotesCLI_StdinOverOneMiBRefused`,
  `TestNotesCLI_TextStartingWithADash`, `TestNotesCLI_UnknownFlagHint`, `TestNotesCLI_NotesFileWithAProblem`.
- B4 Safe alongside other writers: `TestUpdate_KeepsOtherEntries`, `TestUpdate_ConcurrentAppends`,
  `TestUpdate_FailedRename`, `TestUpdate_NamedPipe`, `TestNotesCLI_WriteWaitingOnAnotherSaveIsLocked`,
  and the existing `TestSave_AlongsideARun` and `TestSave_Concurrent`.
- B5 List: `TestOrdered`, `TestRead_Missing`, `TestRead_Clean`, `TestRead_Problem`, `TestRead_CannotRead`,
  `TestRead_NamedPipe`, `TestNotesCLI_ListOrderAndUnknownEntries`, `TestNotesCLI_ListOneValue`,
  `TestNotesCLI_NotesFileWithAProblem`, `TestNotesCLI_ListNotesFileThatIsADirectory`,
  `TestNotesCLI_ListNotesFileThatIsANamedPipe`.
- B6 Notes in queries: `TestNotesQuery_AssetShowsEachOwnValuesNote`, `TestNotesQuery_AssetWithoutNotesFile`,
  `TestNotesQuery_FindingsShowNoteValueAndNote`, `TestNotesQuery_FindingNoteValuesRoundTrip`,
  `TestNotesQuery_ProblemInNotesFileIsPartial`, `TestNoteIndex`, `TestNotesOn_OnceAndInOrder`,
  `TestNoteValueOf`, `TestOwnNotes_NoValueNoNotes`, `TestItemValue`, `TestOwnValues`, `TestResolve_NoteValue`,
  `TestAddNotesProblems_*`, `TestWriteNotesText`.
- B7 Output contract: `TestCleanJSONKeepsLineBreaksInNoteText`, `TestNotesCLI_RedactsKeys`,
  `TestNotesCLI_CleansText`, `TestNotesQuery_NoteTextIsRedactedAndCleaned`, `TestNotesCLI_UnknownEngagement`,
  `TestNotesCLI_GroupWithoutAVerb`, `TestNotesCLI_OpenStdinAbandonedOnCancel`, `TestQuery_ReadOnly`.
- B8 Docs: `TestAgentTopic_NotesSectionSaysHowToUseNotes`, `TestAgentTopic_JSONSectionsCoverTheGuide`,
  `TestTree_NotesGroupHelpListsTheVerbs`, `TestTree_CommandHelp*`, `TestCompletion_*`, `TestNotesDocs_*`,
  `TestView_HelpMatchesItsGolden`, and the goldens `help-recon.txt`, `help-agent.txt`, `help-view.txt`.

Mutation checks (each broken by hand, then restored from the `verified` save point):

- Append drops the existing text: `TestUpdate_Append`, `TestUpdate_AppendMatchesCase`,
  `TestUpdate_ConcurrentAppends`, `TestUpdate_KeepsOtherEntries` and `TestUpdate_MustExist` fail.
- The splice drops the bytes after the entry: `TestUpdate_KeepsOtherEntries`, `TestSave_OthersAsOnDisk`,
  `TestFormat_UnknownKinds` and others fail.
- No lock in `apply`: `TestUpdate_ConcurrentAppends` and `TestSave_Concurrent` fail in 3 of 3 runs.
- Note text in `cleanJSON` cleaned without redaction: `TestCleanJSONKeepsLineBreaksInNoteText`,
  `TestNotesCLI_RedactsKeys` and `TestNotesQuery_NoteTextIsRedactedAndCleaned` fail.
- The note-text path in `cleanJSON` turned off: `TestCleanJSONKeepsLineBreaksInNoteText`,
  `TestNotesCLI_CleansText` and `TestNotesQuery_NoteTextIsRedactedAndCleaned` fail.

Frozen tests fixed: none. `TestHelp_UnknownSubcommandListsTheCommandsSubcommands`
(`procedures_topic_test.go`, not frozen) now expects `notes` among recon's subcommands.

Fails on the base too: `go test ./internal/cli/integration/docs/ -run TestDNSDocs_LocalLookupsGoToTheLocalResolver -count=1`
fails 3 of 3 runs with the change and 2 of 2 on the base (`docs/nyx-changes.md`, which it reads, was
deleted in 841aaf1).

Frozen test files (staged in step 6):

- `internal/cli/agent_topic_test.go`
- `internal/cli/clean_internal_test.go`
- `internal/cli/command_tree_test.go`
- `internal/cli/completion_test.go`
- `internal/cli/completion_topics_test.go`
- `internal/cli/integration/recon/query_readonly_test.go`
- `internal/term/sanitize/sanitize_test.go`
- `internal/viewer/notes/save_test.go`
- `internal/cli/integration/docs/notes_docs_test.go`
- `internal/cli/integration/recon/notes_cli_fifo_test.go`
- `internal/cli/integration/recon/notes_cli_input_test.go`
- `internal/cli/integration/recon/notes_cli_list_test.go`
- `internal/cli/integration/recon/notes_cli_output_test.go`
- `internal/cli/integration/recon/notes_cli_test.go`
- `internal/cli/integration/recon/notes_query_findings_test.go`
- `internal/cli/integration/recon/notes_query_problems_test.go`
- `internal/cli/integration/recon/notes_query_test.go`
- `internal/viewer/notes/fifo_test.go`
- `internal/viewer/notes/list_test.go`
- `internal/viewer/notes/read_test.go`
- `internal/viewer/notes/update_test.go`
- `internal/viewer/notes/value_test.go`

## Known limitations

- B3: a new note on a URL that doesn't normalise is refused through `Update`'s refuse-to-create
  flag, so that refusal is reported on its own, not together with other argument problems.
- B6: `note_value` is null for a finding with no asset that has a key; only a unit test
  (`TestNoteValueOf`, `TestResolve_NoteValue`) reaches it, because no test world records such a row.
- B6/D4: "PARTIAL unless the answer already has a final error" is pinned only by a unit test
  (`TestAddNotesProblems_NoProblemAndExistingFinalError`); `asset` and `findings` have no other
  final error today.
- B6/D4: a `notes.md` unreadable for its permissions isn't tested; the not-a-regular-file case is.
- B1: a technology written as `nginx:` (empty version) is stored as `nginx`.
- B8: the docs tests check that each page names `nyx recon notes` or the CLI; nothing scans every
  page for other wording that implies notes are written only in the viewer.

# Verification

## Result

Checked against base `ea52d85`. Since they were frozen, the frozen tests have changed only by two
tests added to `value_test.go` (`TestNewValue_UnicodeLineBreakRefused`,
`TestNewValue_TechnologyTrimmedAroundTheColon`). No existing test was edited, and `## Develop`
records no fixes to them. `go vet`, `make lint` and `go test -race ./internal/viewer/notes/` are
clean. `go test` passes on every affected package except
`TestDNSDocs_LocalLookupsGoToTheLocalResolver`, which also fails on the base. No external fact is
marked assumed or unconfirmed. `TestNotesCLI_TextStartingWithADash` confirms the pflag `--`
behaviour live.

- **Goal: met.** `TestNotesCLI_GoalAgentNoteOnAnIP` adds an IP note from the CLI and finds it in
  `nyx recon asset` (JSON and text), on that IP's rows and in the Notes tab through `results.Read`.
  A second `add` appends without changing the first text.
- **B1 Write: met after the review.** `NewValue` gives the usual forms. `Update` appends after a
  blank line under the lock and matches by `Key`. `cur.Value` keeps an existing heading.
  `sanitize.Paste` is shared with `screen.Area`. The gap in Known limitations is now fixed:
  `nginx : 1.25` was stored as typed and so never matched the `nginx:1.25` rows. The review now
  trims the name and the version separately.
- **B2 Replace and delete: met.** Replace with the same text is `unchanged` and writes nothing.
  Delete with no note is `none` and says so. `replace` on a missing note creates it, a recorded
  deviation that B2 doesn't forbid.
- **B3 Refusals: met.** These are refused and nothing is written: a bad value, empty or white-space
  text (before or after cleaning), invalid UTF-8, and a problem in `notes.md` (named with its line).
  A new note on a URL that doesn't normalise is refused through `MustExist`. That refusal is
  reported alone rather than with the other argument problems, a D8 detail, not a behaviour.
- **B4 Safe alongside other writers: met.** `Save` and `Update` share `apply`. It splices one span,
  keeps unknown entries and refuses a `notes.md` that isn't a regular file. Eight concurrent appends
  keep every text, including under `-race`, and a failed rename leaves the old file.
- **B5 List: met.** `Ordered` gives the Notes tab's order and lists unknown entries as `unknown`
  with no text. Problems come with the readable notes, and the command exits 7. One value with no
  note gives an empty list and exits 0.
- **B6 Notes in queries: met.** The asset entry carries `notes`, as do the resolutions, IP:port,
  URL, technology (with or without a version) and finding entries. `findings` carries `note_value`
  and `notes`, and every `note_value` round-trips through `notes add`. Only unit tests pin the null
  `note_value` and the existing-final-error case (Known limitations). The review had dropped a URL
  asset's own note from its matching web-service entry, against B6 and D5. That edit was undone.
- **B7 Output contract: met.** Output goes through `writeAnswer`. `cleanJSON` keeps `\n` only in a
  note's `text` and still redacts there. An unknown engagement exits 3. Lock, read and write
  failures map to LOCKED, UNEXPECTED and INVALID_INPUT, as D8 says.
- **B8 Docs: met.** `nyx help agent` has a Notes section. It covers appending, versionless
  technology notes, scope and `--`. CONTEXT.md, `docs/output.md`, `docs/architecture.md` and the view
  help now name `nyx recon notes`. A search of README, docs, CONTEXT.md and the CLI help found no
  wording left that says notes are written only in the viewer.

## Code review

The save point `before-review` was kept from an earlier, interrupted pass, so the diff against it
includes that pass's edits to `viewer/notes`, `term` and `recon/query`, each checked here by hand.
A batch reviewed `internal/cli` with its tests, goldens and docs, and I reviewed
`internal/viewer/results`, which had no findings.

- Simplified, with no behaviour change:
  - `viewer/notes`: `apply` returns the parsed file, and `Update`'s decision is one switch.
    `read.go` shares `readFile`, the regular-file check, with `apply`.
  - `sanitize.Paste` uses a shared `dropped`.
  - `recon/query`: the own-value functions share one signature.
  - `internal/cli`: the verbs are one `notesVerb` table. `resolveEngagement` and
    `addEngagementSettingsFlags` are shared with the queries. `writeNoteBody` is shared, and so is
    `jsonCleaner.encode`.
- Fixed (B1, B3): `NewValue` refuses U+2028 and U+2029 in a value. Test added.
- Fixed (B1): a technology's name and version are each trimmed. Test added.
- Fixed (B6):
  - A finding's `note_value` is always in `NewValue`'s usual form. Test added.
  - A storage-unattributed finding's URL is cleaned as the viewer's rows are.
  - `changed` keeps a hand-written fraction of a second (RFC 3339 with nanoseconds).
- Fixed (B5, B7): a note with no text, such as an unknown entry in `notes list`, prints no stray
  blank line. Test added.
- Fixed (D8): a write that succeeded is reported even if a signal arrives just after it, so a
  retried `add` doesn't store its text twice. No test, since the timing can't be forced.
- Fixed (docs): `docs/output.md` exit 7 names the UNEXPECTED_ERROR entry for a `notes.md` that
  `asset` or `findings` can't read.
- Undone (B6, D5): the earlier pass hid an entry's note when its value was the asset's own.
  `assetKey`, `otherThan` and their test were removed.
- Left unfixed:
  - `existingURL` repeats `notes.checkValue`.
  - `readNoteStdin` repeats `readLines`.
  - `runExport` has a third copy of the engagement setup.
  - Aligning the PARTIAL wording of `notes list` with `asset` would change messages.
  - Using `unknownCommand` for the group would rename `error.input.verb`.
  - Text that is exactly `-h` prints help (the docs say to use `--`).
  - A stdin pipe that never closes waits until a signal, which D7 allows.
  - `findings` computes each note key about three times, and attaches notes before filtering.

# Follow-ups

**Decisions:**

1. Should a URL asset's matching web-service entry repeat the asset's note? Options: (a) keep B6
   and D5 as written, so the note shows on the asset and again on that entry (current code); (b)
   amend B6 to show it once, on the asset. Recommendation: (a), because an agent reading entries
   alone still sees it. Option (b) changes `(*Model).entries` in `internal/recon/query/asset.go`
   to filter the own values by the asset's key, with small `assetKey` and `otherThan` helpers in
   `internal/recon/query/notes.go`. This review wrote those helpers and then removed them.

**Deferred work:**

1. `TestDNSDocs_LocalLookupsGoToTheLocalResolver` fails on the base too, because
   `docs/nyx-changes.md` was deleted in 841aaf1. Restore the file or retarget the test. It is not
   in `docs/todo.md`.
2. Duplication outside this change's files:
   - export a lenient value check from `internal/viewer/notes` (such as `ExistingValue`) to replace
     `existingURL` in `internal/cli/recon_notes.go`;
   - share the cancellable stdin read between `readNoteStdin` and `readLines` (`lookup.go`);
   - move `runExport` onto `resolveEngagement`.
3. In `internal/recon/query/findings.go`, return the key from `noteValueOf` instead of computing
   it again, skip the lookup when there are no notes, and attach notes after the
   `--min-severity`/`--contactable` filter.
4. Test gaps from Known limitations:
   - `asset` and `findings` are untested on a `notes.md` unreadable for its permissions;
   - the null `note_value` is pinned by unit tests only;
   - no test scans the docs for wording that says notes are written only in the viewer.

**Manual steps:**

1. With `nyx view <dir>/<engagement>` open in one terminal, run `make build`, then
   `./nyx recon notes add -e <engagement> --output-dir <dir> ip <an IP in the results> "agent
   note"` in another. Confirm that the viewer shows the note on that IP's rows after a refresh, and
   that saving its own edit there keeps the CLI's text.

# Spec 1 of 3: Notes on a value in the viewer

## Goal

Series goal: while reviewing a nyx engagement in `nyx view`, I can write notes about the things it
found (hostnames, IPs, ports, URLs, findings, technologies, ASNs, netblocks) and see each note
wherever the same thing appears in the results. What I've learnt about a result (triage decisions,
context, follow-ups) then stays beside it on the next run and for whoever opens the folder next.

This spec: from any row in the viewer I can write a note about one value the row names, keep it
in a file beside the results, and see it on every row that names the same value of the same
kind. Done when a note written before a re-run shows on the same rows afterwards, and in a copy
of the folder opened on another machine.

Depends on: `2026-12-spec-agent-reference.md`. Its file map (B2) gives the columns that describe
the same asset and how their values compare.

## Behaviours

**Starting a note**

**B1.** In the tabs view, pressing `+` on the selected row, group heading, TXT line or detail line
starts a note. `+` is listed in the `?` key list, and a `+ Note` hint shows in the footer when
there is room for it.

**B2.** `+` offers the values the selection names. Each value is shown with its kind: hostname, IP,
IP:port, URL, finding, technology, ASN or netblock. Examples are `hostname www.example.com`,
`IP 203.0.113.5`, `IP:port [2001:db8::1]:443` and `technology nginx 1.18.0`. That list of kinds
is complete, and a domain counts as a hostname.

- Hostnames, IPs, IP:ports, URLs, ASNs and netblocks come only from the file map's same-asset
  columns, and each column's kind comes from nyx's own description of its output files. A column
  that description doesn't cover, for example in a file from another nyx version, offers nothing.
  Technologies come from the technologies file's name and version, the `technologies` columns of
  the web services, URLs and open ports files, and the technologies listed in a row's details.
  Findings come from findings rows. A line of a text file that nyx describes as holding
  hostnames offers that hostname. (amended by D2, D22)
- The offered values include those shown only in the row's details. Each item of a list is offered
  separately, and a detail line that names several values offers each of them. A detail line that
  names none offers its row's values.
- A technology is its name plus version. A technology with no known version is its name alone.
- The technologies file's group heading for a name offers that name with no version. The picker
  and the sidebar header say that such a note applies only where no version is known.
- A finding row also offers the finding itself. It is identified by its category and asset, so the
  note stays attached when the finding's type or severity changes, for example when a certificate
  goes from expiring to expired. One finding note covers every finding of that category on that
  asset. The asset is:
  - takeover: the hostname;
  - web posture, certificates and sensitive paths: the service URL without its path;
  - email: the root;
  - ports: the IP:port;
  - end-of-support: the URL or IP:port;
  - origin exposure: the hostname and address pair;
  - abusive network: the IP;
  - storage: the bucket URL.

**B3.** With more than one value, a list shows them and you pick one. The list scrolls when long,
marks values that already have a note, and `esc` cancels. With one value the list is skipped.
With none, for example a file heading, a severity or change group, or a row in an Other-tab
file, `+` does nothing and says why.

**The sidebar**

**B4.** The note opens in a sidebar on the right, max(40 columns, a third of the window) wide,
over the full height of the results. The results stay visible on the left, laid out to the
remaining width.

**B5.** The header names the kind and value, for example `IP 203.0.113.5`, shortened with `…` when
too long. It also shows, for this session only, the file and leading value of the row the note was
started from. The text area holds the existing note for that value, if there is one.

**B6.** While the sidebar is open:

- Typed keys edit the note, and the footer shows the sidebar's keys.
- `enter` starts a new line, and pasted text keeps its line breaks.
- Long text wraps and scrolls.
- The mouse wheel scrolls whichever side it is over. Clicks on the results do nothing.

**B7.** One key saves and closes, and saving a note that is empty or only whitespace deletes it.
`esc` closes the sidebar and `ctrl+c` quits nyx. Either one asks first if there are unsaved
changes, and offers to stay. While a note has unsaved changes, nyx setup can't be shown.

**B8.** An automatic re-read while the sidebar is open doesn't close it or change its text or
header, even if its starting row is gone. Shrinking the window below the viewer's minimum size
and back keeps unsaved text.

**Where notes show**

**B9.** A note shows on every row, group heading and TXT line, in every results file, that offers
its value (B2). Values compare the way the file map compares them, except that a URL's path and
query keep their case. A URL note shows only on the same URL, ignoring the case of scheme and host
and treating a default port as absent, so it never shows on another path or query. An IP:port
note never shows on a URL. Notes show on rows whether or not they are current. (amended by D23)

**B10.** Anything with a note on any of its values shows a marker. The marker is a symbol that
stays visible without colour. A row with notes can always be expanded, and its details list those
notes with kind, value and text.

**B11.** After a save, every marker and detail shows the change without a re-read.

**Storage**

**B12.** All notes are saved in one human-readable file in the engagement folder, which can be read
and edited by hand without nyx. Each note records its kind, its value, when it was last changed
(with its time zone) and its text. The file is created with the same permissions as the results
files, and a later save keeps the permissions of the file it replaces. Recon runs never change or
remove it. (amended by D24)

**B13.** The notes file is not a results file. No tab lists it, it isn't a place where a value
appears, and it doesn't on its own make a folder open as results.

**B14.** Browsing without saving changes nothing in the folder, and the first save creates the
notes file. Apart from a hidden temporary file during a save, which is never shown as a result,
the viewer writes nothing else. It reads no state database and contacts nothing. Notes can be
saved while `nyx recon` is running on the same engagement. Neither blocks the other, and a run
starting during a save doesn't make the save fail.

**B15.** Hand edits to the notes file trigger the same automatic re-read as a change to a results
file, and also show after `r`.

- A hand-written note without a last-changed time is accepted.
- An entry of a kind this nyx doesn't know is kept as is by every save.
- Control characters in any field are shown harmlessly.

**B16.** The viewer refuses every save until the notes file is fixed when:

- any part of it can't be read as notes, including two entries for the same value (compared as in
  B9);
- the file exists but can't be opened.

It names the problem and the line where there is one, and still shows the notes it could read.

**B17.** A save changes only the note being saved. Every other note keeps its text, order and layout
as on disk at that moment. That includes notes added, edited or deleted since the sidebar opened,
and a deleted note isn't brought back. If the note being saved was created, edited or deleted on
disk since the sidebar opened, saving shows what is on disk and asks whether to replace it or go
back to editing. Two viewers saving different notes at the same moment both keep their note. An
interrupted save leaves the old file or the new one, never a mix.

**B18.** If a save fails, for example in a read-only folder, the error is shown and the text stays
in the sidebar.

**B19.** `nyx view --help` and the docs no longer say that the viewer changes nothing, takes no
lock, or reads only CSV and text files. Instead they say it writes only the notes file, and they
describe that file. Past specs are left as written.

## Out of scope

- Notes linked across kinds (a hostname note on URLs for that host, an IP note on IP:port rows),
  in other rows' finding details, and on Changes rows; the Notes tab; filtering by note text.
  These are in spec 2.
- Clickable footer hints. These are in spec 3.
- `ctrl+c` while a save is running, or at the unsaved-changes or conflict prompt. It does nothing
  there, and a save waits at most 5 s for the directory lock (D25).
- A sensitive-paths row offering its origin as a URL. Its finding note already covers the origin
  (D26).
- A marker on a detail line that names a noted value. The row's notes part lists the note (D27).
- Notes in `nyx recon export` or other outputs, including the agent-reference commands.
- Notes on a domain showing on its subdomains, or the reverse.
- Notes on values with no listed kind, such as storage bucket names, repositories, third-party
  providers and certificate subjects.
- Editing notes in an external editor such as `$EDITOR`.
- Review decisions not taken up:
  - A per-column list of which hostname or IP columns count, such as certificate names, redirect
    targets, CNAME targets, reverse-DNS names, vendor domains and code-mention hostnames. This is
    left to the file map's same-asset columns.
  - Amending the agent-reference file map to state each column's kind. This spec only requires
    that nyx know each column's kind.
  - Including the type, or the end-of-support product, in a finding note's identity.
  - Having the technology group heading offer no value.
  - Counting the open-ports banner product and the end-of-support product as technologies.


# Design

## External facts

- flock(2) takes an exclusive lock on a directory opened read-only, and a second open of it gets
  `EWOULDBLOCK`. *Confirmed live* on macOS (Darwin 25.6, probe of 2026-12-07 with
  `golang.org/x/sys/unix.Flock` on two `os.Open` descriptors of one directory). *From docs* on
  Linux (flock(2) applies to any open file description). On Linux NFS, flock is emulated with
  fcntl locks, which need a descriptor open for writing, so locking a directory there may fail:
  *assumed* (see D19).
- Bubbletea v2.2.0 puts the terminal in raw mode with `charmbracelet/x/term.MakeRaw`, which
  clears `IXON`, so `ctrl+s` reaches the program as a key and doesn't pause output. *Confirmed* from
  source (`x/term@v0.2.2/term_unix.go:29`, `bubbletea/v2@v2.2.0/tty_unix.go:19`).
- A bracketed paste arrives as one `tea.PasteMsg` holding the pasted bytes. Terminals send its
  line breaks as `\r`, `\n` or `\r\n`: *assumed*, so the editor treats all three as a line break.
- Technology lists are written as `name:version`, split at the first `:`, so a name never holds
  a `:` (`internal/knowledge/technology/technology.go:43-46`): *codebase*.
- RFC 3339 times carry their UTC offset (`2026-12-07T10:15:00+11:00`); Go's `time.RFC3339` parses
  and formats them: *from docs*.
- The note marker glyph must be one cell wide in common terminals: *assumed*. `/spec-develop`
  checks the chosen glyph with `displaywidth` and falls back to an ASCII symbol if it isn't one
  cell.

## Decisions

**D1 (user) The notes file is Markdown, `notes.md` in the engagement folder.** It reads like notes
in any editor or Markdown preview, and a line-based format makes B16's line numbers and B17's
"leave every other note as it is on disk" a matter of splicing line spans. The grammar
(judgement, settled here so spec 2 inherits it):

- **Preamble.** Text before the first entry is kept as is. A new file starts with `# Notes` and
  one short line saying `nyx view` writes the file and it can be edited by hand.
- **Entries.** An entry starts at a line `## <kind> <value>` and runs to the next such line or the
  end of the file.
  - The kind word is read ignoring case. It is written as the viewer shows it: `hostname`, `IP`,
    `IP:port`, `URL`, `finding`, `technology`, `ASN`, `netblock`.
  - A heading whose kind word is none of these is an entry of unknown kind, and every save keeps it
    byte for byte. So is a `finding` whose category this nyx doesn't know, so that a newer nyx's
    notes never block saving (B15).
- **Values.**
  - A finding's value is `<category> <asset>`. An origin-exposure asset is `<hostname> <address>`.
  - A technology's value is `<name>` or `<name>:<version>`, the form nyx's CSVs use. A name never
    holds a `:`, so the form is unambiguous.
- **Metadata.** An optional `changed: <RFC 3339 with offset>` line may follow the heading. A
  missing one is accepted (B15). One blank line is written after the metadata.
- **Text.** The text is the remaining lines, with leading and trailing blank lines trimmed.
  - A text line that starts with `##`, after any number of `\`, is written with one more leading
    `\`. Reading removes one, so any text round-trips.
  - CRLF line endings are read as LF. The spans of other entries are copied as they are on disk,
    so their line endings are kept.
- **Errors (B16).** Each problem names its line:
  - a known kind whose value doesn't parse as that kind;
  - a `changed:` that isn't RFC 3339;
  - invalid UTF-8;
  - a second entry for the same value, compared as in D8 and reported at the second.

  Parsing goes on at the next heading after an error, so every readable note is still shown.

**D2 (user) B2's sources are split by kind.** Hostnames, IPs, IP:ports, URLs, ASNs and netblocks
come only from same-asset columns. Technologies come from the technologies file, the
`technologies` list columns and the technologies listed in a row's details. Findings come from
findings rows. B2 is amended to say so.

**D22 (user) A TXT line offers its hostname.** nyx's description of all three TXT files
(`subdomains.txt`, `unresolved.txt`, `wildcard-excluded.txt`) says they hold names, one per line
(`internal/recon/output/schema/docs.go:44-46`). B2 is amended. A known TXT file's line offers one
hostname when `dnsname.IsHostname` accepts it. A TXT file the schema doesn't know offers nothing.

**D23 (user) A URL's path and query keep their case.** B9 said both "compare the way the file map
compares them" (the whole URL, ignoring case: `joins.go:177`) and "ignoring the case of scheme and
host". The narrower rule holds, so `/Admin` and `/admin` are different values. B9 is amended.

**D3 (codebase) A column's kinds come from the schema.**
- Same-asset columns are the `schema.Joins()` members (`internal/recon/output/schema/joins.go:50-105`).
  These already exclude `ips.csv` `asn` and `registrant_netblock`, `risk-abusive-network.csv`
  `asn`, and `web-services.csv` `redirect` and `final_url` (`joins.go:22-29`).
- A member's value is classified by its content: an IP literal is an IP, a CIDR a netblock,
  `AS<n>` an ASN, and anything `dnsname.IsHostname` accepts a hostname. This matches the column
  docs: `web-services.host` is "the host name or address" (`schema/docs.go:85`), and `excluded.csv`
  `value` is a "hostname, domain, address or netblock" (`docs.go:41`).
- For a ByColumn member, the type column first:
  - gives nothing for `org`, `organisation` and `TXT`;
  - takes the host out with `dnsname.MX` or `dnsname.SRV` for `MX` and `SRV`;
  - ignores a `-historical` suffix.

  The MX, SRV, TXT and `-historical` handling follows `byColumnValue` (`recon/query/index.go:100-113`).
  The classifier is new code in the notes package. `query` keeps its own, which deliberately
  drops netblocks and ASNs (`index.go:61-62`), so sharing one would change `query`'s answers.
- A member keyed by address and port (`open-ports.csv`, `risk-ports.csv`) gives an `IP:port`.
  `risk-eol-software.csv` `target` is a URL or an `ip:port`, told apart by content
  (`docs.go:232`).
- List columns are split by their `Sep`, and combined cells with `results.Items`.

**D4 (codebase) Technologies are found by the names the viewer already uses.** These are
`results.TechnologiesFile` and its `technology` and `version` columns
(`internal/viewer/results/technologies.go:12,37-41`), and the `technologies` column of
`web-services.csv`, `urls.csv` and `open-ports.csv` (`technologiesName`,
`internal/viewer/detail.go:16`). The schema doesn't change. D2 took technologies out of B2's
"description" clause, so no schema type is needed for it.

**D5 (clear, from Out of scope) In this spec Changes rows and findings detail lines name no value.**
Notes on Changes rows and in other rows' finding details are spec 2. A Changes row, or a change
group, offers nothing and shows nothing. A findings detail line in another row's details names
none, so it offers its row's values (B2).

**D6 (judgement) A page row's `variants` offer their full URLs.** Each variant is rebuilt from the
page URL and its `?query`, or taken whole when it is listed in full. Variants are values of
`unfetched-urls.csv` `url`, a same-asset column, that `foldVariants`
(`internal/viewer/results/variants.go:17`) moved into the page row's detail.

**D7 (judgement) What a selection offers.**
- A row offers every value its columns name, including detail-only columns, plus its variants and
  its technologies part, plus its finding when it is a finding row.
- A group heading offers the values of its group value. A technologies heading offers its name
  with no version (B2).
- A TXT line offers its hostname (D22).
- A column detail line offers the items whose text appears on that wrapped line, and an item split
  across lines is offered on each of them.
- A technologies detail line offers its technology, and a notes detail line its note's value.
- A findings detail line offers its row's values (D5).
- The list has no duplicates (compared as in D8) and keeps the order values first appear in.

**D8 (judgement) Values compare by a canonical key per kind.** The same key is used for matching,
for "already has a note", and for B16's duplicates.

| Kind | Key |
|---|---|
| hostname | lower case, trailing dot trimmed |
| IP | `netip` canonical form |
| IP:port | canonical IP, in brackets for IPv6, then `:port` |
| URL | `weburl.NormaliseURL` (`internal/knowledge/weburl/weburl.go:17`) |
| ASN | `AS<n>` from `input.ParseASN` |
| netblock | the masked prefix from `input.ParseCIDR` |
| technology | name and version, ignoring case; no version is its own value |
| finding | the category, then the asset's key by the asset's kind |

The URL key lower-cases scheme and host, drops a default port, credentials and a fragment, and
writes an empty path as `/`. It keeps the case of the path and query (D23). A URL that doesn't
normalise compares exactly.

For hostnames, ASNs and netblocks the result is the file map's ignoring case. IPs and URLs are
canonicalised further, which matters only for a hand-written value in a non-canonical form.

**D9 (judgement) A finding's asset by category** (B2's list, using the columns in
`internal/recon/output/schema/files.go`).

| Category | Asset |
|---|---|
| takeover | `target` as a hostname, or as text ignoring case for a bucket label such as `s3:name` |
| web-posture, certificates | `url` made into its origin: normalised, without path and query |
| sensitive-paths | `url` with `path` cut from its end (`schema.Key{Less}`), as an origin |
| email | `root` |
| ports | `ip` and `port` as `IP:port` |
| eol-software | `target`: a URL origin or an `IP:port`, by content |
| origin-exposure | `hostname` and `address` |
| abusive-network | `ip` |
| storage | `url` |

The asset never includes `type`, `severity` or `product`. `storage-unattributed.csv` is in the
Findings tab but isn't a `risk-` file. Its rows that have a severity offer a finding of category
`storage` with their `url`, so a bucket's note stays with it once it is attributed. A `risk-*.csv`
the schema doesn't know offers nothing (B2).

**D10 (judgement) Where the code lives.**
- `internal/viewer/notes` (new) holds kinds, values, canonical keys, the classifier, parsing and
  rendering `notes.md`, and `Save`. It does no terminal work.
- `internal/viewer/results` reads `notes.md` with the results and works out what each line offers.
  `Results` gains the parsed notes and their problem.
- `internal/viewer` holds the picker, sidebar, markers and the notes detail part.
- `internal/term/screen` gains a multi-line text area beside `Field`.

No dependency is added. `$EDITOR` is out of scope, `CLAUDE.md` forbids running other programs, and
the repo has no `bubbles` or `lipgloss`. `screen.Field` (`internal/term/screen/field.go`) is the
precedent for the text area.

The viewer still does no I/O of its own. It saves through a new `Options.Save`, where nil means
`notes.Save`, as `Options.Read` reads (`internal/viewer/viewer.go:35`).

**D11 (judgement) How a save works.**
- It runs as a `tea.Cmd`, and the sidebar shows `Saving…` with editing frozen until it returns.
  1. Lock the engagement directory with flock. A new `flock.WaitDir` opens it read-only, polls
     about every 50 ms, and gives up after 5 s with "another viewer is saving notes".
  2. Under the lock, remove any `.notes.md.*.tmp` that a crash left. Only a lock holder creates
     one, so any found is stale.
  3. Read and parse `notes.md`. Refuse the save if the file has a problem (B16).
  4. Check for a conflict (D13).
  5. Splice the one entry: replace its line span; delete the span when the text is empty or only
     whitespace; or append the entry at the end. Every other byte stays.
  6. Write with `atomicfile.Write`, using the default hidden pattern `.notes.md.*.tmp` beside the
     file and fsync on. `Perm` is `0o666`, like the results files
     (`internal/recon/output/output.go:159-160`).
  7. Release the lock.
- `Save` returns the file as parsed after the write. The model installs it as its notes and bumps
  the notes version, which gives B11 and makes it the snapshot for the next open (D13).
- On a conflict, refusal or error, the sidebar stays open with its text (B18). That holds when the
  save was chosen from the quit or close prompt too: nyx doesn't quit or close.
- Saving text unchanged since the sidebar opened closes it without writing.

**D12 (codebase) Why not `.nyx/tmp` or a lock file.**
- A run starting clears `.nyx/tmp` (`output.Sweep`, `output.go:103`), which would fail a save in
  progress.
- A lock file would be a second file the viewer writes, which B14 forbids.
- A run's locks are the files `.nyx/lock` and the running file
  (`internal/recon/engagement/engagement.go:64-70`), so a directory flock and a run never contend.
- A run removes only files it writes (`renderFile`, `output.go:125-131`).

**D13 (judgement) Conflicts.**
- When the sidebar opens, it snapshots its value's entry from the model's notes, which come from
  the last read or the last save: whether the entry exists, its text and its `changed:`.
- Under the lock, the save compares the snapshot with the entry on disk. If they differ, it writes
  nothing and returns the disk entry.
- The sidebar then shows the disk text and asks `o overwrite` or `esc go back`, the keys of setup's
  changed-on-disk dialog (`internal/setup/dialogs.go:73-76`). Overwrite saves again over the disk
  entry. Go back returns to editing with the snapshot moved to the disk entry, so the same change
  isn't asked about twice.
- Notes other than the one being saved are never compared. They are spliced through as they are
  on disk (B17).

**D14 (judgement) Keys and mouse.**
- `+` starts a note in the tabs view and is listed in the `?` list's "Other" group. The `+ Note`
  hint always shows when there is room (B1). It sits on the second footer line after the existing
  hints, so it is cut first.
- The picker uses the sort list's keys (`internal/viewer/sortlist.go`): move keys, `enter` or a
  click to choose, `esc` to cancel, the wheel to scroll. Polling pauses while it is open, as it
  does for the sort list.
- The sidebar's keys:
  - typed keys and paste edit the note;
  - `enter` starts a new line;
  - arrows move by wrapped line;
  - `home`/`end` and `ctrl+a`/`ctrl+e` go to the start and end of a line;
  - `backspace` and `delete` remove a character;
  - `ctrl+s` saves and closes;
  - `esc` closes;
  - `ctrl+c` quits.
- With unsaved changes, `esc` and `ctrl+c` first ask `s save`, `d discard` or `esc stay`, as setup's
  quit dialog does (`internal/setup/dialogs.go:61-64`).
- Paste turns `\r\n` and `\r` into `\n` and a tab into spaces, and drops other control characters.
- While the sidebar is open:
  - Every click is ignored. That stops the Setup button showing setup, and it is the only way to
    show setup then, because `S` is typed into the note (B7).
  - The wheel scrolls the side under the pointer.
- The viewer needn't implement `screen.Unsaved`, because setup can't be shown while a note is
  open.

**D15 (judgement) Layout.**
- The sidebar is `max(40, width/3)` columns wide. It covers the body rows between the tab rule and
  the notice row. The header, tab row, notice and footer stay full width.
- The results are laid out to a new `bodyWidth()` in place of `m.width` in body drawing, `cur()`
  and `fit()`.
- The sidebar has a left border, two header lines and the text area:
  - the first header line is `<kind> <value>`, cut with `…`;
  - the second is `from <file>: <leading value>`, where the leading value is the row's first shown
    cell, the group value or the TXT line.
- For a technology with no version, the picker label and the sidebar's second line both say the
  note applies only where no version is known (B2).
- The editor places the terminal cursor with `tea.Cursor`.
- Below the 80×16 minimum nothing is drawn, but the model keeps everything, the sidebar text
  included (`internal/viewer/frame.go:15`).

**D16 (judgement) Markers, details and sanitising.**
- The marker is one symbol in the gutter's blank cells: after the old-row `·` slot for a row
  (`internal/viewer/frame.go:271-301`), and in the leading pad of a group heading or TXT line. It
  doesn't depend on colour.
- A row with notes on any of its values gets a `notes` detail part after findings and
  technologies. The part lists `<kind> <value>` and then the note's text, wrapped.
- `hasDetail` is true when the row has notes (B10).
- Whether a line has notes is computed alongside the existing `hasParts` and `details` caches
  (`internal/viewer/lines.go:349-360`). They are cleared when the notes version changes.
- Every field from `notes.md` passes through `internal/term/sanitize` before it is drawn: picker
  labels, sidebar header, detail part, notices and the text loaded into the text area. That text
  is shown with control characters removed, so saving it unchanged writes nothing (D11), and
  editing it saves the sanitised text (B15).

**D17 (judgement) Reading and re-reading.**
- `results.Stamp` adds `notes.md`'s name, size, time, mode and existence, but no temp file.
  `list` never lists `notes.md`, so no tab shows it and it doesn't make a folder open (B13).
- The reader reads `notes.md` on every read, including `r`.
- A notes problem shows in the notice row after a read, and in the sidebar when a save is refused.
- An auto re-read while the sidebar is open updates markers. It doesn't change the sidebar's text,
  header or snapshot (B8).

**D18 (clear) Time.** `changed:` is `Options.Now()` (`internal/viewer/viewer.go:45`), in the local
zone from `internal/cli/view.go:107`, written as RFC 3339 to the second.

**D19 (judgement) A lock error other than contention fails the save**, as B18 says. There is no
unlocked fallback, which would quietly weaken B17. Locking a notes file replaced by rename would
mean locking, comparing inodes and retrying, and it would create `notes.md` before the first save
wrote anything. That isn't worth it for network file systems: the goal's other machine opens a
copy of the folder, not a share. A directory lock that fails on NFS is a known limitation.

**D20 (codebase) No SQLite or network in the viewer**, as now. `results` never opens the state
database (`internal/viewer/results/results.go:1-5`), and B14 adds no new access.

**D24 (user, settled after verification) A save keeps the mode of an existing `notes.md`.** The first
save creates the file at `0o666` less the umask, like the results files. A later save passes
`KeepPerm` to `atomicfile.Write`, so a file someone restricted by hand stays restricted. Notes can
hold sensitive triage text. B12 is amended.

**D25 (user, settled after verification) `ctrl+c` stays inert during a save and at the two
prompts.** The lock wait lasts at most 5 s and the prompts have `esc`. It moves to Out of scope.

**D26 (user, settled after verification) A sensitive-paths row doesn't offer its origin as a URL.**
Its finding note covers the origin. It moves to Out of scope.

**D27 (user, settled after verification) A detail line carries no note marker.** The row's notes
part lists the notes. It moves to Out of scope.

**D21 (clear) Docs** (B19):
- the Long help in `internal/cli/view.go`, and its golden help output;
- `docs/output.md`: "Viewing the results" and "Refresh", plus a new "Notes" section on the format;
- `docs/architecture.md:130`;
- a `note` entry in `CONTEXT.md`.

Past specs are left as they are.

## Files

- `internal/flock/flock.go`: `WaitDir`.
- `internal/viewer/notes/` (new): `kind.go`, `key.go` (keys and classifier), `format.go` (parse and
  render), `save.go`.
- `internal/viewer/results/`:
  - `read.go`: read `notes.md`;
  - `results.go`: `Results.Notes`;
  - `stamp.go`: stamp `notes.md`;
  - `offers.go` (new): what a row, heading, TXT line or detail item offers.
- `internal/term/screen/area.go` (new): the multi-line text area.
- `internal/viewer/`:
  - `notes.go` (new): sidebar and picker;
  - `modes.go`, `tabkeys.go`, `keylist.go`: bindings and modes;
  - `frame.go`, `layout.go`, `lines.go`: body width and markers;
  - `detail.go`, `related.go`: the notes part;
  - `mouse.go`, `watch.go`;
  - `viewer.go`: `Options.Save`.
- `internal/cli/view.go`: help text.
- Docs: `docs/output.md`, `docs/architecture.md`, `CONTEXT.md`, and the golden help files under
  `internal/cli/testdata`.

## Tests

Run `go test` on each package while iterating, then `make test`.

**`internal/viewer/notes`**
- **Format round trip.** Every kind; a technology with and without a version; a finding with a
  pair asset; text with `##` and `\##` lines; CRLF; the preamble kept; no `changed:` accepted.
  Pins B12 and B15.
- **Problems with line numbers.** A bad value, a bad time, invalid UTF-8, and duplicates by
  canonical key (`WWW.Example.com` vs `www.example.com.`). The other entries are still parsed.
  Pins B16.
- **Unknown kinds.** An unknown kind and a finding of an unknown category are each kept byte for
  byte through a save of another note, and neither is a problem. Pins B15.
- **Keys.** A URL matches across scheme and host case and a default port, but not another path, a
  query, or a path in another case. An IP:port never equals a URL. A technology with no version
  isn't the same value as one with a version. A finding is keyed by category and asset, ignoring
  type and severity. Pins B9 and B2.
- **Save.** Pins B12, B14 and B17. **Mutation check.**
  - The first save creates the file with the results files' mode (`0o666` less the umask).
  - Empty or whitespace-only text deletes the note.
  - Notes edited, added or deleted on disk after the sidebar opened stay byte-identical, and a
    deleted one isn't restored.
  - A conflict is returned when the saved value was created, edited or deleted on disk.
  - Unchanged text writes nothing.
  - The returned file holds the new entry.
- **Concurrent saves.** Two saves of different notes from goroutines at once both land. Pins B17.
  **Mutation check.**
- **Interrupted saves.** A failed rename (`atomicfile.Options.Rename`) leaves the old file and no
  temp file. A stale `.notes.md.x.tmp` is removed by the next save. Pins B14 and B17.
- **Refusals.** A file with a problem, an unreadable file (mode 000) and a read-only directory each
  give an error. Pins B16 and B18. **Mutation check** on the refusal.
- **Alongside a run.** Pins B12 and B14.
  - With the engagement locks held (`flock.Try` on `.nyx/lock`, `flock.TryRun`), a save succeeds.
  - With the directory lock held, `output.Writer.Render` and `output.Sweep` succeed and leave
    `notes.md` untouched.

**`internal/flock`**
- `WaitDir` contends with itself and gives up when ctx ends. It doesn't contend with `Try` or
  `TryRun` on files inside the directory.

**`internal/viewer/results`**
- **Offers**, a table over a fixture with every schema file. Pins B2 and B3's cases with nothing
  to offer.
  - `scope.csv`: root, asn, cidr, and org, which offers nothing.
  - `resolutions.csv`: A, MX, SRV, and TXT, which offers nothing.
  - `ips.csv`: the hostnames list; `asn` and `registrant_netblock` offer nothing.
  - `web-services.csv`: a host holding an IP.
  - `open-ports.csv`: IP:port, IP, hostnames and technologies.
  - `technologies.csv`: a row with a version, one without, one with a combined url list, and its
    heading, which offers the name only.
  - A variants detail.
  - Every risk file's finding (the D9 table), and `storage-unattributed.csv` as `storage`.
  - `subdomains.txt` lines.
  - Nothing from an unknown `risk-*.csv`, an Other-tab file or `changes.csv`.
  - No duplicates.
- **The notes file.** Pins B13, B15 and B16.
  - A folder holding only `notes.md` isn't found, and `notes.md` is in no tab.
  - `Stamp` changes when `notes.md` changes, but not for `.notes.md.*.tmp`.
  - The reader returns the notes and their problem.

**`internal/term/screen`**
- **The text area.** Pins B6.
  - Insert, newline, and backspace across lines.
  - Wrapping at the width, and moving the cursor by wrapped line.
  - Scrolling to the cursor.
  - Paste with `\r\n`, `\r`, a tab and control characters.

**`internal/viewer`** (model tests with `helpers_test.go`)
- `+` is in the key list. Its footer hint shows when there is room and is cut when there isn't.
  Pins B1.
- **The picker.** Pins B2 and B3.
  - Several values are listed with their kinds, and the list scrolls.
  - Values that already have a note are marked.
  - A technology heading's value says it applies only where no version is known.
  - `esc` cancels.
  - One value skips the list.
  - A file heading, a severity group or an Other-tab row says why there's nothing to note.
- **The sidebar.** Pins B4 and B5.
  - Its width at 80 and at 200 columns.
  - The results are drawn to the remaining width, including an 80×16 render with long rows, a
    detail and the hidden-column label.
  - The header cut with `…`, the starting row, and the technology no-version line.
  - The existing text is loaded.
- **Editing.** Pins B6 and B7.
  - Typing, including `S` and `q`; `enter`; paste; the footer keys.
  - The wheel over each side scrolls that side.
  - Clicks on the results, the tabs and the Setup button are ignored.
- **Saving.** Pins B7 and B11. **Mutation check** on the unsaved prompt.
  - `ctrl+s` calls `Options.Save` and closes.
  - Keys typed while saving are ignored.
  - `esc` and `ctrl+c` ask only when there are unsaved changes. `esc` stays and keeps the text.
    `d` closes or quits.
  - Choosing `s` at the quit prompt when the save fails leaves nyx open with the text.
  - Saving, reopening the same note and saving again before any re-read raises no conflict.
- **Re-reads and resizing.** Pins B8.
  - A re-read from a stamp change while the sidebar is open keeps its text, header and snapshot,
    even when the starting row is gone.
  - Resizing to 60×10 and back keeps the text.
- **Markers and details.** Pins B9 and B10.
  - Markers show on a row, a heading and a TXT line in two files for the same hostname, and on an
    old row.
  - A URL note doesn't show on another path.
  - Details list the kind, value and text.
  - A CSV row and a TXT line with nothing else to show can be expanded.
- **After a save**, markers and details update before any read. Pins B11.
- **Errors and conflicts.**
  - A failing `Options.Save` shows the error and keeps the text. Pins B18.
  - The conflict prompt: `o` overwrites, and `esc` goes back with the snapshot moved. Pins B17.
  - A notes problem is shown, and a save is refused with its message. Pins B16.
  - A hand-written note holding ESC and other control bytes is drawn harmlessly in the picker,
    header, detail and text area. Pins B15.

**`internal/cli/integration/view`**
- `nyx view --help` no longer says read-only or no lock, and names `notes.md`. Pins B19.
- **The goal.** A note is saved through the viewer with scripted keys and is on disk. It still
  shows after the results files are rewritten as a run rewrites them and re-read, and in a copy of
  the folder in another temp directory. Pins B12 and B9.

**Cases that can't happen or are covered elsewhere**
- One item failing in a batch: a save writes one note, and parse errors in some entries leave the
  rest shown (tested above).
- A secret leaking: notes hold no keys, and the viewer reads no config.
- A crash part-way: `atomicfile` already guarantees old-or-new and has its own tests. The
  failed-rename and stale-temp tests cover the notes path, so no process test is added.

## Conventions

- `CLAUDE.md`: Australian English, conventional commits, and `t.Parallel()` for independent tests.
  Locks go through `internal/flock`, and command errors through `cli.Execute`.
- From the results viewer specs: `results` does file I/O and no terminal work, and the viewer does
  no I/O except through its `Options`.
- Commits: `feat:` for flock and the notes package, `feat:` for the viewer, and `docs:` for B19.

## Handed to later specs

- **Spec 2**: notes across kinds (hostname and IP notes on URLs and IP:ports); finding notes in
  other rows' finding details and on Changes rows (D5); the Notes tab, whose header says "Notes"
  in place of the starting row; and `/` matching note text. The format (D1), the keys (D8) and the
  finding assets (D9) are what spec 2 builds on.
- **Spec 3**: the `+ Note` hint is a footer hint like any other, so spec 3 makes it clickable.

# Implementation

## Develop

Base commit: 4fcea1662ae7a0abc5801e9dc3fbc69d572f0eaf

Built as designed, in layers: `flock.WaitDir` and `internal/viewer/notes` (format, keys, classifier,
`Save`), then `results` (offers, reading and stamping `notes.md`), `screen.Area`, the viewer (picker,
sidebar, save flow, markers, notes detail part) and the docs and help text. The tests were written
first and frozen. Choices the spec left open:

- The marker is `✎`, falling back to `*` unless it measures one cell. Detail lines aren't marked.
- The `+ Note` hint is dropped whole when footer line 2 is too wide, and shows on any selected line,
  but not on an empty tab. Four existing footer tests had the hint added to their expected text.
- A technology with no version puts its "applies only where no version is known" remark on its own
  header line below `from <file>: <value>`.
- A sensitive-paths row offers its full URL and its finding, but not the origin as a URL.
- Up and down in the text area keep a goal column and land at the end of a shorter line.
- The model holds a notes index by key, not a `notes.File` plus a version number.
- `notes.FileName` is exported, and `Save` also refuses a value with a line break.

Frozen test files: `internal/flock/waitdir_test.go`, `internal/viewer/notes/*_test.go`,
`internal/viewer/results/{offers,notes,stamp}_test.go`, `internal/term/screen/area_test.go`,
`internal/viewer/{notebar,notepicker,notesave,notemarks,notedetail}_test.go`,
`internal/cli/integration/view/view_notes_test.go`. Added after the freeze: `notes/extra_test.go`,
`results/offers_extra_test.go`, `notemarks_extra_test.go`, `notebar_extra_test.go`.

Behaviours and the tests that pin them:

- B1: `TestNotePicker_PlusIsInTheKeyList`, `_TheFooterHintShowsWhenThereIsRoom`.
- B2, B3: `TestRowOffers*`, `TestGroupOffers*`, `TestLineOffers`, `TestDetailOffers`, `TestClassify*`, `TestNotePicker_*`.
- B4, B5: `TestNoteBar_*` (width, layout, header, existing text).
- B6: `TestNoteBar_TypingEditsTheNote`, `_TheWheelScrollsTheSideItIsOver`, `_ClicksAreIgnoredAndSetupCantBeShown`, `TestArea_*`.
- B7: `TestNoteSave_*` (save, prompts, empty text).
- B8: `TestNoteSave_AReReadKeepsTheSidebar`, `_ResizingKeepsTheText`.
- B9, B10: `TestNoteMarks_*`, `TestNoteDetail_*`, `TestKey`.
- B11: `TestNoteSave_TheListMarksASavedNoteAtOnce`, `TestNoteMarks_*` after-save case.
- B12: `TestFormat_RoundTrip`, `TestSave_First`, `TestView_ANoteStaysThroughAReRunAndInACopy`.
- B13: `TestRead_TheNotesFileIsInNoTab`, `TestFind_TheNotesFileAloneIsNoResults`.
- B14: `TestSave_First`, `_Interrupted`, `_AlongsideARun`, `TestWaitDir_*`.
- B15: `TestFormat_HandWritten`, `_UnknownKinds`, `TestStamp_ChangesWithTheNotesFile`, `TestNoteBar_ControlsInANoteAreDrawnHarmlessly`.
- B16: `TestFormat_Problems`, `TestSave_Refused`, `TestNoteSave_ANotesProblemIsShownAndRefusesTheSave`.
- B17: `TestSave_OthersAsOnDisk`, `_Conflict`, `_Concurrent`, `TestNoteSave_AConflict*`.
- B18: `TestSave_Refused`, `TestNoteSave_AFailedSaveShowsTheErrorAndKeepsTheText`.
- B19: `TestView_HelpSaysItWritesOnlyTheNotesFile`, `TestView_HelpMatchesItsGolden` (golden `help-view.txt`, generated and read).

Frozen tests fixed because they couldn't pass:

- `results/stamp_test.go` `TestStamp_ChangesWithTheFilesReadReads`: wrote `notes.md` as a file the stamp ignores, which contradicts the stamp now covering it. Changed to `readme.md`.
- `screen/area_test.go` `TestArea_ScrollsToKeepTheCursorInView`: expected column 0 after five ups from the end of a one-character line. That contradicts keeping the goal column (the other up/down test), so it now expects column 1.
- `notebar_test.go` `TestNoteBar_ResultsMatchAWindowOfTheRemainingWidth`: pressed `enter` on both viewers, but at 200 columns the row has no detail to open and in the narrower reference it does. Removed the `enter`.

Test that also fails on the base: `internal/egress` `TestRemappedUnknownAuthorityPointsToCAFile` (macOS TLS error wording). Fails 5 of 5 with `-count=5` on the base commit and 5 of 5 with the change. Predates this spec and is left alone.

Tests that fail only in the full `make test` run, and also on the base:

- `internal/cli/integration/recon` `TestTimeout_CutJobsAreNeitherDoneNorFailed`: alone with `-race -count=10` it fails 1 of 10 on the base and 1 of 10 with the change.
- `internal/cli/integration/setup` `TestSetup_FailedSaveKeepsTheEdits`: 0 of 10 on either side alone, and it fails under full-suite load. It is already in `docs/todo.md`.

Mutation checks (each broken by hand, then restored from the `simplified` save point):

- Save refusal (a file with a problem no longer refuses): killed by `TestSave_Refused`.
- Conflict check removed: killed by `TestSave_Conflict`.
- Directory lock removed: killed by `TestSave_Concurrent` and `TestSave_WaitsForTheLock` in all 3 runs of `-count=3`.
- Unsaved-changes prompt skipped: killed by `TestNoteSave_EscWithChangesAsks`, `_CtrlCWithChangesAsks` and `_SAtTheQuestionSaves`.

## Known limitations

- B2: the picker matches a wrapped detail line to items by text alone, so a short hard-split fragment of a long word can match several items.
- B9, B10: a line with two notes on different values shows its marker once.
- B16: an entry of an unknown kind or finding category is kept byte for byte but not validated, and isn't in `File.Entries`.
- B17: the directory lock may fail on network file systems (D19), which fails the save.
- B15: finding values hold only the ten known categories. A hand-written finding of another category is kept but never matched.

## Simplify

- Fixed: the sidebar's two ask states are one `barAsk` that reads `after`, with a shared `leave`, so `pickOf` is gone.
- Fixed: `View` lays out the sidebar once per frame (`barFrame`) rather than again for the cursor. `barCursor` is gone and padding uses `layout.PadRight`.
- Fixed: one origin rule (`notes.Origin`) where results had a copy. `notes.SnapshotOf` is exported for `openNote`. `noteIndex.get` replaces `noteOf` and the lookup in `of`.
- Fixed: finding categories come from the schema's risk files, and technology columns from `schema.ColumnOf`, not hand-kept lists. `offersFrom` uses `known`, and the IP:port join uses `net.JoinHostPort`.
- Fixed: saves name their temporary file with an explicit pattern that `removeStale` matches. `span.keyed` is gone, and `parse` reads each heading once.
- Fixed: smaller tidy-ups. `columnOffers` is inlined and `cellValues` loses its unused `typ`. `itemsOnLine` returns a flat list, `GroupOffers` and `startNote` lose duplicate branches, and `offersOf` and `notePart` rely on `DetailOffers` and `RowOffers` for their fallbacks.
- Skipped: splitting `notes.md` from the results stamp so a save doesn't trigger a full re-read. That changes the watch design and `TestStamp_ChangesWithTheNotesFile`.
- Skipped: sharing the list with the sort list, mode hooks for the sidebar (cursor, wheel, bindings), a general gutter builder and replacing the footer's `spare` flag. Each is a wider refactor of shared viewer code.
- Skipped: deriving finding assets from schema `Link` keys, and offering detail values per item instead of matching wrapped text. Both are wider redesigns.
- Skipped: a shared cluster splitter for `Area` and `Field`, and `sanitize` for `Area.Paste`. Both change behaviour.
- Skipped: `technology.Split`/`Join` (pulls wappalyzer into `notes`), a shared `dnsname` record-host rule (outside the change), removing `LineOffers` and `Area.SetText`/`Top` (frozen tests use them), `noteIndex.set`'s guards (hand-built files) and keys computed twice per offer (minor, on a cache miss).

# Verification

## Result

The goal is met. `TestView_ANoteStaysThroughAReRunAndInACopy` saves a note with scripted keys,
rewrites the results as a run does, and finds the note again after a re-read and in a copy of the
folder. By behaviour:

- **B1, B3, B4, B5, B8, B13, B18, B19:** met.
- **B2:** mostly met. Every kind is offered from the sources D2 and D22 name, and each finding is
  keyed by category and asset. Two parts are only partly met (Known limitations):
  - a sensitive-paths row doesn't offer its origin as a URL;
  - a wrapped detail line is matched to items by text, so a short fragment can offer several items.
  The review stopped two wrong offers: a name of only digits and dots, and a `?query` variant with
  no page URL.
- **B6:** met. The review fixed two text-area faults: the cursor could land inside a flag emoji,
  and paste kept bidi controls that aren't drawn.
- **B7:** mostly met. `ctrl+c` does nothing while a save runs, at the conflict prompt and also at
  the unsaved-changes question. Known limitations names only the first two. The review fixed a
  sidebar that stayed frozen when a quit beside nyx setup was cancelled.
- **B9:** met.
- **B10:** partly met. Rows, group headings and TXT lines show a marker and can be expanded. A
  detail line that names a noted value carries no marker (Known limitations).
- **B11:** met. The review fixed two faults: a read that started before a save could restore the
  old notes, and a save could move another tab's selection.
- **B12:** met as amended by D24. The first save creates the file at `0o666` less the umask, and a
  later save keeps the mode of the file it replaces.
- **B14:** met. The review stopped a `notes.md` that isn't a regular file from hanging reads. A
  save still opens one (Follow-ups).
- **B15:** met. A finding of an unknown category is kept but never matched, as B15 allows.
- **B16:** met. Invalid UTF-8 is checked only in entries of a known kind. The review corrected
  `docs/output.md` to say so.
- **B17:** met on local file systems. On NFS the directory lock may fail, which fails the save
  (D19, *assumed*, not probed).

**Frozen tests.** None has changed since the `implemented` save point, apart from tests the review
added. The three recorded fixes are in place and keep what their behaviours ask for:

- `stamp_test.go` uses `readme.md` as its unread file, since D17 makes the stamp cover `notes.md`;
- `area_test.go` expects the goal column;
- `notebar_test.go`'s 200-column test drops `enter`, and the 80×16 test still opens a detail.

**External facts.**

- *Paste.* Ultraviolet's `terminal_reader.go` builds one `PasteEvent` from the raw pasted bytes and
  drops only invalid UTF-8. Line breaks therefore arrive as the terminal sends them, so handling
  `\r`, `\n` and `\r\n` is right.
- *Marker.* `✎` is checked with `layout.Measure` when nyx starts, with `*` as the fallback.
- *NFS.* Not probed.

**Checks.** `make lint` reports 0 issues. `make test` fails in two tests outside this change:

- `TestRemappedUnknownAuthorityPointsToCAFile`, already in `docs/todo.md`;
- `TestTimeout_CutJobsAreNeitherDoneNorFailed`, which also fails on the base commit (an extracted
  copy, `-count=3`).

In one full run, `TestUpdate_TwoAtOnce` (`internal/threatdata`) also failed. It then passed 13 of 13
runs on its own. It depends on timing, and the `flock.Wait` refactor doesn't change its behaviour.

## Code review

Five batches ran: `notes` with `flock`, `screen` with the docs, `results`, then two viewer batches.

- **Fixed in `notes`:** `Save` refuses a value that isn't valid UTF-8 (B16), and a name of only
  digits and dots is no longer a hostname (B2, B9). Both have tests.
- **Fixed in `screen.Area`:** after an edit the cursor moves to the start of a whole cluster, and
  paste drops bidi controls and turns U+2028 and U+2029 into line breaks (B6). Both have tests.
- **Fixed in `results`:**
  - a `notes.md` that isn't a regular file is reported, not opened (B14, B16);
  - a `?query` variant with no page offers nothing (B2).
  Both have tests.
- **Fixed in the viewer:**
  - the sidebar closes before a quit (B7);
  - a read begun before a save no longer restores the old notes (B11);
  - a save keeps another tab's selection (B11);
  - a technology with no name offers its row's values (B2).
  Each has a test.
- **Comments, help text and docs:**
  - comment fixes and a hint-gutter width nit;
  - the `nyx view --help` wrap, with its golden file;
  - corrections to `docs/output.md`: the prompts, the example preamble, the UTF-8 rule, trailing
    white space and the auto-refresh wait (B19).
- **Undone, then settled:** `KeepPerm` on the save's write, which kept a mode set by hand on later
  saves. B12 then gave `notes.md` the results files' permissions, so it was removed and put to the
  user. D24 brings it back, with `TestSave_KeepsTheModeOfAnExistingFile`.
- **Skipped:**
  - `ctrl+c` while saving or asking (Known limitations);
  - matching detail items by text, which needs item indexes from `detail.go`;
  - a `notes.md` symlink, which a save replaces with a file;
  - matching `changed:` regardless of case, which is a format change;
  - coarse file times in the stamp, which predates this change.

# Follow-ups

**Settled after verification:**

- Mode of `notes.md`: a save keeps the mode of an existing file (D24). Done, with a test.
- `ctrl+c` during a save and at the prompts: left as it is, now out of scope (D25).
- A sensitive-paths row's origin as a URL: not offered, now out of scope (D26).
- A marker on a detail line: not drawn, now out of scope (D27).

**Deferred work**, listed in `docs/todo.md`, under "Notes in the viewer" and "Other flaky or failing tests":

- Matching wrapped detail lines to items by index rather than text.
- `notes.Save` opening a `notes.md` that isn't a regular file.
- A symlinked `notes.md`, and the case of `changed:`, for spec 2.
- A save triggering a full re-read.
- `TestTimeout_CutJobsAreNeitherDoneNorFailed` and `TestUpdate_TwoAtOnce`, which are flaky or fail on the base.

**Manual steps:**

1. In a real terminal, and again inside tmux:
   1. Run `make build`, then `./nyx view <engagement dir outside the checkout>`.
   2. Press `+` on a row, type a note and press `ctrl+s`.
   3. Check that `ctrl+s` saves and doesn't freeze output, and that the `✎` marker takes one cell
      and lines up.
2. On a Linux machine, run `go test -race ./internal/flock/ ./internal/viewer/notes/` to check
   the directory lock where flock(2) on a directory is only documented.

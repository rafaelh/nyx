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

- Each column's kind comes from nyx's own description of its output files, and only the file
  map's same-asset columns offer values. A column that description doesn't cover, for example in
  a file from another nyx version, offers nothing.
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
its value (B2). Values compare the way the file map compares them. A URL note shows only on the
same URL, ignoring the case of scheme and host and treating a default port as absent, so it never
shows on another path or query. An IP:port note never shows on a URL. Notes show on rows whether
or not they are current.

**B10.** Anything with a note on any of its values shows a marker. The marker is a symbol that
stays visible without colour. A row with notes can always be expanded, and its details list those
notes with kind, value and text.

**B11.** After a save, every marker and detail shows the change without a re-read.

**Storage**

**B12.** All notes are saved in one human-readable file in the engagement folder, which can be read
and edited by hand without nyx. Each note records its kind, its value, when it was last changed
(with its time zone) and its text. The file gets the same permissions as the results files.
Recon runs never change or remove it.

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

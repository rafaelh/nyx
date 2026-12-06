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
current findings are listed today.

**B3.** A Changes row shows the notes for the values its key names, by the same rules as other
rows. A finding change shows the note for its category and asset. A change whose key names no
value of a listed kind shows none.

**B4.** A Notes tab, placed last, shows whenever the notes file exists. It lists every note with its
kind, value, text and last-changed time, most recently changed first. In the tab:

- An error reading the notes file is shown there.
- An entry of a kind this nyx doesn't know is listed as unknown.
- A note that the rules of spec 1 and this spec would put on no row in any results file, current
  or not, is flagged not found. If a results file failed to read, its notes are flagged not
  checked instead.
- `enter` or a click opens a note in the sidebar, whose header says "Notes" in place of a
  starting row.
- A save shows in the tab without a re-read.
- When the last note is deleted, the view moves to the tab on its left.

**B5.** The `/` filter also matches note text. A row passes if its cells or any note shown on it
match. The filter applies to the Notes tab.

**B6.** Every tab, including Notes, can still be reached at the viewer's minimum window width.

## Out of scope

- Notes on a domain showing on its subdomains, or the reverse.
- An IP:port note showing on URLs, or a URL note on other paths of the same service. Spec 1
  rules both out.
- Notes in `nyx recon export` or other outputs.

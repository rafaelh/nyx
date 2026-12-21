# nyx recon

A reconnaissance tool for gaining a rapid understanding of a new attack surface, such as a newly
acquired company. Give it domains, organisations, ASNs or netblocks, and it records the hosts, IPs,
web services, URLs and open ports it can find, plus a severity-ranked list of obvious exposures
(dangling CNAMEs, public cloud storage, weak email policy, risky open ports, sensitive paths,
expiring certificates). It is a single Go binary for macOS and Linux, with no external tools to
install (GitHub code search can use the gh CLI's sign-in instead of a key). Windows is not supported.

## Install

```sh
go install github.com/rafaelh/nyx/cmd/nyx@latest
```

Go 1.21 or later is enough when `GOTOOLCHAIN=auto`, the upstream default. If `go env GOTOOLCHAIN`
says `local`, run `GOTOOLCHAIN=auto go install ...` instead. Set `CGO_ENABLED=0` for a fully static
Linux binary. From a clone, `make build` builds
`./nyx`, `make dist` builds all four platforms and `make test` runs the tests.

For tab completion, add `source <(nyx completion zsh)` to `~/.zshrc` (or
`source <(nyx completion bash)` to `~/.bashrc`).

nyx keeps itself up to date. When `nyx setup` or `nyx view` opens, it looks for a newer release
on GitHub. If there is one, it replaces the nyx executable with the release's build for your
platform, checked against the release's `SHA256SUMS`, and asks you to restart. It does this only
for a release build, such as one from `go install` or a release download. To turn it off, set
`self_update: false` in the config file or on setup's Settings tab.

## Quick start

```sh
nyx setup                              # store API keys and settings in the config file
nyx recon example.com --passive        # third-party sources only; nothing at the target is contacted
nyx recon example.com                  # all procedures, including contact with target-owned systems
nyx recon -e example-com               # refresh an existing engagement by name
nyx recon -e example-com --resume      # only do new or unfinished work in it
nyx recon -e example-com --redo archived-pages  # perform one procedure again, even one not refreshed
nyx recon list                         # the engagements in the output directory, their last run and findings
nyx recon scope -e example-com www.example.com 203.0.113.7  # in scope? how may each be contacted?
nyx recon asset -e example-com www.example.com              # what the engagement records about one asset
nyx recon findings -e example-com --contactable --json      # findings on assets nyx may contact
nyx recon findings -e example-com                           # one line per kind of finding; --ungrouped lists each
nyx recon findings -e example-com --exclude-category origin-exposure  # leave out a category; --type picks types
nyx recon findings -e example-com --type dmarc-missing --format record  # write findings up as Markdown reports
nyx recon changes -e example-com --since 2026-11-01         # what is new, returned or gone since a date or run
nyx recon notes ack -e example-com --type origin-exposure --status in-progress  # hide findings being fixed
nyx recon verify -e example-com "ports 203.0.113.7:3389"    # recheck one finding: has the fix landed?
nyx cve CVE-2021-44228                 # look a CVE up in the NVD
nyx ip 1.1.1.1                         # who runs an address, and what is known about it
```

Results are written to `./<engagement>/` (this is configurable). `nyx --help` lists the
commands and help topics, and `nyx <command> --help` prints a command's usage, examples and flags.
`nyx` is agent friendly, but you probably don't want your agent running full recon passes that
take 35 mins or more. A program that runs them can follow each run with `--progress=jsonl`, which
writes one JSON object per event to stderr (see
[Following a run from a program](docs/output.md#following-a-run-from-a-program)).

`nyx recon list|scope|asset|findings` read an engagement's stored results without a network, a lock or
any write, so they work during a run. `nyx recon verify` is a small run: it performs again only the jobs behind
one finding, within what the engagement's contact verdict allows, and says whether the finding still holds. `scope` and `asset` name the rule that refuses a kind of contact, and
`--json` gives each a `{"data", "meta"}` envelope (see
[Querying an engagement](docs/output.md#querying-an-engagement)).

Seven help topics print without a config file, an engagement or a network:

```sh
nyx help agent             # a guide for an AI agent: scope, what it may contact, the commands to use
nyx help files             # every file a run writes, its columns, and which columns name the same asset
nyx help findings          # finding types and their default severities
nyx help passive-boundary  # what targets and third parties receive, and what --passive skips
nyx help procedures        # the procedures, in run order, and what each one contacts and does
nyx help socks5            # sending nyx's traffic through a SOCKS5 relay, and what the relay sees
nyx help threat-data       # the external datasets nyx ships (threat data, end-of-life dates, wordlist) and updating them
```

`nyx help agent --json` and `nyx help files --json` print the same content as one JSON object
(see [Describing the files](docs/output.md#describing-the-files)); the other two print text only.

In `nyx setup` and `nyx view`, click a tab to switch to it and use the mouse wheel over the
body to scroll. In `nyx view`, clicking a hint at the foot of the screen does what its key does.
In setup, click a row to select it or click a Skip checkbox to toggle it. The Skip tab's Run
column turns a procedure off; its Refresh column says whether a plain re-run performs the
procedure's earlier jobs again (`r` toggles it). archived-pages is not refreshed by default, as
it takes a long time; `--redo archived-pages` performs it again. Press `V` in setup,
or click View at the right of its tabs, to switch to `nyx view`, and `S` or Setup there to come
back. Each keeps its place, and unsaved changes in setup are asked about when you quit.
Press **F2** in either command to select text by dragging, use your terminal’s usual Copy
shortcut, then press **F2** again to resume mouse controls. In `nyx view`, `y` copies the
selected line instead.

## Documentation

- [Third-party sources](docs/sources.md): RDAP, Shodan per address, reverse IP, GitHub code search,
  and sending source requests through a broker
- [Ranked candidates](docs/candidates.md)
- [Output files and export](docs/output.md): the CSV and TXT files, `changes.csv`,
  `nyx recon export`, the [query commands](docs/output.md#querying-an-engagement) and
  [reading the results in a viewer](docs/output.md#viewing-the-results)

# Credits

Data on abusive networks is available thanks to:

- Spamhaus’s [Don’t Route Or Peer Lists (DROP)](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) Project, (c) The Spamhaus Project SLU ([terms](https://www.spamhaus.org/drop/terms/)).
- ipapi.is [Most Abusive Networks on the Internet](https://ipapi.is/most-abusive-networks.html)

- 110,000 subdomains from the Top 1 Million subdomains, Daniel Miessler's [SecLists](https://github.com/danielmiessler/SecLists)

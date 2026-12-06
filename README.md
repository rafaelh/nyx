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

## Quick start

```sh
nyx setup                              # store API keys and settings in the config file
nyx recon example.com --passive        # third-party sources only; nothing at the target is contacted
nyx recon example.com                  # all procedures, including contact with target-owned systems
nyx recon -e example-com               # refresh an existing engagement by name
nyx recon -e example-com --resume      # only do new or unfinished work in it
nyx recon -e example-com --redo archived-pages  # perform one procedure again, even one not refreshed
nyx cve CVE-2021-44228                 # look a CVE up in the NVD
nyx ip 1.1.1.1                         # who runs an address, and what is known about it
```

Results are written to `./<engagement>/` (this is configurable). `nyx --help` prints all the
sub-commands and flags to modify them. `nyx` is agent friendly, but you probably don't want your
agent running full recon passes that take 35 mins or more.

In `nyx setup` and `nyx view`, click a tab to switch to it and use the mouse wheel over the
body to scroll. In setup, click a row to select it or click a Skip checkbox to toggle it. The
Skip tab's Run column turns a procedure off; its Refresh column says whether a plain re-run
performs the procedure's earlier jobs again (`r` toggles it). archived-pages is not refreshed by
default, as it takes a long time; `--redo archived-pages` performs it again. Press `V` in setup,
or click View at the right of its tabs, to switch to `nyx view`, and `S` or Setup there to come
back. Each keeps its place, and unsaved changes in setup are asked about when you quit.
Press **F2** in either command to select text by dragging, use your terminal’s usual Copy
shortcut, then press **F2** again to resume mouse controls. In `nyx view`, `y` copies the
selected line instead.

## Documentation

- [Passive boundary](docs/passive-boundary.md): what targets and third parties receive, and
  `--passive`
- [Third-party sources](docs/sources.md): RDAP, Shodan per address, reverse IP, GitHub code search,
  and sending source requests through a broker
- [Abusive networks](docs/abusive-networks.md): Spamhaus DROP and ipapi.is data, and `nyx setup --update-threat-data`
- [Ranked candidates](docs/candidates.md)
- [Output files and export](docs/output.md): the CSV and TXT files, `changes.csv`,
  `nyx recon export`, and [reading the results in a viewer](docs/output.md#viewing-the-results)

# Credits

Data on abusive networks is available thanks to:

- Spamhaus’s [Don’t Route Or Peer Lists (DROP)](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) Project, (c) The Spamhaus Project SLU ([terms](https://www.spamhaus.org/drop/terms/)).
- ipapi.is [Most Abusive Networks on the Internet](https://ipapi.is/most-abusive-networks.html)

- 110,000 subdomains from the Top 1 Million subdomains, Daniel Miessler's [SecLists](https://github.com/danielmiessler/SecLists)

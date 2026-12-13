# Nyx package architecture

Nyx builds one executable. `cmd/nyx` hands the process environment, streams and signals to
`internal/cli`, which assembles the commands and their dependencies.

Each diagram shows selected **direct Go imports** among the packages compiled into `cmd/nyx`.
An arrow points from the importer to the imported package. Labels omit the common `internal/`
prefix. A label ending in `/*` groups child packages, and an arrow involving a group means at
least one member has that import.

## Command wiring

```mermaid
flowchart TD
    main["cmd/nyx"] --> cli["cli"]
    cli --> procedures["recon/procedures/*"]
    cli --> run["recon/run"]
    cli --> lookups["lookup/cve and lookup/iplookup"]
    cli --> setup["setup"]
    cli --> viewer["viewer"]
    cli --> threat["threatdata"]
    cli --> console["console"]
    procedures --> run
    procedures --> ipsource["ipsource"]
    lookups --> ipsource
    ipsource --> egress["egress"]
    run --> egress
    lookups --> egress
    threat --> egress
    egress --> config["config"]
    egress --> scope["scope"]
```

The arrow from procedures to `run` explains who owns the contract. At runtime the runner calls
procedures through `run.Procedure`. At build time the concrete procedures import that contract,
and the CLI chooses the implementations and their order. `ipsource` contains IP data clients
shared with the standalone IP lookup. Network access goes through `egress`, where target-contact
policy is enforced. [CLI wiring](../internal/cli/cli.go) · [Procedure contract](../internal/recon/run/procedure.go) · [Passive boundary](passive-boundary.md)

## Recon state, analysis and output

```mermaid
flowchart TD
    run["recon/run"] --> engagement["recon/engagement"]
    run --> store["recon/store"]
    run --> inventory["recon/inventory"]
    run --> analysis["recon/analysis/*"]
    run --> report["recon/report"]
    run --> console["console"]
    run --> output["recon/output"]
    engagement --> store
    engagement --> flock["flock"]
    inventory --> scope["scope"]
    analysis --> kinds["recon/kinds"]
    analysis --> origin["recon/origin"]
    origin --> kinds
    report --> output
    output --> kinds
    output --> schema["recon/output/schema"]
    output --> atomicfile["atomicfile"]
    kinds --> inventory
    kinds --> store
```

- **State.** `engagement` owns the working directory and its lock. `store` owns SQLite
  transactions, completed jobs and observations. `kinds` interprets stored records, while
  `inventory` and `scope` determine how assets relate to the engagement. The live run and
  read-only export both use `run.BuildScope`. [Engagement](../internal/recon/engagement/engagement.go) · [Scope construction](../internal/recon/run/scopebuild.go) · [Export](../internal/cli/export.go)
- **Addresses.** An address, prefix or address/port pair has one form: an IPv4-mapped address
  is its IPv4 address and a zone is dropped. `knowledge/ipaddr` normalises it once, where it
  enters nyx: an input, a stored record read by `run.BuildScope` or a reader, a source's answer
  or a DNS reply. `scope`, `inventory`, `contact` and `query` take normalised addresses and do
  not unmap them again. Egress normalises an address it is asked to dial before it checks
  scope. [Address forms](../internal/knowledge/ipaddr/ipaddr.go)
- **Results.** The runner derives analyses, builds an output snapshot and asks `output` to
  publish CSV and TXT files. It saves the change baseline after the files are written.
  `console` carries the progress events every command emits and writes them as log lines, or
  as JSON Lines under `nyx recon --progress=jsonl`.
  `report` writes recon's closing summary and its JSON envelope.
  [Render sequence](../internal/recon/run/runner.go) · [File writer](../internal/recon/output/output.go) · [Event log](../internal/console/console.go) · [Summary](../internal/recon/report/summary.go)

## Read-only queries

```mermaid
flowchart TD
    cli["cli"] --> query["recon/query"]
    query --> contact["recon/contact"]
    query --> run["recon/run"]
    query --> engagement["recon/engagement"]
    query --> store["recon/store"]
    query --> output["recon/output"]
    query --> results["viewer/results"]
    contact --> egress["egress"]
    contact --> run
    contact --> scope["scope"]
    run --> egress
    engagement --> flock["flock"]
```

`nyx recon list`, `scope`, `asset` and `findings` read an engagement the way `nyx recon export`
does: probe the directory, open the state database read-only, and rebuild everything inside one
`store.ReadOnly.View`, so every part of an answer agrees. `recon/query` rebuilds the scope with
`run.BuildScope`, renders the rows of every output file as the runner does, and indexes them with
the viewer's reader so that the files an item appears in, and the findings it has, match
`nyx view`. It takes no lock, creates nothing and makes no network request. The notes on what it shows come from `notes.md`, read once with `notes.Read` outside the view and without a lock, since a save replaces the file atomically and a reader sees the old file or the new one.

`recon/contact` gives the contact verdict. It asks the egress policy for its own decision, built by
the same constructor the runner uses with `--passive` off, through pure decision methods that never
dial, and names a refusal with a stable rule code. The verdict therefore cannot drift from what a
run does, and it adds nothing the policy refuses. [Query model](../internal/recon/query/model.go) · [Contact verdict](../internal/recon/contact/contact.go) · [Policy decisions](../internal/egress/policydecision.go) · [Passive boundary](passive-boundary.md)

**The run lock.** `.nyx/lock` is the `flock` that keeps a second run off an engagement, and is
unchanged. `engagement.Open` also takes a POSIX record lock (`fcntl` `F_SETLK`) on `.nyx/running`
and keeps that descriptor open until `Close`, the only place the file is opened for writing. A
query calls `engagement.Running`, which uses `internal/flock` to open the file read-only without
creating it and ask `F_GETLK`, so a lock is tested and never taken. A held lock is a run in
progress and a missing file is none. Because a query never holds a lock, it cannot delay a run or
make it exit `LOCKED`. [Engagement](../internal/recon/engagement/engagement.go) · [Run lock](../internal/flock/runlock.go)

## Viewer and setup

```mermaid
flowchart TD
    cli["cli"] --> viewer["viewer"]
    cli --> setup["setup"]
    cli --> edit["setup/configedit"]
    cli --> check["setup/keycheck"]
    edit --> setup
    edit --> config["config"]
    check --> egress["egress"]
    viewer --> results["viewer/results"]
    viewer --> notes["viewer/notes"]
    viewer --> screen["term/screen"]
    results --> notes
    notes --> flock["flock"]
    setup --> screen
    results --> schema["recon/output/schema"]
    output["recon/output"] --> schema
    screen --> layout["term/layout"]
    screen --> palette["term/palette"]
```

`nyx view` reads the engagement's CSV and TXT files. Writer and reader share the schema for
file names, columns, grouping and list separators. This lets the viewer open results without
loading the runner or opening a SQLite transaction. The viewer also reads and writes `notes.md`,
the one file it writes, through `viewer/notes`, which owns the file's format and saves a note by
replacing the file atomically under a short-lived `flock` on the engagement directory. The CLI
writes notes through the same package: `nyx recon notes add`, `replace` and `delete` call
`notes.Update`, which shares the viewer's save path, and `nyx recon notes list` reads with
`notes.Read`. A save needs neither the run lock nor a database, so notes can be saved during a run,
and no recon run touches the file. In `nyx setup`, the editor defines
`setup.Backend`, and the CLI wires configuration edits and credential checks into it.
Both terminal models use `term/screen` for the Bubble Tea program lifecycle.
[Results reader](../internal/viewer/results/read.go) · [Notes file](../internal/viewer/notes/save.go) · [Setup backend](../internal/setup/backend.go) · [Screen lifecycle](../internal/term/screen/root.go)

## Checking a dependency

From the repository root, these commands show the first-party packages linked into the binary
and the direct first-party imports of one package. Change the path in the second command to
inspect another node.

```sh
go list -deps ./cmd/nyx | grep '^github\.com/rafaelh/nyx/'
go list -f '{{join .Imports "\n"}}' ./internal/viewer/results | grep '^github\.com/rafaelh/nyx/'
```

# Nyx package architecture

Nyx builds one executable. `cmd/nyx` passes the environment, streams and signals to
`internal/cli`, which wires the commands to their implementations.

In the diagrams, `A → B` means A imports B directly. Labels omit `internal/`. For grouped
packages, including labels ending in `/*`, an arrow represents at least one member's import.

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
    procedures --> lookups
    lookups --> ipsource
    ipsource --> egress["egress"]
    run --> egress
    lookups --> egress
    threat --> egress
    egress --> config["config"]
    egress --> scope["scope"]
```

The CLI selects and orders recon procedures. Each procedure implements `run.Procedure`, the
interface the runner calls. Recon and standalone IP lookups share clients in `ipsource`, and the
eol-cves procedure searches the NVD with `lookup/cve`'s client, which `nyx cve` uses.
Production network I/O goes through `egress`, which enforces the contact policy.
[CLI wiring](../internal/cli/cli.go) · [Procedure contract](../internal/recon/run/procedure.go) · `nyx help passive-boundary`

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

- **State.** `engagement` owns the working directory and run lock. `store` manages SQLite
  transactions, completed jobs and observations. `kinds` interprets records. Both runs and
  exports use `run.BuildScope` to reconstruct scope and inventory.
  [Scope construction](../internal/recon/run/scopebuild.go) · [Export](../internal/cli/export.go)
- **Addresses.** At input boundaries, `knowledge/ipaddr` converts IPv4-mapped addresses to IPv4
  and strips zones from addresses, prefixes and address/port pairs. Scope, inventory, contact
  and query code consume this form. Egress also normalises dial addresses before checking scope.
  [Address forms](../internal/knowledge/ipaddr/ipaddr.go)
- **Output.** The runner derives findings and other analyses, builds a snapshot and publishes
  CSV and TXT files through `output` before saving the change baseline. `console` writes progress
  events as log lines or, with `--progress=jsonl`, JSON Lines. `report` writes the closing
  summary and JSON envelope.
  [Runner](../internal/recon/run/runner.go) · [File writer](../internal/recon/output/output.go) · [Event log](../internal/console/console.go) · [Summary](../internal/recon/report/summary.go)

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

`nyx recon list`, `scope`, `asset` and `findings` open the engagement database read-only.
Each answer uses one consistent SQLite snapshot (`store.ReadOnly.View`). Like export,
`recon/query` rebuilds scope and renders the output rows. It uses the viewer's index so file
membership and findings agree with `nyx view`. Queries read `notes.md` once outside the
transaction. Note saves are atomic. Queries make no network requests or writes.
[Query model](../internal/recon/query/model.go)

`recon/contact` uses the runner's egress policy with passive mode off to report permitted
contact and a stable rule code for each refusal. Its decision methods do not dial.
[Contact verdict](../internal/recon/contact/contact.go) · [Policy decisions](../internal/egress/policydecision.go)

A run holds an exclusive `flock` on `.nyx/lock` and a POSIX record lock on `.nyx/running`
until close. Queries detect a live run with `F_GETLK` on the second file. A missing file means
no run is active. Checking takes no lock, so a query cannot block a run.
[Engagement](../internal/recon/engagement/engagement.go) · [Run lock](../internal/flock/runlock.go)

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

`nyx view` reads CSV and TXT files directly. It shares the writer's schema for file names,
columns, grouping and separators. Its only writable file is `notes.md`. The viewer and
`nyx recon notes` share `viewer/notes` for reading and editing it. A save atomically replaces
the file under a short-lived directory lock, so notes can be edited during a run.
[Results reader](../internal/viewer/results/read.go) · [Note saves](../internal/viewer/notes/save.go)

The setup editor defines `setup.Backend`. The CLI supplies configuration edits and key checks.
Setup and the viewer both use `term/screen` to manage the Bubble Tea program.
[Setup backend](../internal/setup/backend.go) · [Screen lifecycle](../internal/term/screen/root.go)

## Checking a dependency

From the repository root, list the first-party packages linked into the binary, then the direct
imports of a package of interest.

```sh
go list -deps ./cmd/nyx | grep '^github\.com/rafaelh/nyx/'
go list -f '{{join .Imports "\n"}}' ./internal/viewer/results | grep '^github\.com/rafaelh/nyx/'
```

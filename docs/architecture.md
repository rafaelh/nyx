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
- **Results.** The runner derives analyses, builds an output snapshot and asks `output` to
  publish CSV and TXT files. It saves the change baseline after the files are written.
  `report` handles events and summaries for the console and machine-readable output.
  [Render sequence](../internal/recon/run/runner.go) · [File writer](../internal/recon/output/output.go) · [Event reporting](../internal/recon/report/report.go)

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
    viewer --> screen["term/screen"]
    setup --> screen
    results --> schema["recon/output/schema"]
    output["recon/output"] --> schema
    screen --> layout["term/layout"]
    screen --> palette["term/palette"]
```

`nyx view` reads the engagement's CSV and TXT files. Writer and reader share the schema for
file names, columns, grouping and list separators. This lets the viewer open results without
loading the runner or opening a SQLite transaction. In `nyx setup`, the editor defines
`setup.Backend`, and the CLI wires configuration edits and credential checks into it.
Both terminal models use `term/screen` for the Bubble Tea program lifecycle.
[Results reader](../internal/viewer/results/read.go) · [Setup backend](../internal/setup/backend.go) · [Screen lifecycle](../internal/term/screen/root.go)

## Checking a dependency

From the repository root, these commands show the first-party packages linked into the binary
and the direct first-party imports of one package. Change the path in the second command to
inspect another node.

```sh
go list -deps ./cmd/nyx | grep '^github\.com/rafaelh/nyx/'
go list -f '{{join .Imports "\n"}}' ./internal/viewer/results | grep '^github\.com/rafaelh/nyx/'
```

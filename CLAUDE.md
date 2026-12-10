# Working on nyx

nyx is a passive-first reconnaissance CLI written in Go. Start with [README.md](README.md)
for usage and [CONTEXT.md](CONTEXT.md) for domain terms. Use docs and past specs for context.
Check the current code and tests before treating a documented detail as a requirement.

## Development

- Run `make build` to produce `./nyx`. For manual recon runs, pass an `--output-dir` outside
  the checkout. The default is the current directory.
- Use `make lint` for the pinned linter. Claude's Go edit hook also runs `gofmt -w` on the
  edited file, so re-read it if a subsequent edit fails to match.
- Refresh embedded datasets with `make eol-data` or `make threat-data` and review the diff.
  The latter updates both `internal/threatdata/spamhaus` and `internal/threatdata/abusive`.
- Use Australian English in docs, comments and messages. Accept US spellings in input.
  Use conventional commit prefixes.

## Architecture

- Route production network I/O through `internal/egress`. Keep target contact separate from
  third-party requests so `--passive` can disable target contact. Key checks and threat-data
  updates contact only their sources. See [the passive boundary](docs/passive-boundary.md).
- Only `internal/ghauth` may invoke an external program, to read the GitHub CLI's saved token.
  Use `internal/flock` for the locks in `internal/recon/engagement` and `internal/threatdata`.
- Keep `run.Procedure` narrow. Put shared metadata in its `Describe()` and give behaviour that
  only some procedures need an optional capability interface, as `procedure.go` does.
- Keep SQLite transactions, snapshot retries and write ordering in the concrete `store`. Give a
  consumer with two data sources the smallest interface it uses, like `run.ScopeSource` or
  `console.Emitter`.
- Read settings and API keys through `internal/config`. Flags may override settings. Keep
  keys out of flags, environment lookups and output. Use `config.Secret` for redaction.
- Return command errors to `cli.Execute`, which prints them and selects the exit code.
  Preserve exit codes, error codes and existing JSON field names and types.
- Preserve stored attribute JSON names so old engagements can resume. Include every input
  and setting that changes a job's work in its key. Record a negative result as completed
  so a resumed run retries only unfinished or failed work. A plain re-run refreshes every
  procedure; see `internal/recon/run/refresh.go` and `--resume`.
- CSV columns can change. Update `internal/recon/output/schema` and [the output guide](docs/output.md)
  together when changing a file or its columns. When you change a writer's columns, move it to
  `bindCells` so it places values by column name rather than by position.

## Testing

- While iterating, run `go test` on the affected package. For the full check, `make test`
  vets all supported targets and runs the race suite. Leave cgo enabled for Linux race tests.
- Put command behaviour tests in `internal/cli/integration`. Use `clitest.New(t)` for a
  private config, environment and clock, and loopback fakes for network services.
- Use `t.Parallel()` for independent tests and `h.SetEnv` for per-run environment changes.
  Run tests that change the working directory serially. Keep child-process tests in
  `internal/cli/integration/process` so children cannot inherit another test's engagement lock.

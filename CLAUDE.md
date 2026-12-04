# CLAUDE.md

nyx is a passive-first reconnaissance CLI: a single static Go binary for macOS, Linux, and WSL
(Windows is not supported). The user-facing behaviour contract (flags, output files, exit codes, the
passive boundary) is the user guide in `docs/*.md` (all but `docs/todo.md` and `docs/release-preparation.md`, which are for maintainers; `README.md` is a short
introduction that links to each page). The domain vocabulary (engagement, scope input, procedure, job,
analysis, observation, record, record kind, shown, evidence, finding) is defined in the doc comments
of the packages that own each term: `internal/recon/run`'s package doc defines procedure, job and analysis.

## Commands

```sh
make build                      # ./nyx (CGO_ENABLED=0, -trimpath)
make test                       # go vet for all 4 GOOS/GOARCH targets, then go test -race ./...
make dist                       # dist/nyx-{darwin,linux}-{amd64,arm64}
go test ./internal/cli/...       # all CLI contracts and integration suites
go test ./internal/cli/integration/lookup -run 'TestCVE_' -count=1
make lint                       # golangci-lint pinned in tools/go.mod; config in .golangci.yml
make vuln                       # govulncheck pinned in tools/go.mod (contacts vuln.go.dev)
make eol-data                   # refresh internal/knowledge/eol/data from endoflife.date (needs curl, jq); review the diff
make threat-data                # refresh the built-in threat data (internal/threatdata/spamhaus/builtin.jsonl from spamhaus.org, internal/threatdata/abusive/snapshot.json from ipapi.is; needs curl); review the diff. ALLOW_SHRINK=1 lets through a list you reviewed that shrank to under half
make release-prep               # update deps, eol-data and threat-data, then lint, vuln and test; leaves changes to review
make release VERSION=vX.Y.Z     # tag, dist, verify the version stamp, push the tag and gh release create (docs/release-preparation.md)
```

- While iterating, run targeted tests without `-race`: the race detector roughly triples the cost.
  `make test` and CI keep it.
- Don't export `CGO_ENABLED=0` globally: `-race` needs cgo on Linux.
- `go.mod` pins a recent toolchain. With `GOTOOLCHAIN=local` and an older Go, builds fail.
- The `.claude/hooks/go-check.sh` PostToolUse hook runs `gofmt -w`, `go vet` and golangci-lint
  (new issues only) on each edited `.go` file. Exit 2 means it found something to fix. gofmt
  rewrites the file in place, so its contents may differ from what you just wrote.
- When running the binary by hand, use an `--output-dir` outside the repo. `output_dir` defaults
  to `.`, and `/output/` is gitignored.

## Hard invariants (enforced by tests)

- **Only `internal/egress` does network I/O.** `internal/egress/boundary_test.go` checks the
  non-test files of every package, for all four targets, and fails if any of them imports `net`,
  `net/http`, `crypto/tls`, `syscall` or `github.com/miekg/dns`. Uses of `golang.org/x/sys/unix`
  are limited to an allowlist: signals in `internal/cli` and flock in `internal/flock` (the lock that `internal/recon/engagement` and `internal/threatdata` take). No
  first-party package may import `os/exec`, except `internal/ghauth`, which runs the `gh` CLI once per
  recon run (twice for a gh too old for `--no-refresh`), and when `nyx setup` checks or tests gh's
  sign-in on a blank `github` row, only to read the token it already holds for github.com (it too may import no `net*`,
  `crypto/tls` or `syscall`). Procedures get `egress.Clients` and egress's own result
  types, never `net/*` types. Test files may use `net` (fake servers);
  `internal/egress/egresstest` is the fake DNS server.
- **Key tests contact sources only.** `nyx setup`'s key test sends one request to the tested
  source's host and never to a target (plus the DNS lookup of that host to the configured resolvers
  when `dns.resolvers` is set or `dns.tcp_only` is true); `keycheck.Run` builds its egress client with
  that one host.
- **Threat-data updates contact their sources only.** Only `nyx setup --update-threat-data` (and `u`
  on setup's Threat data tab) sends anything to `www.spamhaus.org` or `ipapi.is`, never to a target;
  no recon procedure, `nyx ip`, `nyx cve` or key test names either host (a test checks). When
  `dns.resolvers` is set or `dns.tcp_only` is true, the update's lookup of those two hosts is DNS to
  the configured resolvers.
- **Passive boundary.** DNS goes to the configured resolvers (`dns.resolvers`; the public ones by
  default), over TCP only when `dns.tcp_only` is true. Target-owned systems may only receive DNS
  lookups, TCP handshakes (read the unprompted banner, send nothing) and HTTP GET/HEAD to in-scope hosts. Egress enforces this
  through a `Policy` the runner rebuilds whenever the scope changes. Candidates and excluded
  hosts/addresses are never contacted as targets. A third-party client contacts only the source
  hosts its procedure declared, refusing one that is in scope or excluded; a candidate that matches a
  declared source (a storage account a redirect recorded) is asked as that source. `nyx ip --active` also completes TLS handshakes (no
  application data), through `egress.NewProbe`'s `Probe`, which alone has a TLS client: `Clients`
  never does, so recon procedures cannot handshake.
- The cross-target `go vet` in `make test` exists so that an untagged platform-specific call can't
  break one OS/arch unnoticed. If you change the target list, keep `TARGETS` in the `Makefile` in
  step with the list in `boundary_test.go`.

## Architecture

Package layout under `internal/`, grouped by who uses a package (Go package names are the last
path element, so code says `run.Runner`, not `recon/run.Runner`):

- `cli`, `clierr`, `config`, `input`, `scope`, `egress`, `ipsource`, `fault`, `testkit`, `ghauth`,
  `atomicfile` (every file replaced through a temporary file and a rename), `flock` (the engagement
  and threat-data locks) and `digest` (the short hashes in job keys): the
  composition root and packages every group uses. `ghauth` is the one package that runs another
  program (`gh auth token`); `cli` calls it, through `Deps.GHToken`, before a recon run's engagement opens and from
  setup's `Backend.GHSignIn`. `ipsource` is shared by recon procedures and
  `nyx ip`; `scope` by the recon engine and egress's `Policy` (which `nyx ip` builds too).
- `recon/`: the engine behind `nyx recon` (`run`, `store`, `engagement`, `kinds`,
  `inventory`, `origin`, `output` with its `schema`, `report`), its analyses in `recon/analysis/` (`findings`,
  `candidates`, `thirdparty`) and its procedures in `recon/procedures/`, with their shared helpers
  `httpsrc` and `serveraddr`.
- `lookup/`: `nyx cve` and `nyx ip` (`cve`, `iplookup`, and `batch`, which they share).
- `setup/`: the `nyx setup` model, with `configedit` and `keycheck` beneath it.
- `threatdata/`: the threat-data update, with the `spamhaus` and `abusive` lists and the `refresh`
  tool beneath it.
- `knowledge/`: pure knowledge packages with no I/O.
- `viewer/`: `nyx view`'s model (`viewer`: frame, tabs, lines, keys, the chooser) and, beneath it, `results`
  (finds the results directory, reads and parses the output files into sections and groups their rows;
  file I/O, no terminal work).
- `term/`: terminal presentation and display safety, including `screen`, the frame helpers (the root
  model, panic recovery and safe commands) that setup and the viewer share.

Flow: `cmd/nyx` → `internal/cli` (the command tree `nyx` → `recon` → `export`, plus `cve`, `ip`, `help`
and the help topics; cobra/viper flags, a pre-scan of the arguments, validation, help, signals, and
the one place that picks the exit code and writes the error) → `internal/recon/run.Runner` → procedures →
`internal/recon/store` (SQLite via `modernc.org/sqlite`, under `<engagement>/.nyx/`) → `internal/recon/output`
(CSV/TXT files) and `internal/recon/report` (the console log, the summary and the `--json` envelope).
`invocation` builds one `layout.Stream` (terminal, colour depth, width) for stdout and one for stderr,
and the human renderers take a stream where they once took a depth.
`nyx cve` skips the runner: `internal/cli/cve.go` (flags, stdin, the worker pool, the writing) →
`internal/lookup/cve` (the CVE record and its field table, the NVD client with its sliding window, the human
layout and the batch outcome), which reaches the NVD through `egress`'s third-party client.
`nyx setup` skips it too: `internal/cli/setup.go` (the checks that exit 2, then the wiring) →
`internal/setup` (the Bubble Tea model: tabs, text field, dialogs, change tracking; it does no I/O and
gets a `setup.Backend`, defined in `backend.go`) → `internal/setup/configedit` (the YAML document that keeps
comments and order, `Save`, and the `Store` that implements the Backend's file side) and
`internal/setup/keycheck` (one authenticated request to one source's host, through egress's third-party
client with no `Policy`; the NVD's status rules are shared with `nyx cve` through `cve.Meaning`).
`config.Check` parses and checks a file's bytes, which `Load` calls too.
`nyx setup --update-threat-data` skips the editor and the config: `internal/cli/threat.go` (the
branch in `runSetup`, the output, the `--json` envelope and the exit code) → `internal/threatdata`
(`Dir`, `Load`, the shared acceptance rules and `Update`, which reaches Spamhaus and ipapi.is
through `egress`'s third-party client with no `Policy`). The Threat data tab uses the same `Update`
through two more `setup.Backend` methods.
`nyx view` skips the runner and the config too: `internal/cli/view.go` (the checks, then the wiring) →
`internal/viewer` (the Bubble Tea model; it does no I/O beyond the `Read` it is given) →
`internal/viewer/results` (find, read, parse, group, and arrange: filter, current-only, sort). It reads only the output files and never opens the state
database, takes a lock or reaches the network.
`nyx ip` skips it too: `internal/cli/ip.go` (flags, stdin and the writing) → `internal/lookup/iplookup`
(the inputs, the sources, active probing, the record and its field table, the outcome and the
render), which reaches third parties and DNS through `egress` with no `Policy`, and the targets
through one `egress.NewProbe` per contacted address. Its outcome rules are shared with `nyx cve`
through `internal/lookup/batch`.

**Commands and errors.** `cli.Execute` alone picks the exit code and writes the error: a command
returns an error and prints none. The error is a `clierr.Error` (code, message, hint, input,
transient); `clierr.Problems` collects every validation problem into one `INVALID_INPUT` error, and
`config.Load` and `input.Parse` return it. Any other error is `UNEXPECTED_ERROR`, and a panic on the
main goroutine, in a job or in the store's writer is recovered. `Deps.Signals` (nil in tests that
don't send any; `cli.NotifySignals` in `main`) delivers signals: the first cancels, a second exits at
once. A new command needs only `AddCommand`, an `Example` and its help annotations
(`internal/cli/help.go`) to be in the root help and the pre-scan. **The exit codes, the error codes,
the five keys of the JSON error, the keys of the recon `--json` envelope (`data` and `meta`), and the
keys of the CVE record and of the `nyx cve` envelope, the keys of the `nyx ip` record and
envelope, and the keys of the threat-data update's envelope are a stable interface**: adding one is
compatible, renaming, removing or retyping one is a breaking change.
The default `nyx cve` selection leaves out the `affected_products` and `references` lists and has
their counts (`affected_products_count`, `references_count`); `--fields all` has both.

**Procedures** (`internal/recon/run/procedure.go`) implement `Name/Contact/Sources/Configured/Describe/Jobs/Run`;
`Describe` says what the procedure does and the key it needs or can use, for `nyx help procedures`
and setup. The key is declared only there: the runner does not run a procedure whose `Describe().Key`
it needs (not `KeyOptional`) while that key is blank (`run.ReasonNoKey`), so `Configured` checks only
other settings.
A procedure is one concrete way of carrying out a technique, and a job is one resumable unit of work
it performs and records.
- `Contact` is either `ThirdParty` or `Target`, never both. A procedure that would do both is split
  into two procedures. `None` is a procedure that only reads stored records (`banner-names`, `text-names`): it
  gets no clients and runs under `--passive`. Only `Target` procedures get HTTP/TCP target clients. They are skipped under
  `--passive`.
- A `Job.Key` must encode every input and setting that changes the work (for example a wordlist
  hash or crawl depth), so that changing a setting creates new jobs instead of reusing stale
  ones. Job results are persisted. A re-run executes only jobs that haven't completed, so
  resume works and failed jobs are retried.
- `Run` reports negative results (NXDOMAIN, closed port) as completed jobs with zero or more
  observations. A returned error means a transient failure: the job is retried on later runs.
  Wrap `run.ErrAbortProcedure` to abort the procedure's remaining jobs for this run.
- Optional interfaces: `WorkerCounter` (a custom pool size, used by ports),
  `Retiring` (completed jobs the procedure no longer yields are retired, so their evidence stops
  being current), `Evidencer` (names the source and supporting item a job gives a candidate;
  without it they are the procedure name and the job key, so a procedure whose key carries a setting
  must implement it or a changed setting would count twice), `CandidateSourcer` (maps each source
  its evidence is given under to its candidate family; a source no procedure names is a family of its
  own), `ASNExpander` (its netblocks under an input ASN's job are in scope; the asn procedure), and
  `Budgeted` (a per-run cap on the summed `Job.Cost` of the jobs sent; the runner defers the
  first job that would pass it and all after it, without failing or retiring them, and the
  summary reports the deferred cost; a job with `Job.Unbudgeted` set is admitted without a charge
  even after that). `Paid` marks a procedure whose source has no free plan that
  does its work: without its key (`run.ReasonNoKey`), the runner leaves it out of the output
  (no procedure state, no `not_configured` entry) instead of showing it as not-configured. `Required` marks a procedure others depend on, which
  `--skip` refuses. `Historical` marks a procedure whose addresses come from DNS history: an address that only such procedures
  observe is left out of the abusive-network check. Code outside a procedure never names a procedure: it asks the
  procedures through these interfaces.
- Procedures read state only through `run.View`, which offers scope, inventory and cached current
  records, and the queries several procedures share. A query only one procedure makes is written in
  that procedure, from `View.Scope`, `View.Inventory` and `View.Records`. Web procedures must use
  `ProbeHostnames()` (wildcard-aware), not the hostname records.
- The registry order is `defaultProcedures()` in `internal/cli/cli.go`, and that order matters (see
  its comment). The runner repeats passes over all procedures until no new work appears. After any
  procedure does work it flushes the store, rebuilds the scope (which also updates the egress Policy)
  and re-derives findings.
- An **analysis** is a record nyx produces itself rather than one a procedure observes: findings,
  candidate ranks, third parties derived from CNAMEs, and the addresses egress refused to dial (the
  guard). It is not part of a procedure and runs no jobs. `run.AnalysisNames` lists them
  (`findings`, `candidate-rank`, `thirdparty-cname`, `guard`). The store's `Complete` is for
  procedures and records a job as done; `Put` is for analyses and the guard, which write
  observations and no `jobs` row.

**Record kinds** (`internal/recon/kinds/table.go`) are typed handles. Procedures write with
`kinds.X.Obs(key, attrs)`, and readers decode with `kinds.X.Attrs(rec)`. A kind whose key is
made from its attributes (`resolution`, `third_party`, the port kinds and others) is a `Keyed`
handle: it writes with `kinds.X.Obs(attrs)` and makes the key itself (`kinds.X.Key(attrs)`), and
its `Attrs` fills in from the key what a record no longer current has lost. The store merges the
attributes that several procedures observed for one record, field by field. `omitempty` and pointer
fields carry meaning (see the comment at the top of `table.go`). A kind's showing rules
(counted, printed, written, used for findings) live with it, and visibility is decided at read
time from the current scope. An entity kind carries its own placement rule (in scope, candidate
or excluded).

**Derived on read, never stored by procedures.** `scope` (classifies hosts and addresses as
in-scope, candidate or excluded; a candidate whose `candidate_lookup` record has an address in an
in-scope netblock is in scope by address, `Scope.ByAddress`, while `ClassifyName` judges a name by
the roots alone), `inventory` (wildcards, provider hosts, port eligibility) and
`findings` are pure functions of the current records, scope, settings and date. The inventory
takes a name under an input root whose alias (CNAME) chain first leaves the roots at a target no
`providers.yaml` cname entry matches as a third party's platform (`provider.ThirdParty`, class
saas, named by the registrable domain): it is skipped by the checks that skip SaaS and listed as a
`cname` third party, and its address stays port-eligible. A cloud platform that runs target
workloads therefore needs a cname entry with no class. Risk procedures
(`internal/recon/procedures/risk`) store only *evidence* kinds. `internal/recon/analysis/findings` derives findings from
the evidence that is shown. A finding that is no longer derived stays on record but is marked not
current. Records keep `first_seen`/`last_seen`/`current` and are never deleted. The findings and
the other derived records (the `candidate_rank` of each candidate, ranked by `internal/recon/analysis/candidates`)
come from the runner's list of analyses in `internal/recon/run/derive.go`, each stored under its own
name with `Store.Put` and re-derived only when the kinds it reads, the inputs or the date change. An
analysis can return a hook that runs once its records are stored (the findings use one to announce a risen
severity and to keep the storage attribution for the render).

`nyx recon export` (`internal/cli/export.go`) reads an engagement without running it: `engagement.OpenReadOnly`
takes no lock, creates nothing and returns a `store.ReadOnly` whose `View` gives one snapshot, and
`run.BuildScope` classifies records with the same rules as a run. A kind a new procedure's scope depends on gets a row, with
its reader, in `scopeInputs` (`internal/recon/run/scopebuild.go`); `scopeKinds`, which triggers a
rebuild and which the candidate-rank analysis also reads, is derived from it. Scope also
depends on two settings, `in_netblock.enabled` and `in_netblock.max_names_per_address`: the runner
writes the run's values to the store's `meta` table before its first scope build, and `BuildScope`
reads them through `ScopeSource.Meta`, so an export classifies names as the last run did.

**Pure knowledge packages** with no I/O. In `internal/knowledge/`: `cloudstorage` (bucket naming,
S3/GCS/Azure), `provider` (shared infrastructure from CNAME suffixes, address ranges and ASNs; data
in the embedded `providers.yaml`), `eol` (end of security support; embedded endoflife.date data and
`products.yaml`), `banner` (product/version from SSH/FTP/SMTP banners), `orgname` (does a name
belong to an organisation input), `addrkind`, `dnsname`, `webpage` and `weburl` (canonical URLs,
service origins, URL authorities and static assets, shared by the web and archive procedures and
by egress). In
`internal/threatdata/`: `abusive` (ipapi.is's most-abusive network and ASN lists: the embedded
snapshot, refreshed by `make threat-data`, and the parser of its pages; the matches are information
only) and `spamhaus` (Spamhaus's DROP, DROPv6 and ASN-DROP lists: parsing, validation, matching and
the embedded `builtin.jsonl`, also refreshed by `make threat-data`). In `internal/term/`: `palette`,
`shellquote`, `sanitize` (strips terminal-acting characters from target-supplied text) and `layout`
(cell width, wrapping, tables, headings and rules for a terminal; the renderers take a
`layout.Stream` and return their plain output unchanged when it is not a terminal). Also `input`,
and in `internal/recon/`, `origin` (origin-behind-CDN decisions, which the `origincheck` procedure
and the findings both call so they can't disagree) and `analysis/thirdparty`. The built-in wordlist
and sensitive-path list are embedded in `internal/config/builtin/`.

**Config** (`internal/config`): the config file is the only source of settings and keys; flags
override it, and unknown keys are rejected. No setting or key is read from the environment (no
`NYX_*` variable, no `NVD_API_KEY`, no `.env`), except that when `keys.github` is blank the `github`
procedure (a `run.GHSignIn`) uses the token `gh` hands over, which is redacted like a key. `config` reads only `HOME` and `XDG_CONFIG_HOME`, from the `config.Env` passed in
(`Deps.Env`), never with `os.Getenv` or viper's `AutomaticEnv`. API keys come only from
`keys.<source>`; tests set one with the harness's `h.SetKey` (and any setting with `h.Set`). They are
`config.Secret` values and get redacted from all output, so never add a key flag or log a key.
A setting is a field in `Settings` and a row in `table` (`internal/config/settings.go`), whose order
is the flags' help order; the row registers the flag and holds the default, the checks and the text.

**Output** files are written to `.nyx/tmp` and then renamed into place. A file is written only
when it has rows, and is removed once it has none. `internal/recon/output/schema` (a leaf) describes
every file: its name, format and `nyx view` tab, each column's type and list separator, and the
group-by column. `output.Default()` builds its files from it (and panics if a schema file has no
rows or a rows function no schema file), `findings` takes its risk files' columns from it, and the
viewer reads it for tabs, grouping, lists, sort levels and colours, sniffing names only for files
it does not know. A new file or column is declared there.

## Testing

- `internal/cli` owns the command tree, shared flag and error contracts, and tests of private
  implementation details. Behaviour tests under `internal/cli/integration` drive `cli.Execute`.
  Choose `lookup` for IP and CVE, `setup` for the editor and threat-data updates, and `view` for
  the results viewer. `recon` covers engagement lifecycle, budgets, summaries and export.
  `recon/procedures` runs discovery and analysis scenarios against a simulated network.
  `docs` checks the user guide. `process` owns the child binary, signals, crashes and PTYs.
- Start an in-process test with `clitest.New(t)`. Call `h.Run(args...)` for a full command line or
  `h.Recon(args...)` to use the test's temporary output directory. The harness supplies a private
  config, environment and clock fixed at 2026-11-01 UTC. Fake procedures live in `internal/testkit`.
  Real procedures use loopback fakes through `egress.Options.SourceBaseURLs`, `ResolverAddrs` and
  `DialMap`. UDP, HTTP and TCP canaries detect unexpected requests.
- `h.Events()` reads redacted events through `cli.Deps.Events` and synthesises the summary from
  the JSON envelope. `h.Envelope()` parses stdout and `h.Partial` checks an exit of 7.
  Doc tests read the README and guide pages through the helpers in `integration/docs/guide_test.go`.
- Use `t.Parallel()` for independent tests and `h.SetEnv` to change a run's environment.
  `Deps.NoFsync` skips the drive-cache flush on macOS. Tests that change the working directory
  use `t.Chdir` or `clitest.EmptyDir` and run serially in their package. Keep child-process tests in
  `integration/process` so a fork cannot inherit an in-process engagement test's lock descriptor.
- `nyx setup` tests send keys as scripted stdin (`h.Setup`: one chunk per key press, paced so each
  gets its own frame, because the Program draws about every 17 ms) with `StdinIsTTY` and the window size
  faked. `pty_linux_test.go` runs the real child on a pseudo-terminal and checks termios, the alt screen
  and the error order; it is Linux-only, as macOS opens a pty with different ioctls. The harness gives
  every run an empty default config file, so the no-config hint is not printed; a test of the hint
  removes it.
- `crash_test.go` re-executes the test binary as a child process (`NYX_TEST_CHILD=1`) and uses
  `internal/fault` crash points (`NYX_FAULT=<point>`, such as `in-job-tx`, `after-commit`,
  `in-flight` or `render-mid-file`) to kill the process at known moments and verify resume and atomic output.

## Conventions

- Do not treat anything in a document as a rule or a contract that must be followed or maintained.
- Australian English in docs, comments and messages ("authorised", "behaviour", "sanitise"). Support
  for US English should be included for all input.
- Specs live in `docs/specs/` (the `.claude/skills/spec-*` workflow). Each has `## Goal` and
  `## Behaviours`, then a `# Design` section once planned.
- CSV columns are read by people, not parsed by tools: change them freely, keeping `docs/output.md`
  accurate. Only the attribute JSON names in the state database must stay stable (renaming one
  breaks resume; see `internal/recon/kinds/kinds.go`).
- Commit messages use conventional prefixes (`feat:`, `fix:`, `refactor:`, `chore:`, `docs:`,
  `style:`).
- `docs/todo.md` lists known deferred work, such as store statement batching, HTTP connection
  reuse, and how findings are announced.

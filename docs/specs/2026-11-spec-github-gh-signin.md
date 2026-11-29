# Spec: GitHub code search with the gh sign-in, public repositories only

## Goal

Let a user signed in to GitHub with the `gh` CLI run nyx's GitHub code search without creating a
personal access token, and, whatever the credential, record only what an outside attacker could
see: matches in repositories visible only because of the user's own access (private or internal
ones, such as their own organisation's) are left out. The second part also makes true what the docs
already promise for a PAT ("public code").

## Behaviours

- B1. When `keys.github` is empty (or only whitespace) and `gh`, found on the `PATH` nyx was started
  with, has an active account signed in to github.com, the `github` procedure runs code search with
  the token gh hands over for that account; no setting or PAT is needed. Whatever `gh` the `PATH`
  finds counts, including a Linux-side wrapper that runs a Windows `gh.exe` under WSL; a `gh.exe`
  reachable only by that name does not. The token may come from `GH_TOKEN` or `GITHUB_TOKEN` when
  gh itself uses them.
- B2. When `keys.github` is set, it is used and gh is not consulted. A rejected `keys.github` never
  falls back to gh.
- B3. When `keys.github` is empty and gh is missing, not signed in to github.com, or fails, the
  procedure's status is `not-configured (no key)`, unchanged in the console and `--json`; the console
  adds one line naming both fixes (set `keys.github`, or run `gh auth login`). When gh is found but
  fails (an error, a time-out, or output that is not a single token), the console also says so in
  one sanitised line, without gh's raw output.
- B4. nyx runs gh at most once per `nyx recon` run and only to obtain its token, and not at all when
  `keys.github` is set or the `github` procedure is skipped. The one exception is a gh older than
  2.103 that rejects `--no-refresh`: nyx then runs it once more without that flag, since such a gh
  never refreshes a token (amended by D3). `nyx recon export`, `nyx cve` and
  `nyx ip` never run gh. nyx asks gh only for a token it already holds, and does not ask it to sign
  in, refresh a token or contact GitHub. nyx gives up on gh after 15 seconds (as setup's key test
  does), and an interrupt while gh runs ends the run as it does today.
- B5. Searches with gh's token go to GitHub exactly as with a PAT: the same passive boundary,
  rate-limit waits, stop conditions and sanitising. When GitHub refuses gh's token for any reason
  other than a rate limit (a 401, or a 403 or 429 that is not a rate limit), the procedure stops for
  the run as it does for a PAT, and the message says the token came from gh and suggests
  `gh auth login`.
- B6. When the `github` procedure uses gh's sign-in, the console says so once, showing no token and
  looking nothing up over the network.
- B7. The token borrowed from gh is redacted like a key: it never appears in console output,
  `--json`, error messages, files, the engagement database or setup's screen.
- B8. Whatever the credential, only matches in repositories GitHub reports as public are recorded.
  A match in a private or internal repository, or one whose visibility GitHub does not report, is
  dropped silently: no row, no hostnames, nothing counted. Public repositories are recorded like any
  other, including ones owned by the signed-in user or their organisations.
- B9. `github.max_results` counts only recorded public matches: nyx reads further pages to fill it,
  up to GitHub's 1,000-result ceiling. Unless GitHub can be asked for public code only, the docs warn
  that private matches count towards that ceiling and can hide public ones beyond it.
- B10. Once `--redo github` has searched a root again, no output file lists any repository, path or
  URL from a non-public repository recorded for that root by an earlier run, current or not; a root
  whose search fails keeps its earlier rows until a later run's search of it succeeds. Hostnames
  earlier runs found that way are treated like any name a redo no longer finds: they stay on record
  and listed, no longer current unless another procedure still observes them, and other procedures'
  records of them stay. Before the redo, earlier rows that are current stay as they are; earlier rows
  that were already no longer current stop being listed. Switching between a PAT and gh does not
  repeat completed searches (amended by D13, D14, D16).
- B11. In `nyx setup`, when `keys.github` is empty, the Keys tab says the `github` procedure will use
  gh, and whether gh is found and signed in to github.com, decided without sending anything over the
  network. Setup does not run gh while `keys.github` is set; otherwise it checks gh once when the
  Keys tab first shows the `github` row, and again each time `t` is pressed on it. `t` on the
  `github` row tests gh's token with the same one request to `api.github.com` that a PAT test sends.
  Testing gh's token is not an unsaved change, and setup never saves gh's token, or the result of
  testing it, to the config file.
- B12. Every user-facing text that says `github` needs `keys.github`, that keys come only from the
  config file, that nyx needs no other tool, or that nyx runs no other program (the README, the
  sources, configuration, output and passive-boundary pages, the procedures help topic) describes the
  gh fallback. The passive-boundary page says nyx runs one local program, gh, only to read the token
  it holds. Every list of the environment variables nyx reads includes `PATH` and notes that gh reads
  its own. The docs also say that the searches are made as the signed-in account and `--skip github`
  prevents that, that `GH_TOKEN`/`GITHUB_TOKEN` can reach nyx through gh, that gh's token shares the
  account's code-search rate limit with other use, and that only public repositories are recorded.
  They also say that an engagement recorded before this change keeps its earlier code-search rows
  until `--redo github`, and that after the redo the engagement's `.nyx` database still holds the
  earlier records (share the output files, not the `.nyx` directory) (amended by D15, D17).

## Out of scope

- Having gh run the searches (`gh api` per page): nyx borrows only the token, so egress keeps
  handling the traffic.
- Reading gh's `hosts.yml` without running gh: gh usually keeps the token in the system keyring.
- Dropping public repositories owned by the signed-in user or their organisations: an outside
  attacker sees those, so they stay.
- Ignoring `GH_TOKEN`/`GITHUB_TOKEN` (critic, declined): whatever token gh hands over is used, and
  the docs say so.
- Hiding hostnames found only in private code after a redo (critic, declined): once found, a name
  stays; only the code-search evidence goes.
- Counting or reporting dropped private matches: they are dropped silently.
- Searching every root again automatically to clear old private rows: they go after
  `--redo github`.
- Carrying the credential source in the `--json` envelope (critic, declined): a console line and the
  docs are enough.
- Splitting this into two specs (critic, declined).
- Running gh only when the `github` procedure has a job to send (D6, declined): gh runs up front,
  and the "using gh" line shows even when every root is already searched.
- Deleting the earlier code-mention records after a redo (D15, declined): the docs say the
  database keeps them.
- A console or summary note telling users of existing engagements to run `--redo github` (D17,
  declined): the docs say so.

# Design

## External facts

Probed on 2026-11-29 with gh 2.105.0 on Linux. No external data is embedded.

- F1. `gh auth token --hostname github.com` prints the active account's token and `\n` on stdout
  and exits 0. *Confirmed live.*
- F2. `GH_TOKEN`, and `GITHUB_TOKEN`, override the stored token for github.com in `gh auth token`:
  gh prints the variable's value back. *Confirmed live* (dummy values).
- F3. With no token for the host, gh writes `no oauth token found for <host>` on stderr and exits 1.
  *Confirmed live* (`--hostname nosuch.example`); the text is in `pkg/cmd/auth/token/token.go`.
- F4. An unknown flag gives `unknown flag: --<name>` on stderr and exit 1. *Confirmed live* on
  2.105.0. That older gh uses the same cobra/pflag text is *assumed*.
- F5. gh's exit codes are 0 (success), 1 (any failure), 2 (cancelled) and 4 (authentication
  required). *Confirmed live* (`gh help exit-codes`).
- F6. `--no-refresh` arrived in gh 2.103.0 with opt-in expiring tokens (`gh auth login --expiring`).
  Without it, gh refreshes an expired or near-expiry refreshable token against github.com before
  printing it. With it, gh returns the stored token without contacting the token endpoint. Older gh
  has no refreshable tokens. *From docs* ([manual](https://cli.github.com/manual/gh_auth_token),
  [cli/cli#14453](https://github.com/cli/cli/pull/14453), release notes); the help text was
  *confirmed live*.
- F7. gh's update check runs only when `GH_NO_UPDATE_NOTIFIER` and `CODESPACES` are empty, it is not
  in CI, and stdout and stderr are both terminals. *From source* (`internal/update/update.go`).
- F8. gh's telemetry: `GH_TELEMETRY` wins (`off`, `0`, `false`, `no` or `disabled` turn it off),
  then `DO_NOT_TRACK`, then gh's config. When enabled, gh spawns a detached `gh send-telemetry`
  child as it exits. *From source* (`internal/telemetry/telemetry.go`, `internal/ghcmd/cmd.go`).
- F9. A Linux-side wrapper that runs a Windows `gh.exe` under WSL may end the token with `\r\n`.
  *Assumed*. D4 accepts either line ending, so being wrong costs nothing.
- F10. In a code search result, `repository` carries `private` (a boolean) and **no** `visibility`
  key. *Confirmed live*:
  `gh api -X GET search/code -f q='ShouldCheckForUpdate repo:cli/cli' -H 'Accept: application/vnd.github.text-match+json' --jq '[.items[].repository | {private, has_visibility: has("visibility")}]'`.
- F11. Code search does not honour `is:public` or `is:private`: each gives `total_count` 0 for a
  query that otherwise has results. *Confirmed live* (the same command with ` is:public` added).
  GitHub therefore cannot be asked for public code only, and B9's docs warning applies.
- F12. Internal repositories report `private: true`. *From docs* (the REST repository object). D10
  records only `private: false`, so this fact matters only if an internal repository reported
  `false`. That can't be probed without an enterprise organisation.
- F13. Code search needs an authenticated request. A gh OAuth token has the `repo` scope by default,
  so its searches include private repositories the account can read. *From docs*; the user's own gh
  token's scopes were *confirmed live* (`gh auth status`).
- F14. Authenticated rate limits belong to the user, so all of an account's tokens share the code
  search limit (10 requests a minute). `/rate_limit` accepts an OAuth token and costs nothing.
  *From docs*.

## Decisions

- D1. **One package runs gh.** A new `internal/ghauth` is the only first-party package allowed
  `os/exec`. `boundary_test.go` gets an allowlist entry for `/internal/ghauth` (in the style of
  `unixAllowed`), and its message and the `CLAUDE.md` hard invariant name the exception. *Why:* it
  keeps program execution in one place a reader can audit. The follow-up about replacing the ban
  stays a follow-up.
- D2. **How gh is run.**
  - nyx searches the `PATH` from `Deps.Env` itself. It skips empty and relative entries and takes
    the first regular, executable file named exactly `gh`, then runs that absolute path.
  - The arguments are `auth token --hostname github.com --no-refresh`, with stdin empty.
  - The environment is `Deps.Env` plus `GH_NO_UPDATE_NOTIFIER=1`,
    `GH_NO_EXTENSION_UPDATE_NOTIFIER=1`, `GH_PROMPT_DISABLED=1` and `GH_TELEMETRY=off`, appended last
    so they win. Everything else (keyring access, `GH_CONFIG_DIR`, `GH_TOKEN`, a WSL wrapper's
    variables) passes through.
  - stdout and stderr are captured with a 64 KiB cap each, and neither is ever shown.

  *Why:* `--hostname` pins github.com whatever `GH_HOST` says. `--no-refresh` (F6), the stdout pipe
  (F7) and the overrides (F7, F8) keep gh from contacting GitHub (B4). Go's `exec.LookPath` reads the
  process's `PATH`, but the harness's lives in `Deps.Env`, and lint forbids `os.Getenv`. Relative
  entries are skipped for the reason Go's `ErrDot` exists. Only the name `gh` is looked up (B1).
- D3. **Old gh** (user). If gh exits non-zero and its stderr contains `unknown flag: --no-refresh`
  (F4), nyx runs it once more without the flag, and that result is final. *Why:* a gh older than
  2.103 cannot refresh (F6), and Ubuntu's packaged gh is far older. B4 is amended.
- D4. **Classifying gh's answer.** `ghauth.Lookup(ctx, env config.Env) Result`, where
  `Result{State; Token config.Secret; Problem string}` and the state is one of these:
  - `Missing`: no `gh` on the `PATH`.
  - `SignedIn`: exit 0, and stdout, after removing one trailing `\n` or `\r\n`, is 1 to 1024 bytes of
    printable ASCII with no spaces.
  - `SignedOut`: a non-zero exit, with stderr containing `no oauth token found for github.com` (F3).
  - `Failed`: anything else. `Problem` is a fixed nyx phrase: `timed out after 15s`,
    `exited with status N`, `printed something other than a single token`, or `could not be started`.
    Nothing gh wrote is included.

  *Why:* B3 separates "found but failed" from "not signed in", and its "without gh's raw output"
  means nyx's own words.
- D5. **Time-out and interrupt.**
  - One 15-second budget (`context.WithTimeout`) covers both attempts.
  - `cmd.Cancel` kills gh, and `cmd.WaitDelay` (1 s) stops a grandchild, such as `gh.exe` under a WSL
    wrapper, that holds the pipes from keeping nyx waiting. There is no process group, because that
    needs `syscall`, which is banned.
  - When a signal cancels the context, `Lookup` returns at once. `runRecon` carries on into the
    run, which sees the cancelled context and ends as an interrupted run does today. There is no new
    exit path, and a second signal still exits at once.
- D6. **When recon runs gh** (user: up front).
  - `runRecon` runs gh after the validation returns (`probs.Err()`, the engagement probe, the
    absent check) and before `engagement.Open`.
  - It runs gh only when some procedure that implements the new marker `run.GHSignIn`
    (`GHSignInKey() string`, which gives the key source, `github`) is not in `Settings.Skip` (which
    covers `--skip` and the `skip` setting), and that source's key is blank after
    `strings.TrimSpace`.
  - It runs gh once, whatever number of such procedures there are.

  *Why:* the redactor must hold the token before the store, console, events, failure writer and
  egress are built (D7). It also keeps "code outside a procedure never names a procedure".
  `nyx recon export`, `nyx cve`, `nyx ip` and `nyx setup --update-threat-data` never call it.
- D7. **Getting the token to egress and the redactor.**
  - When the state is `SignedIn`, the cli sets `settings.Keys[source] = token`, rebuilds
    `red = keyRedactor(settings.KeyValues())` and calls `inv.fw.setRedactor(red)`, all before
    `engagement.Open`, `newEmitter` and `WithSettings`. Every consumer then redacts the token with no
    API change.
  - `run.Config.Borrowed map[string]run.Borrowed` (`Borrowed{From string; Problem string}`: `From`
    is `gh` on success, and `Problem` is set when gh failed) is copied into the new `run.Env.Borrowed`
    and offered as `View.Borrowed(source)`. `config.Settings` gains no runtime field.
  - The `github` procedure's `Configured` treats a blank (whitespace-only) key as no key, which B1
    and B3 need. Today `httpsrc.Configured` accepts `"   "`.
  - Job keys don't change, so switching between a PAT and gh repeats nothing (B10).
- D8. **Console-only lines.**
  - A new event type, `note` (`name`, `text`), renders at Info level. `report.Warnings` keeps only
    warnings, so the `--json` envelope is unchanged (with `--json` the console isn't used at all),
    and `--quiet` hides a note like any Info line.
  - A new optional interface, `run.GateNoter`, with
    `GateNotes(e Env, ok bool, reason string) []string`. `runProcedure` calls it the first time it
    gates a procedure in a run and emits each line once.
  - The `github` procedure returns:
    - when `ok` and `From == "gh"`: `using the gh sign-in for github.com` (B6);
    - when `!ok` and the reason is `ReasonNoKey`: first `gh did not hand over a token: <Problem>`
      if gh failed, then `set keys.github, or run gh auth login to use gh's sign-in` (B3).

  The `not-configured (no key)` line itself is unchanged.
- D9. **B5's message** (user: warning).
  - `search` splits today's 403/429 case. A refusal is one with no rate-limit signal (`resetWait`
    gives `!ok`). A rate limit is one whose wait is too long or repeated too often.
  - For a 401, or a refusal, with a token from gh, `Run` calls
    `run.Warnf(ctx, "github: GitHub refused the token from gh (HTTP %d); run gh auth login")` before
    it returns today's abort error. The runner's generic `quota spent or key rejected` warning still
    follows.
  - A PAT, and every rate limit, keep today's messages. The warning also lands in `--json`
    `meta.warnings`; you accepted that.
- D10. **Public only** (B8). `match.Repository` gains `Private *bool \`json:"private"\``. A match is
  recorded only when `Private != nil && !*Private`. A dropped match adds no row and no hostnames, and
  doesn't count towards the cap. *Why:* the result has no `visibility` (F10), and internal
  repositories say `private: true` (F12).
- D11. **Paging** (B9).
  - `per_page` is always 100.
  - `recorded` counts the public matches kept: the loop stops once it reaches `max`, and trims the
    last page to `max − recorded`.
  - `seen` counts every item for the `total_count` stop.
  - The loop also stops on an empty page or after page 10.

  *Why:* `per_page` must not change between pages, and 100 needs the fewest requests when private
  matches thin the pages out. GitHub can't filter to public code (F11), so the docs carry B9's
  warning.
- D12. **Setup** (B11).
  - `setup.Source` gains `GHSignIn bool`, which `setupSources` sets for a source whose procedure
    implements `run.GHSignIn`.
  - `setup.Backend` gains `GHSignIn(ctx) GHState` (`State`, `Problem`, `Token`). The cli's
    implementation calls `Deps.GHToken` and registers the token with the `secrets` tracker
    (`inv.fw`) before it returns. The model adds the token to its own scrub list before anything is
    drawn.
  - When the check runs:
    - as a `tea.Cmd`, the first time the Keys tab is drawn while that row's current value is blank
      (setup opens on the Keys tab, so usually at start);
    - again on each `t` on that row while it is blank. When the state is `SignedIn`, `t` then sends
      `Backend.Test(ctx, "github", token)`, the same single `keycheck` request a PAT test sends.
  - Nothing runs while the row's value is not blank, and an edit drops a pending result (`gen`).
  - The row reads:
    - note: `empty: the github procedure will use gh's sign-in`;
    - status: `checking gh…`, `gh signed in to github.com`, `gh not signed in to github.com`,
      `gh not found`, or `gh failed: <Problem>`;
    - after `t`: `gh's token accepted`, `gh's token rejected`, or `gh's token: could not check: …`.
  - The gh state and test result sit in their own `keyRow` fields, which `changed()`, `edits()` and
    the key-test records ignore. Testing gh's token is therefore not an unsaved change, and nothing
    about it is saved.
- D13. **Earlier rows** (user: new record kind).
  - The Go handle `kinds.CodeMention` is renamed `kinds.LegacyCodeMention`. It keeps the name
    `code_mention` in the database, and gets a new kind flag, `Legacy`.
  - A new `kinds.CodeMention` is named `public_code_mention`. It has the same attribute JSON names,
    `Singular`, `Category` (`code mentions`), `Change` (`code mention`) and `HostAttr` (`root`). The
    `github` procedure writes only the new kind.
  - Rules for a `Legacy` kind:
    - It is shown and counted only while current.
    - In `Totals`, it is not counted when a current record of the new kind has the same key (as with
      `isConfirmed`).
    - `code-mentions.csv` lists new-kind rows whether current or not, and a legacy row only while it
      is current and no new-kind record has its key.
    - In `entriesOf`/`compare`, an entry made only of legacy records that are no longer current gives
      no `gone` change, and leaves the baseline.

  *Why:* a record that is no longer current loses its attributes, so its kind is the only lasting
  sign that it predates the visibility check. A public match the redo finds again keeps its change
  label and key, so it is neither `gone` nor `new`. A root whose redo search fails keeps its job's
  old observations, so its rows stay until a search succeeds (B10 amended).
- D14. **Hostnames after a redo** (user: like any redo). Nothing special is built. A name that only
  private code gave goes not-current after the redo, as any name the redo no longer finds does, and
  stays on record and listed.
- D15. **The database after a redo** (user: the docs say so). Records are still never deleted. The
  output page says that the engagement's `.nyx` database keeps the earlier records, so you share the
  output files and not `.nyx`.
- D16. **Rows already not current before the upgrade** (user: dropped at the upgrade). Because of
  D13's "only while current", they stop being listed at the first run after the upgrade. B10 is
  amended.
- D17. **Existing engagements** (user: docs only). There is no console or summary note. The docs say
  that the earlier rows stay until `--redo github`.
- D18. **Test seam.**
  - `cli.Deps.GHToken func(context.Context, config.Env) ghauth.Result`. `DefaultDeps` sets
    `ghauth.Lookup`. The harness sets a recording fake (a call count, the deadline of the context it
    got, a scripted result, and an option to block until the context is done).
  - Real execution is tested in `internal/ghauth`, and in one `TestChildProcesses` subtest with a
    fake `gh` on the child's `PATH`.

  *Why:* cli tests run in parallel, and a fork can briefly hold another test's engagement lock.
- D19. **Docs** (B12). The README, `docs/sources.md` (GitHub code search), `docs/configuration.md`
  (the environment list gains `PATH` and a note that gh reads its own; the keyed sources), and
  `docs/output.md` (code-mentions.csv is public only; earlier rows, the redo and the database note).
  Also `docs/passive-boundary.md` (one local program, gh, run only to read the token it holds), the
  procedures help topic (`internal/cli/procedures_topic.go` and the help text it feeds), and the
  `CLAUDE.md` invariants and layout.

## Files

- New: `internal/ghauth/ghauth.go` (`Lookup`, the `PATH` search, the run, the classification, the
  overrides) and `internal/ghauth/ghauth_test.go`.
- `internal/egress/boundary_test.go`: the `os/exec` allowlist for `/internal/ghauth`.
- `internal/cli/cli.go` (`Deps.GHToken`, `DefaultDeps`), `internal/cli/recon.go` (the borrow before
  `engagement.Open`, the rebuilt redactor, `run.Config.Borrowed`), `internal/cli/setup.go` and
  `internal/cli/setup_info.go` (the `GHSignIn` backend method, `Source.GHSignIn`, the secrets
  tracker), `internal/cli/harness_test.go` (the fake), and new test files such as
  `internal/cli/gh_test.go` and `internal/cli/setup_gh_test.go`.
- `internal/recon/run/procedure.go` (`GHSignIn`, `GateNoter`, `Borrowed`, `Env.Borrowed`,
  `View.Borrowed`), `internal/recon/run/runner.go` (gate notes once per run; `Config.Borrowed`), and
  `internal/recon/run/changes.go` (the silent legacy entries).
- `internal/recon/report/report.go` (the `note` event at Info level; check that `envelope.go`'s
  `Warnings` drops it).
- `internal/recon/procedures/github/github.go`: blank-key `Configured`, `GHSignIn`, `GateNotes`, the
  `private` filter, paging, the 403/429 split and the gh warning, and the new kind.
- `internal/recon/kinds/codemention.go` (both kinds), `internal/recon/kinds/kinds.go` (the `Legacy`
  flag), `internal/recon/kinds/visibility.go` (the `Legacy` showing and counting rules), and
  wherever kinds are registered (`table.go`).
- `internal/recon/output/codementions.go` (both kinds, de-duplicated by key).
- `internal/setup/backend.go`, `internal/setup/model.go`, `internal/setup/tabs.go`, and
  `internal/setup/view.go` if the key hints change.
- Docs: `README.md`, `docs/sources.md`, `docs/configuration.md`, `docs/output.md`,
  `docs/passive-boundary.md`, `internal/cli/procedures_topic.go` and `CLAUDE.md`.

## Tests

A "fake GitHub" is the harness's loopback HTTP server, reached through
`egress.Options.SourceBaseURLs`. A "fake gh" is `Deps.GHToken` in cli tests and a shell script in
`internal/ghauth` tests. Behaviours marked **[mutation]** are the ones `/spec-develop` should
mutation-check.

- **ghauth (B1, B3, B4, B7)**, package tests with `#!/bin/sh` scripts.
  - Write every script once in `TestMain`, before any parallel test forks. Writing a script while
    another goroutine forks gives `ETXTBSY` on Linux (Go issue 22315).
  - PATH search:
    - no `gh` on the `PATH` gives `Missing`;
    - a non-executable `gh` and a directory named `gh` are skipped;
    - empty and relative entries are skipped (a `gh` in the working directory is not run);
    - the first match wins;
    - a `gh.exe` alone gives `Missing`.
  - Arguments and environment: the script records them. The arguments are exactly
    `auth token --hostname github.com --no-refresh`; the four overrides are present and win over
    conflicting values; the caller's `GH_TOKEN` passes through; stdin is at EOF.
  - Output:
    - `tok\n` and `tok\r\n` give `SignedIn`;
    - two lines, empty output, a space, a control character, more than 1024 bytes, and exit 0 with
      empty stdout give `Failed` (`not a single token`);
    - exit 1 with `no oauth token found for github.com` gives `SignedOut`;
    - exit 1 with any other text gives `Failed` (`exited with status 1`), and the `Problem` does not
      contain the script's marker text;
    - exit 4 gives `Failed`.
  - D3:
    - `unknown flag: --no-refresh` leads to exactly one more run without the flag, and that run's
      result is final;
    - any other failure is not retried;
    - a retry that fails gives `Failed`;
    - the retry shares the one deadline.
  - D5:
    - a script that sleeps gives `timed out after 15s`. Make the budget a package variable that the
      test shortens, and check its default is 15 s;
    - cancelling the context returns promptly;
    - a backgrounded grandchild that holds stdout open doesn't hold `Lookup` past `WaitDelay`.
- **B1** (cli): with `keys.github` empty, or whitespace only, and the fake gh `SignedIn`, the fake
  GitHub sees `Authorization: Bearer <gh token>` and rows are recorded.
- **B2** **[mutation]**: with `keys.github` set, the fake gh is never called (count 0) and the PAT is
  sent. When the fake GitHub answers that PAT with a 401, the procedure stops for the run, the fake
  gh is still not called, and no request carries the gh token.
- **B3**:
  - For each of `Missing`, `SignedOut` and `Failed`, the console line is
    `github not-configured (no key)`, and the `--json` `not_configured` entry is the same as today.
  - The hint note appears once.
  - The `gh did not hand over a token:` note appears only for `Failed`. That covers a time-out, an
    error and bad output; ghauth's tests check its text has no raw gh output.
- **B4** **[mutation]**:
  - gh is called exactly once per run, even when the runner makes several passes. A second run
    calls it once again.
  - It is not called with `keys.github` set, with `--skip github`, with `skip: [github]` in the
    config, or when validation fails.
  - `nyx recon export`, `nyx cve`, `nyx ip` and `nyx setup --update-threat-data` never call it.
  - The context it gets has a deadline no more than 15 s away.
  - Interrupt: the fake blocks until its context is done, and the test sends a signal through
    `Deps.Signals`. The exit code and the error match today's interrupt at the start of a run, and no
    job runs.
- **B5**:
  - With the gh token, the fake GitHub's 401, and its 403 or 429 without rate-limit headers, each
    stop the procedure for the run and give the `refused the token from gh … gh auth login` warning
    (in the console and in `meta.warnings`).
  - A 403 whose `X-RateLimit-Reset` is more than 60 s away gives no gh text.
  - A PAT's 401 gives no gh text.
  - A waitable rate limit is still waited out with gh's token.
- **B6**: `using the gh sign-in for github.com` appears once across passes; it is absent with a PAT
  and absent from `--json` stdout; it contains no token.
- **B7** **[mutation]**: use a distinctive token. The fake GitHub echoes the `Authorization` header in
  a 500 body and in a 401 body, which reach the debug and failure messages. After a run with
  `--debug`, the token appears nowhere in stdout, stderr, `--json`, the recorded events, the files in
  the output directory, or the bytes of every file under `.nyx/`. Repeat the `.nyx/` scan in a
  `TestChildProcesses` subtest that uses the real `DefaultDeps` path (a fake `gh` on the child's
  `PATH`) and crashes at `in-job-tx`, so no secret leaks after a crash either. Setup: the screen
  never shows the token (the fake GitHub's reason text echoes it).
- **B8** **[mutation]**: one search page with `private: false`, `private: true`, `private` missing,
  `private: null`, and `repository` missing. Only the first is a row. Fragments in the others name
  in-scope hostnames, and those are not recorded as hostnames, and the summary count is 1. Matches
  from a public repository owned by the signed-in user are recorded.
- **B9**:
  - With `max=2`, page 1 holds 3 private matches and 1 public one, and page 2 holds 2 public ones.
    Two rows are recorded, both pages are read, and the second is trimmed.
  - Every request asks for `per_page=100`.
  - The loop stops at `total_count` counted over every item, at an empty page, and after page 10.
- **B10** **[mutation]**:
  - Seed the old state: a fake procedure named `github` writes `kinds.LegacyCodeMention` records
    under job `<root>|max=500`, one private and one public. It then leaves the second legacy row
    no longer current by dropping it from the job, and a hostname is observed only from the private
    row.
  - Swap in the real procedure (no redo): code-mentions.csv lists the current legacy row and not the
    non-current one, and no search is sent.
  - Run with `--redo github` against a fake GitHub that returns the public URL as `private: false`
    and leaves out the private one:
    - code-mentions.csv lists only the public row;
    - changes.csv has no `gone` row for the private URL and no `new` row for the public one;
    - no output file (every file in the directory) contains the private repository, path or URL;
    - the private-only hostname is listed with `current=false`.
  - Partial redo, with two roots, one of whose searches fails: that root's legacy rows stay, and the
    next successful run removes them.
  - A run after a PAT-to-gh switch sends no search request.
  - `nyx recon export` gives the same files.
- **B11** (setup harness, scripted keys):
  - `keys.github` empty: the row shows the note and `gh signed in to github.com`, and the fake gh
    was called once at start. Pressing `t` calls it again and sends one request to the fake
    `api.github.com/rate_limit` carrying the gh token. The status then shows the result.
  - The header shows no unsaved change, and quitting asks nothing. A save of another edit doesn't
    add `key_tests.github`, and the file never contains the token.
  - `keys.github` set: the fake gh is never called. Clearing the key in the session triggers one
    check.
  - `Missing`, `SignedOut` and `Failed` each show their status, and `t` with no token sends no
    request.
- **B12**: doc tests through `docsText`/`docsSection`:
  - the gh fallback sentence in the configuration, sources and passive-boundary sections;
  - `PATH` in the environment list;
  - `--skip github`, `GH_TOKEN`, the shared rate limit, public only, the ceiling warning, the
    earlier-rows and `--redo github` sentence, and the database sentence;
  - the procedures topic text.
- **Boundary**: `boundary_test.go` fails when any package other than `internal/ghauth` imports
  `os/exec`, and `internal/ghauth` imports no `net*`, `crypto/tls` or `syscall`.

Some cases can't happen for some behaviours. B6, B8, B9 and B10 involve no batch of independent
items, other than roots, where one failure leaves the rest running: that is covered by B10's partial
redo and by the existing per-root job tests. A crash part-way is covered by the B7 child test. The
other behaviours write nothing that a crash could leave half done.

## Conventions

- The `CLAUDE.md` hard invariants (the egress boundary and the `os/exec` exception, the passive
  boundary, redaction), its testing rules (`t.Parallel()` first, `h.setenv`, child processes only
  under `TestChildProcesses`, no `os.Getenv`, which `.golangci.yml`'s forbidigo enforces, so ghauth
  takes `config.Env`), and Australian English in docs and messages.
- The attribute JSON names in the state database must stay stable: the legacy kind keeps
  `code_mention` and its attribute names, and the new kind reuses them.
- Doc tests name `## ` sections, so a sentence must not move out of the section its test names.
- Conventional commit prefixes.

# Follow-ups

- Replace the test-enforced ban on `os/exec` with a design instruction in `CLAUDE.md`: running an
  outside program is allowed, but each one is a deliberate, known choice (gh now, nuclei later).

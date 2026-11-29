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
  the run as it does for a PAT, and a warning says the token came from gh and suggests
  `gh auth login` (amended by D9).
- B6. When the `github` procedure uses gh's sign-in, the console says so once, showing no token and
  looking nothing up over the network. Before nyx runs gh, the console says it is asking gh for its
  token, unless `--json` or `--quiet` is given (amended by D20).
- B7. The token borrowed from gh is redacted like a key: it never appears in console output,
  `--json`, error messages, files, the engagement database or setup's screen. Setup's model never holds
  the token; the backend's own redacted reason for a test it could not make is shown as given (amended
  by D23).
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
- B11. In `nyx setup`, when the `github` row's value on screen is empty (or only whitespace), the
  Keys tab says the `github` procedure will use gh, and whether gh is found and signed in to
  github.com, decided without sending anything over the network. Setup does not run gh while that
  value is set, or while `github` is in the saved skip list (the row then says `github` is skipped);
  otherwise it checks gh once when setup opens with the value blank or the value becomes blank, and
  again each time `t` is pressed on the row. `t` on the `github` row tests gh's token with the same
  one request to `api.github.com` that a PAT test sends. Testing gh's token is not an unsaved change,
  and setup never saves gh's token, or the result of testing it, to the config file (amended by D12,
  D21).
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
    the first entry named exactly `gh` that `os.Stat` (which follows symlinks) shows to be a
    regular, executable file. It runs the path it found on the `PATH`, not the symlink's target:
    Homebrew installs gh as a symlink, and snap's `/snap/bin/gh` links to `/usr/bin/snap`, which
    picks the program from argv[0].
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
  - `SignedOut`: a non-zero exit, with stderr containing `no oauth token found for github.com` (F3),
    or exit 4, "authentication required" (F5).
  - `Failed`: anything else. `Problem` is a fixed nyx phrase: `timed out after 15s`,
    `exited with status N`, `was stopped by a signal` (`ExitCode() == -1`),
    `printed something other than a single token`, `could not be started`, or `cancelled`.
    Nothing gh wrote is included.
  - `Lookup` checks `ctx.Err()` before it classifies, so a gh killed by the same Ctrl-C that
    cancelled nyx is reported as `cancelled`, not as a failed exit.

  *Why:* B3 separates "found but failed" from "not signed in", and its "without gh's raw output"
  means nyx's own words.
- D5. **Time-out and interrupt.**
  - One 15-second budget (`context.WithTimeout`) covers both attempts. `Lookup` calls an unexported
    `lookup(ctx, env, budget)` with the 15 s constant. Tests pass a short budget and check the
    constant separately, because `paralleltest` forbids shortening a shared package variable.
  - `cmd.Cancel` kills gh, and `cmd.WaitDelay` (1 s) stops a grandchild, such as `gh.exe` under a WSL
    wrapper, that holds the pipes from keeping nyx waiting. There is no process group, because that
    needs `syscall`, which is banned.
  - `runRecon` sets `inv.setInterruptHint(interruptedRecon)` before it calls gh. When
    `ctx.Err() != nil` after the call, it returns `context.Cause(ctx)` straight away, before
    `engagement.Open`. An interrupt during gh's (up to 15 s) wait therefore creates no engagement and
    stores no inputs or `--authorised` acknowledgement, and it ends with today's interrupted-recon
    error and hint. A second signal still exits at once.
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
  - `run.Config.KeyFrom map[string]string` (`"github": "gh"` on success) is offered as
    `View.KeyFrom(source) string`. The `github` procedure's `Jobs` copies it into each job's `Input`,
    because `Run` has no View. The job key doesn't change. `config.Settings` and `run.Env` gain no
    field.
  - The `github` procedure's `Configured` treats a blank (whitespace-only) key as no key, which B1
    and B3 need. Today `httpsrc.Configured` accepts `"   "`.
  - Job keys don't change, so switching between a PAT and gh repeats nothing (B10).
- D8. **Console-only lines.**
  - A new event type, `note` (`name`, `text`), renders at Info level. `report.Warnings` keeps only
    warnings, so the `--json` envelope is unchanged (with `--json` the console isn't used at all),
    and `--quiet` hides a note like any Info line.
  - `run.Config.StartNotes []string`, which the runner emits as `note` events straight after
    `run_start`. The cli builds the list from the key source (`GHSignInKey()`) and the
    `ghauth.Result`:
    - `SignedIn`: `github: using the gh sign-in for github.com` (B6);
    - `Failed`: `github: gh did not hand over a token: <Problem>; run gh auth status to see why`,
      then the hint (B3);
    - `Missing` or `SignedOut`: the hint,
      `github: set keys.github, or run gh auth login to use gh's sign-in` (B3).

  The cli can know the outcome in advance: it runs gh only when the key is blank and github isn't
  skipped, and github's `Configured` checks only the key. So `SignedIn` means github runs, and
  anything else means `not-configured (no key)`. Emitting at the start also means an interrupt
  during the early procedures still leaves the lines printed. This needs no gate hook and no
  `run.Env` field. The `not-configured (no key)` line itself is unchanged. `Noter` is not used,
  because its lines land in `--json` `data.notes`.
- D9. **B5's message** (user: warning).
  - `search` splits today's 403/429 case. A refusal is one with no rate-limit signal: `resetWait`
    gives `!ok`, and the body doesn't contain `rate limit` (case-insensitive). A secondary rate
    limit's 403 can arrive with no headers. A rate limit is one whose wait is too long, repeated too
    often, or (with no headers) named in the body.
  - For a 401, or a refusal, with a token from gh (`KeyFrom` in the job's input), `Run` calls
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
  - `setup.Backend` gains one call, `GHSignIn(ctx, test bool) (GHState, *TestResult)`, where
    `GHState` has `State` and `Problem` and no token. The cli's implementation calls
    `Deps.GHToken` and registers the token with the `secrets` tracker (`internal/cli/setup.go`, the
    failure writer's redactor). With `test`, and when the state is `SignedIn`, it then sends the same
    single `keycheck` request a PAT test sends (`testKey`). The token never reaches the model, so the
    model needs no scrub entry for it.
  - "Blank" means `strings.TrimSpace(value) == ""`, as in recon (B1). `startTest`'s `r.cur == ""`
    check changes to match.
  - When the check runs (`View` is pure and `root.Init` returns nil, `internal/setup/safe.go`):
    - from `Init` (or the first load message) when setup opens with the row blank;
    - from the edit (or `x` clear) that makes the row blank;
    - on each `t` on that row while it is blank, with `test` set.
  - Nothing runs while the row's value is not blank, and an edit drops a pending result (`gen`).
  - D21 covers a skipped `github`.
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
    `code_mention` in the database, and gets a new kind field, `SupersededBy: "public_code_mention"`,
    which names the kind that replaces it. Totals, the output and `entriesOf` all pair the two kinds
    through this field, never by matching the `Category` string. This is the first time two kinds
    share a `Change` label.
  - A new `kinds.CodeMention` is named `public_code_mention`. It has the same attribute JSON names,
    `Singular`, `Category` (`code mentions`), `Change` (`code mention`) and `HostAttr` (`root`). The
    `github` procedure writes only the new kind.
  - Rules for a superseded kind:
    - It is shown and counted only while current.
    - In `Totals`, it is not counted when a record of the new kind, current or not, has the same key
      (as with `isConfirmed`) (amended by D24).
    - `code-mentions.csv` lists new-kind rows whether current or not, and a legacy row only while it
      is current and no new-kind record, current or not, has its key (amended by D24). When both kinds have the key, the row's
      `first_seen` is the earliest of the two, as `entry.add` does in `changes.go`, so a public
      match the redo finds again keeps its original date.
    - In `entriesOf`/`compare`, an entry made only of legacy records that are no longer current gives
      no `gone` change, leaves the baseline, and stays out of `started`. A URL that later reappears
      as public is then reported `new`, not `returned`.
  - What the docs say, as consequences of this: the first redo after the upgrade also drops,
    silently, a public legacy match whose repository has since gone, where today it would be
    reported `gone`. A repository recorded as public that later turns private stays listed as no
    longer current (B10 covers only rows recorded before this change).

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
    `ghauth.Lookup`, and `withDefaults` turns a nil one into a function that answers `Missing`. The
    harness sets a recording fake (a call count, a scripted result, and an option to block until the
    context is done).
  - The 15 s budget lives inside `ghauth`, so the cli tests don't assert a deadline; ghauth's tests
    pin it.
  - Real execution is tested in `internal/ghauth`, and in one `TestChildProcesses` subtest (see
    B7's tests).

  *Why:* cli tests run in parallel, and a fork can briefly hold another test's engagement lock.
- D19. **Docs** (B12). The README, `docs/sources.md` (GitHub code search), `docs/configuration.md`
  (the environment list gains `PATH` and a note that gh reads its own; the keyed sources), and
  `docs/output.md` (code-mentions.csv is public only; earlier rows, the redo and the database note).
  Also `docs/passive-boundary.md` (one local program, gh, run only to read the token it holds), the
  procedures help topic (`internal/cli/procedures_topic.go` and the help text it feeds), and the
  `CLAUDE.md` invariants and layout. `docs/output.md`'s "Exporting an engagement" also gets D22's
  rules and D13's consequences.
- D20. **The wait line** (user: a line before gh). Right before calling gh, `runRecon` writes one
  fixed line to stderr: `asking gh for its github.com token…`. It is skipped with `--json` or
  `--quiet`, and it holds no secret. gh runs before the emitter exists, so this is a direct write in
  the console's plain style. A hung gh (a keyring prompt, a WSL stall) is therefore not a silent
  15 seconds. B6 is amended.
- D21. **A skipped github in setup** (user: say it's skipped). When `github` is in the saved skip
  list (`Snapshot`'s skip state), the row says `github is skipped, so gh is not used` and setup
  runs no gh. `t` on the row says the same and sends nothing. B11 is amended.
- D23. **Setup's could-not-check reason** (settled before development; user: show the backend's
  reason). The model never holds gh's token, so it cannot scrub one. The row shows
  `gh's token: could not check: <the backend's Reason>`, and the cli's `GHSignIn` backend call is what
  redacts that reason (it registers the token with the secrets tracker before it returns). The B7
  setup test therefore feeds the model an ordinary reason and checks it is shown, not a raw-token one.
  B7 is amended.
- D24. **Legacy against public records** (settled before development; user: any public record wins). In
  `Totals`, in `code-mentions.csv` and in export, a legacy record is left out whenever a record of the
  new kind, current or not, has its key; otherwise it counts and lists only while current. This keeps
  the count and the file in step. D13's "when a current record of the new kind has the same key" is
  amended.
- D25. **Recon's help footer** (settled after verification; user: add it). `reconFooter` gains the line
  "The github procedure uses gh's sign-in when keys.github is empty." Its golden and the footer expectation in
  the help layout test changed with it. B12 is extended to the recon help footer.
- D26. **Setup's shared time limit** (settled after verification; user: leave it). `t` on a blank `github` row
  runs gh and the token test under one 15 s limit. No change.
- D22. **Export** (`internal/cli/export.go`; the review found this). Export writes every record,
  current or not, with its key, so legacy records would keep private URLs in an `--output` file
  after the redo. Export names have to stay stable (`docs/output.md`). Export therefore applies
  D13's rules:
  - it writes `public_code_mention` records under the kind name `code_mention`;
  - it writes a legacy `code_mention` record only while it is current and no new-kind record, current
    or not, has its key (D24), merged by key with the earliest `first_seen`;
  - `--kind code_mention` keeps selecting every code mention, and `public_code_mention` is not a
    name the user can give.

  *Why:* B10 says no output file, and an export is one.

## Files

- New: `internal/ghauth/ghauth.go` (`Lookup` and `lookup`, the `PATH` search, the run, the
  classification, the overrides) and `internal/ghauth/ghauth_test.go`.
- `internal/egress/boundary_test.go`: the `os/exec` allowlist for `/internal/ghauth`.
- `internal/cli/cli.go`: `Deps.GHToken`, `DefaultDeps` and `withDefaults`.
- `internal/cli/recon.go`:
  - the interrupt hint, set before gh runs;
  - the wait line (D20);
  - the borrow before `engagement.Open`, and the rebuilt redactor;
  - the return on a cancelled context;
  - `run.Config.KeyFrom` and `StartNotes`.
- `internal/cli/setup.go` and `internal/cli/setup_info.go`: the `GHSignIn` backend call,
  `Source.GHSignIn`, and the secrets tracker.
- `internal/cli/export.go`: D22.
- `internal/cli/crash_test.go`: a child mode for B7.
- `internal/cli/harness_test.go`: the fake gh.
- `internal/cli/github_test.go`: the existing fake GitHub needs a `private` field, or every existing
  match is dropped, and it must page at 100.
- The full-registry worlds (`internal/cli/world_test.go`, `internal/cli/logcolours_test.go`) gain
  the hint note through the `Missing` default, and their goldens change.
- New test files, such as `internal/cli/gh_test.go` and `internal/cli/setup_gh_test.go`.
- `internal/testkit`: a fake procedure that implements `run.GHSignIn` and leaks its key (B7).
- `internal/recon/run/procedure.go` (`GHSignIn`, `View.KeyFrom`), `internal/recon/run/runner.go`
  (`Config.KeyFrom`, `Config.StartNotes` emitted after `run_start`), and
  `internal/recon/run/changes.go` (the silent superseded entries, kept out of `started`).
- `internal/recon/report/report.go`: the `note` event at Info level. Check that `envelope.go`'s
  `Warnings` drops it.
- `internal/recon/procedures/github/github.go`:
  - blank-key `Configured` and `GHSignIn`;
  - `KeyFrom` into the job input;
  - the `private` filter and the paging;
  - the 403/429 split with the body check, and the gh warning;
  - the new kind.
- `internal/recon/kinds/codemention.go` (both kinds), `internal/recon/kinds/kinds.go`
  (`SupersededBy`), `internal/recon/kinds/visibility.go` (the showing and counting rules), and
  wherever kinds are registered (`table.go`).
- `internal/recon/output/codementions.go`: both kinds, de-duplicated by key, with the earliest
  `first_seen`.
- `internal/setup/backend.go`, `internal/setup/model.go` (the blank check and the triggers),
  `internal/setup/safe.go` (`Init`), `internal/setup/tabs.go` (the row text), and
  `internal/setup/view.go` if the key hints change.
- Docs: `README.md`, `docs/sources.md`, `docs/configuration.md`, `docs/output.md`,
  `docs/passive-boundary.md`, `internal/cli/procedures_topic.go` and `CLAUDE.md`.

## Tests

A "fake GitHub" is the harness's loopback HTTP server, reached through
`egress.Options.SourceBaseURLs`. A "fake gh" is `Deps.GHToken` in cli tests and a shell script in
`internal/ghauth` tests. Behaviours marked **[mutation]** are the ones `/spec-develop` should
mutation-check.

- **ghauth (B1, B3, B4, B7)**: package tests with `#!/bin/sh` scripts.
  - Write every script once in `TestMain`, before any parallel test forks. Writing a script while
    another goroutine forks gives `ETXTBSY` on Linux (Go issue 22315).
  - PATH search:
    - no `gh` on the `PATH` gives `Missing`;
    - a non-executable `gh` and a directory named `gh` are skipped;
    - empty and relative entries are skipped, so a `gh` in the working directory is not run;
    - the first match wins;
    - a `gh.exe` alone gives `Missing`;
    - a `gh` that is a symlink to a script is found and run, and the script's `$0` is the path on
      the `PATH`, not the target.
  - Arguments and environment, which the script records:
    - the arguments are exactly `auth token --hostname github.com --no-refresh`;
    - the four overrides are present and win over conflicting values;
    - the caller's `GH_TOKEN` passes through;
    - stdin is at EOF.
  - Output:
    - `tok\n` and `tok\r\n` give `SignedIn`;
    - two lines, empty output, a space, a control character, more than 1024 bytes, and exit 0 with
      empty stdout all give `Failed` (`not a single token`);
    - exit 1 with `no oauth token found for github.com` gives `SignedOut`, and so does exit 4;
    - exit 1 with any other text gives `Failed` (`exited with status 1`), and `Problem` doesn't
      contain the script's marker text;
    - a script that kills itself with a signal gives `was stopped by a signal`.
  - D3:
    - `unknown flag: --no-refresh` leads to exactly one more run without the flag, and that run's
      result is final;
    - any other failure is not retried;
    - a retry that fails gives `Failed`;
    - the retry shares the one deadline.
  - D5:
    - `lookup` with a short budget and a sleeping script gives `timed out after <budget>`;
    - a separate assertion pins `Lookup`'s budget at 15 s;
    - cancelling the context returns promptly with `cancelled`, not an exit status;
    - a backgrounded grandchild that holds stdout open doesn't keep `lookup` waiting past
      `WaitDelay`.
- **B1** (cli): with `keys.github` empty or whitespace-only, and the fake gh `SignedIn`, the fake
  GitHub sees `Authorization: Bearer <gh token>`, and rows are recorded.
- **B2** **[mutation]**: with `keys.github` set, the fake gh is never called (count 0) and the PAT is
  sent. When the fake GitHub answers that PAT with a 401, the procedure stops for the run, the fake
  gh is still not called, and no request carries the gh token.
- **B3**:
  - For each of `Missing`, `SignedOut` and `Failed`, the console line is
    `github not-configured (no key)`, and the `--json` `not_configured` entry and the rest of the
    envelope match today's.
  - The hint note appears once, after `run_start`. It is printed even when the run is interrupted
    before the github procedure's turn.
  - The `gh did not hand over a token:` note appears only for `Failed`. That covers a time-out, an
    error and bad output; ghauth's tests check that its text holds no raw gh output.
- **B4** **[mutation]**:
  - gh is called exactly once per run, even when the runner makes several passes. A second run
    calls it once again.
  - It is not called with `keys.github` set, with `--skip github`, with `skip: [github]` in the
    config, or when the validation before `engagement.Open` fails. A stored engagement that fails
    later validation may have run gh; that is accepted.
  - `nyx recon export`, `nyx cve`, `nyx ip` and `nyx setup --update-threat-data` never call it.
  - Interrupt: the fake blocks until its context is done, and the test sends a signal through
    `Deps.Signals`.
    - The exit code, the error and the hint match today's interrupted recon.
    - No job runs.
    - For a new engagement, no engagement directory is created. For an existing one, no inputs are
      merged and `--authorised` is not stored.
- **B5**:
  - With gh's token, each of these stops the procedure for the run and gives the
    `refused the token from gh … gh auth login` warning, in the console and in `meta.warnings`,
    followed by the generic warning:
    - the fake GitHub's 401;
    - its 403 or 429 with neither rate-limit headers nor `rate limit` in the body.
  - A 403 with no headers whose body says `secondary rate limit` gives no gh text.
  - A 403 whose `X-RateLimit-Reset` is more than 60 s away gives no gh text.
  - A PAT's 401 gives no gh text.
  - A waitable rate limit is still waited out with gh's token.
- **B6**:
  - `using the gh sign-in for github.com` appears once across passes. It is absent with a PAT and
    from `--json` stdout, and it holds no token.
  - The wait line `asking gh for its github.com token…` appears on stderr once, before the fake gh
    is called (the fake records the stderr length when it is called). It is absent with
    `--json`, with `--quiet`, and when gh is not consulted.
- **B7** **[mutation]**: use a distinctive token. The fake gh answers `SignedIn` with it.
  - Give the leak a real path. A `testkit` procedure implements `run.GHSignIn`, and its job puts
    `v.Settings().Keys["github"]` into:
    - a job key;
    - an observation's attribute and key;
    - a `View.Warn` text;
    - a `run.Warnf` text;
    - a returned job error.
  - After a run with `--debug`, the token appears nowhere: not in stdout, stderr, the `--json`
    envelope (a second run), the recorded events, the output files, or the bytes of every file
    under `.nyx/`.
  - A mutation that leaves any one consumer on the old redactor must fail this test. Those consumers
    are `engagement.Open`, `newEmitter`, `WithSettings`, `reportRecon` and the failure writer.
  - Crash: in a new `TestChildProcesses` child mode:
    - the child registers that `testkit` procedure (no network) and uses the real `DefaultDeps`
      `GHToken`;
    - its `PATH` is only the fake-`gh` directory, with `GH_*` and `GITHUB_TOKEN` removed from its
      environment;
    - it crashes at `in-job-tx`;
    - the test then scans `.nyx/` for the token.
  - Setup, in `internal/setup` with a fake Backend whose `GHSignIn` returns a `TestResult.Reason`
    that carries the raw token: the screen never shows it. In `internal/cli`, check that
    `GHSignIn` registers the token with the secrets tracker before it returns.
- **B8** **[mutation]**:
  - One search page holds matches with `private: false`, `private: true`, `private` missing,
    `private: null`, and `repository` missing. Only the first becomes a row.
  - The fragments in the others name in-scope hostnames. Those names are not recorded, and the
    summary count is 1.
  - A match from a public repository owned by the signed-in user is recorded.
- **B9**:
  - With `max=2`, page 1 holds 3 private matches and 1 public one, and page 2 holds 2 public ones.
    Two rows are recorded, both pages are read, and the second is trimmed.
  - Every request asks for `per_page=100`.
  - The loop stops at `total_count` counted over every item, at an empty page, and after page 10.
- **B10** **[mutation]**:
  - Seed the old state with a fake procedure named `github` that writes `kinds.LegacyCodeMention`:
    - run 1 (job `<root>|max=500`) writes rows P (private), Q (public) and S (public), plus a
      hostname seen only in P;
    - run 2 uses `--redo github`, and its job writes P and Q only, so S is no longer current.
  - Swap in the real procedure with no redo:
    - code-mentions.csv lists P and Q, and not S;
    - no search is sent.
  - Run with `--redo github` against a fake GitHub that returns Q as `private: false` and leaves
    out P:
    - code-mentions.csv lists only Q, with run 1's `first_seen`;
    - changes.csv has no `gone` row for P and no `new` row for Q;
    - no file in the output directory, leaving out `.nyx/`, contains P's repository, path or URL;
    - the hostname seen only in P is listed with `current=false`.
  - Both kinds on one URL: a file that mentions roots A and B, where B's redo search fails. The URL
    is current as legacy (B) and as the new kind (A). It is one row in code-mentions.csv and is
    counted once in the summary. B's other legacy rows stay until a later run's search of B
    succeeds.
  - A run after a PAT-to-gh switch sends no search request.
  - Export: after the redo, no line of `nyx recon export` (every kind, and `--kind code_mention`)
    has a key or attribute that contains P's URL. Q is exported under the kind `code_mention`.
- **B11** (setup harness, scripted keys):
  - `keys.github` empty:
    - the row shows the note and `gh signed in to github.com`, and the fake gh was called once at
      start;
    - `t` calls the backend once with `test` set, which sends one request to the fake
      `api.github.com/rate_limit` carrying gh's token; the status then shows the result.
  - The header shows no unsaved change, and quitting asks nothing. Saving another edit doesn't add
    `key_tests.github`, and the file never contains the token.
  - `keys.github` set: the fake gh is never called. Clearing the key on screen, or entering only
    spaces, triggers one check.
  - `Missing`, `SignedOut` and `Failed` each show their status, and `t` with no token sends no
    request.
  - `github` in the saved skip list: the row says it is skipped, the fake gh is never called, and
    `t` sends nothing.
- **B12**: doc tests through `docsText`/`docsSection`:
  - the gh fallback sentence in the configuration, sources and passive-boundary sections;
  - `PATH` in the environment list;
  - `--skip github`, `GH_TOKEN`, the shared rate limit, public only, and the ceiling warning;
  - the earlier-rows and `--redo github` sentence, and the database sentence;
  - D13's two consequences, and D22's export rules;
  - the procedures topic text.
- **Boundary**: `boundary_test.go` fails when any package other than `internal/ghauth` imports
  `os/exec`, and when `internal/ghauth` imports any `net*` package, `crypto/tls` or `syscall`.

Some cases can't happen for some behaviours:
- B6, B8, B9 and B10 have no batch of independent items other than roots. One root failing while
  the rest still run is covered by B10's both-kinds case and by the existing per-root job tests.
- A crash part-way is covered by B7's child test. The other behaviours write nothing that a crash
  could leave half done.

## Conventions

- The `CLAUDE.md` hard invariants (the egress boundary and the `os/exec` exception, the passive
  boundary, redaction), its testing rules (`t.Parallel()` first, `h.setenv`, child processes only
  under `TestChildProcesses`, no `os.Getenv`, which `.golangci.yml`'s forbidigo enforces, so ghauth
  takes `config.Env`), and Australian English in docs and messages.
- The attribute JSON names in the state database must stay stable: the legacy kind keeps
  `code_mention` and its attribute names, and the new kind reuses them.
- Doc tests name `## ` sections, so a sentence must not move out of the section its test names.
- Conventional commit prefixes.

# Implementation

## Develop

Base commit: 7cc6da2dc4bcfe5120dd77f1e9c0bb2af7517a5a

Frozen test files (added to the index after the new tests were seen failing on their assertions):

- `internal/cli/crash_test.go`
- `internal/cli/export_test.go`
- `internal/cli/github_test.go`
- `internal/cli/harness_test.go`
- `internal/egress/boundary_test.go`
- `internal/setup/helpers_test.go`
- `internal/cli/fakegh_test.go`
- `internal/cli/gh_docs_test.go`
- `internal/cli/gh_test.go`
- `internal/cli/github_redo_test.go`
- `internal/cli/setup_gh_internal_test.go`
- `internal/cli/setup_gh_test.go`
- `internal/recon/kinds/codemention_test.go`
- `internal/recon/output/codementions_test.go`
- `internal/recon/procedures/github/github_test.go`
- `internal/recon/report/note_test.go`
- `internal/recon/run/changes_codemention_test.go`
- `internal/recon/run/notes_test.go`
- `internal/setup/gh_test.go`
- `internal/ghauth/ghauth_test.go`
- `internal/testkit/ghsignin.go`

Before freezing, D23 and D24 were settled with the user (see Decisions) and two tests were adjusted to
match: the setup test that fed the model a raw-token reason, and the totals test (a current legacy
record is not counted when a non-current public record has its key).

How it was built. `internal/ghauth` runs gh (the PATH search, arguments, environment overrides, the single
15 s budget, the one retry for a gh without `--no-refresh`) and classifies the answer; its tests use real
shell scripts. `runRecon` calls `Deps.GHToken` after validation and before `engagement.Open` when a
`run.GHSignIn` procedure is not skipped and its key is blank, prints the wait line, rebuilds the redactor,
and hands the runner `KeyFrom` and `StartNotes`, which become `note` events. The `github` procedure records
only `private: false` matches (into the new `public_code_mention` kind), pages at 100, splits refusals from
rate limits and warns when gh's token is refused. `kinds.LegacyCodeMention` keeps the stored name and carries
`SupersededBy`, which `Totals`, `code-mentions.csv`, the changes diff and export honour. Setup gained a
`Backend.GHSignIn` call and the gh row text. The docs, `CLAUDE.md` and the procedures help topic describe the
fallback.

How each behaviour is tested: B1-B4, B6, B7 by `internal/cli/gh_test.go` (fake gh, recorded stderr length,
leak scan across stdout, stderr, `--json`, events, output files and `.nyx`) and the `TestChildProcesses` crash
child with a real `gh` script; B5, B8-B10 by `internal/cli/github_test.go`, `github_redo_test.go`, unit tests in
the github, kinds, output and run packages, and export tests; B11 by `internal/setup/gh_test.go` and
`internal/cli/setup_gh*_test.go`; B12 by `internal/cli/gh_docs_test.go`; the boundary by `boundary_test.go`.

Deviations and notes:
- D23 and D24 were settled with the user before development (setup shows the backend's own reason for a
  could-not-check; a legacy record is hidden whenever any public-kind record has its key).
- The test writers added a summary note and a panic in `Notes` to B7's leak list, since otherwise leaving
  `reportRecon` or the failure writer on the old redactor can't be seen.
- A gh token with no trailing newline is accepted as well as one with `\n` or `\r\n`.
- The skipped-github message is the row's status column, not a separate note line (the setup tests' row
  helper ends a row at the next line that starts with `github`).
- Two existing, non-frozen tests changed with the behaviour: `command_tree_test.go` (the superseding kind is
  not in the root help's kind list) and `help_layout_test.go` (the procedures footer's new sentence); the
  `help-procedures.txt` golden gained that sentence.
- Extra tests beyond the frozen ones: `internal/setup/gh_reload_test.go`, `internal/recon/run/changes_superseded_test.go`,
  and `TestMergeSuperseded` (first in `internal/cli/export_merge_test.go`, now in
  `internal/recon/kinds/codemention_test.go`; see Simplify).
- No external fact differed from `## External facts`.

Mutation checks (each break made by hand, then undone): gh consulted although `keys.github` is set (B2), gh
asked under `--skip` and asked twice (B4), the failure writer, `engagement.Open`, the emitter and `reportRecon`
each left on the old redactor (B7), private matches recorded (B8), and legacy rows not yielding to public ones
(B10). Every one failed at least one test. The one survivor is the egress options built with the old redactor
(B7): the store, emitter and failure writer redact what egress could leak, so no output shows it, and B1's
`Authorization` check covers the token reaching egress.

## Known limitations

- B7: leaving only the egress options on the old redactor is not detectable from outside, because every
  later consumer redacts too.
- B4/D2: gh's 64 KiB output cap is not tested, and the spec doesn't say what happens past it.
- B9: a duplicate public item (the same URL twice) still counts towards the cap, as every item counted before.
- B12: the doc tests check word sets, not exact sentences; `CLAUDE.md` wording is not tested.

## Simplify

Fixed:
- The superseded-kind rule is written once, in `kinds`. `kinds.SupersedingKeys` is used by `Totals` and
  `entriesOf`, and `kinds.MergeSuperseded` by export and `code-mentions.csv`. Export's own `mergeSuperseded`
  (and its stamping of a `Kind` the store already sets) is gone, and `codeMentionRows` is one loop over the
  merged records. Its test moved to the `kinds` package.
- `config.Secret.Blank()` replaces the `TrimSpace(x.Reveal()) == ""` copies in the github procedure,
  `borrowGHToken` and the setup model, along with setup's local `blank` helper.
- `run.KeyFromGH` names the `"gh"` value that `cli` sets and `github` compares against.
- `borrowGHToken` branches on gh's answer once instead of once per source. `writeGHWaitLine` uses `report.Line`.
- `setup.Source.GHSignIn` was changed to a procedure name. That was undone afterwards: the design gives a
  bool and the frozen setup tests assign `true`, so setup again takes the procedure's name from the key
  source's name, which is `github` for both.
- `ghInfo.pending` was always `cancel != nil`, so it is now the `running()` method. `setKey` and `ghNotes`
  lost redundant branches. `setupBackend.GHSignIn` lost a blank-token check that `ghauth` already rules out.
- Tests: the simplify pass also tidied frozen test files (shared helpers, shorter waits). Those edits were
  undone, since frozen tests only gain tests; the simplified helper in `world_test.go` went with them.

Skipped:
- Making `config.Settings.Key` treat a whitespace-only key as unset for every source. That changes other
  procedures' behaviour, and D7 deliberately limited the fix to github.
- Moving the "token from gh was refused" advice into the runner's abort warning (dropping `View.KeyFrom`).
  D7 and D9 chose the current wiring.
- Merging `setup.GHStatus` into `ghauth.State`. The split mirrors `setup.TestResult`/`keycheck.Status` and
  keeps `setup` free of I/O packages.
- Asking gh lazily, or skipping it when github has no jobs. D6 asks for it up front, and D7 needs the
  redactor to hold the token before the store opens.
- Dropping the note event's `name` field. The Decisions section defines `note` as (`name`, `text`).
- Marking `GHSignIn` procedures in the help topic's KEY column instead of the footer sentence (D19 wording).
- Rebuilding `testkit.KeyLeaker` on `testkit.Procedure`. The closures would not be shorter or clearer.
- Merging `outputFilesContaining` into `filesHolding`. It skips `.nyx` and fails on a walk error, so it is
  not the same helper.
- Hoisting export's per-record `kinds.Lookup`, the two-pointer merge in place of a sort, and the real 1 s
  rate-limit waits in two tests. Each costs very little.

# Verification

## Result

The implementation was judged against the goal, the behaviours as amended and `## Out of scope`,
reading the code itself (`internal/ghauth`, `internal/cli/recon.go`, `setup.go`, `export.go`, the
`github` procedure, `kinds`, `output`, `run/changes.go`, the setup model) and the docs. `go test ./...`
passes, and the frozen test files show only added tests.

- B1 met. `borrowGHToken` asks gh when a `run.GHSignIn` procedure is not skipped and its key is blank
  (`Secret.Blank`); `ghauth` searches only the `PATH` from `Deps.Env` for a file named exactly `gh`.
- B2 met. A set key means gh is never called; a rejected PAT aborts as before.
- B3 met. The status line and `--json` are unchanged; the hint and the `gh did not hand over a token`
  notes are console-only `note` events, and `Problem` is a fixed nyx phrase.
- B4 met. One call per run, before `engagement.Open`, not under `--skip`/`skip`, never from export,
  cve, ip or the threat-data update; the one retry without `--no-refresh`; one 15 s budget; an
  interrupt returns before the engagement opens.
- B5 met. A 401, or a 403/429 with no rate-limit signal and no `rate limit` in the body, warns that
  gh's token was refused (deduplicated by the runner) and aborts as for a PAT.
- B6 met. The `using the gh sign-in` note once after `run_start`; the wait line on stderr, skipped
  under `--json` and `--quiet`.
- B7 met. The redactor is rebuilt with the token before the store, emitter, egress options, report
  and failure writer are built; setup's backend registers the token and redacts the test reason, and
  the model never holds it. Leaving only egress on the old redactor is not observable from outside
  (as `## Known limitations` says), but the code does pass it the new one.
- B8 met. Only `private: false` is recorded; a missing or null `private` or a missing repository is
  dropped with its names.
- B9 met, now fully. `per_page` is always 100, the cap counts public matches, `total_count` counts
  every item. `## Known limitations` listed a duplicate public item as counting towards the cap; that
  is fixed (see below). The 64 KiB capture cap remains untested, but by reading: an over-long stdout
  is longer than 1,024 bytes and gives `Failed` (`printed something other than a single token`), and
  the stderr checks look at the first 64 KiB, where gh writes its one-line error.
- B10 met. The new `public_code_mention` kind, `SupersededBy`, and `MergeSuperseded`/`SupersedingKeys`
  give the D13/D24 rules in `Totals`, `code-mentions.csv`, `changes.csv` and export.
- B11 met. Setup checks gh at open, when the row becomes blank, after a save or reload, and on `t`;
  never while the value is set or `github` is in the saved skip list; gh state is kept out of
  `changed()`, `edits()` and the key-test records.
- B12 met for the texts it lists (README, sources, configuration, output, passive-boundary, the
  procedures topic, `CLAUDE.md`). `nyx recon --help`'s Configuration footer, which B12's list does not
  name, still says only "set keys.<source> in the config file" (see Follow-ups).
- The goal is met: a gh sign-in runs code search with no PAT, and whatever the credential only public
  repositories are recorded.

External facts: F4 (an older gh rejects an unknown flag with `unknown flag: --<name>` and exit 1),
the one *assumed* fact a behaviour rests on, was confirmed from gh 2.45.0's source (Ubuntu 24.04's
packaged version): `cmd/gh/main.go` prints the error and returns exit 1, and `rootFlagErrorFunc`
only wraps pflag's error. The same source confirms F3's `no oauth token found for %s`. The local gh
2.105.0 gives the same text live. F9 is assumed, but D4 accepts either line ending.

Changed during verification:
- `internal/recon/procedures/github/github.go`: a public match GitHub serves again (the same URL) no
  longer counts towards `github.max_results`, so the cap counts only recorded matches (B9). New test
  `TestRun_ARepeatedMatchCountsOnce` in `internal/recon/procedures/github/github_test.go`, which fails
  with the old ordering.

`make lint` reports one issue, `gocognit` on `(*Scope).promote` in `internal/scope/scope.go`, a file
this change does not touch. `make test` fails one to three random `internal/cli` tests under `-race`
on this loaded machine, a different set each run (`TestPorts_WorkerBounds`,
`TestKeyed_RejectionStopsOnlyThatProcedure` and others, many through a `permutations` DNS time-out).
The base commit 7cc6da2, run the same way in a scratch worktree, failed 0 to 2 tests a run over six
runs, and this tree 1 to 6 a run over eight (the run with six was all `permutations` time-outs, a
failure the base also shows). Run alone with `-count=20 -race`, each test passed
every time on both sides, so this predates the change. Both items are now in `docs/todo.md`. Without
`-race`, every package passes.

## Code review

`/code-review high --fix` found six issues and fixed four. Each fix was checked against the spec and
kept:
- `internal/ghauth/ghauth.go`: only `context.Canceled` gives `cancelled`, so the deadline of setup's
  own 15 s limit reads `timed out after 15s` (B4, B11; D4 asks for `cancelled` only on an interrupt).
- `internal/cli/setup_info.go`: `fillsFromGH` also needs the procedure's name to equal the source,
  because setup checks the saved skip list under the source's name (B11, D21).
- `internal/setup/tabs.go`: `keyStatus` treats a whitespace-only key as blank, the same as the
  display and `startTest` already did (D12's "blank" rule).
- `CLAUDE.md`: the `ghauth` exception now also names setup's use of gh and the retry for an old gh
  (B12's `CLAUDE.md` part, D19).

Left unfixed:
- gh runs before the engagement opens, so a locked engagement fails only after gh has answered. D6
  and D7 put the call there on purpose, so the redactor holds the token before the store opens.
- `TestPathSkipsWorkingDirectory` (`t.Chdir`) has no `//nolint:paralleltest`. The linter already
  accepts `t.Chdir`, and `nolintlint` rejects the directive as unused, so it is a false positive.

After the fixes, the tests pass, apart from the `-race` flakiness above, which predates the change.

# Follow-ups

**Decisions (settled):**

1. Recon's `--help` Configuration footer now says the github procedure uses gh's sign-in when
   `keys.github` is empty (D25).
2. Setup's gh call and token test keep one shared 15 s limit (D26, left as it is).

**Deferred work:**

1. Replace the test-enforced ban on `os/exec` with a design instruction in `CLAUDE.md`: running an
   outside program is allowed, but each one is a deliberate, known choice (gh now, nuclei later).
2. Random `internal/cli` failures under `-race` on a loaded machine, on the base too: now in
   `docs/todo.md` under "CI improvements/fixes".
3. `make lint`'s `gocognit` failure on `(*Scope).promote` in `internal/scope/scope.go`, outside this
   change: now in `docs/todo.md` under "CI improvements/fixes".
4. The 64 KiB capture cap in `internal/ghauth` has no test. By reading, it is safe: an over-long
   stdout gives `Failed`.

**Manual steps:**

1. A live run with a real gh sign-in and no `keys.github`:
   `nyx recon --passive --output-dir /tmp/nyx-gh example.com` (a domain you may search). Check the
   `asking gh…` and `using the gh sign-in for github.com` lines, and check that `code-mentions.csv`
   lists only public repositories.
2. On a machine with a gh older than 2.103 (for example Ubuntu 24.04's packaged 2.45.0), run the
   same command and confirm that the retry without `--no-refresh` gives the sign-in.
3. Under WSL, with a Linux-side `gh` wrapper that runs Windows `gh.exe`, run the same command to
   confirm F9 (a `\r\n` ending) and that the 1 s `WaitDelay` doesn't hang the run.
4. In `nyx setup` with `keys.github` empty, check the Keys tab's `github` row and press `t` on it.
   This sends one request to `api.github.com/rate_limit`.
5. With an account in an enterprise organisation, confirm that a match in an internal repository
   reports `private: true` (F12) and is not recorded.

# Spec: nyx updates itself

## Goal

When I open `nyx setup` or `nyx view`, nyx updates itself to the latest release without my having
to remember to, and asks me to restart. Users who don't want that can turn it off in settings.
Done when opening either screen on an older release installs the newer one and asks for a
restart, and turning the setting off stops nyx looking for releases at all.

## Behaviours

**B1.** When `nyx setup` or `nyx view` opens its full-screen screen, nyx checks in the background
for a newer published release. Prereleases and drafts don't count. If there is one, nyx downloads
the build for its OS and architecture, checks it against the release's SHA256SUMS and replaces its
own executable, including across major versions. The screen opens and responds as usual while
this happens. Once the update is installed, the screen shows a message naming the new version and
asking the user to restart nyx. nyx checks at most once per run of `nyx setup` or `nyx view`,
however often the user switches between them, and its message stays visible on both screens until
nyx exits. The check and the download go through the configured SOCKS5 relay, as other
third-party requests do. Quitting during a check, download or install exits as usual. Any nyx
started at any moment runs either the old version or the complete new one, never a partial file.

**B2.** If a newer release exists but nyx can't install it (no write access to its executable, no
build for this platform, or the download or checksum fails), the screen shows one line. The line
names the version, gives the reason and links to the release's GitHub page for updating by hand.
The screen keeps working. A failed check, for example when offline, shows nothing.

**B3.** A setting in the config file, `self_update`, editable in setup, turns self-update off. It
is on by default. A change to it takes effect the next time setup or view opens. nyx never checks
for releases when the setting is off, when the config file's relay, dns or sources settings or
this setting can't be read, for a build whose version isn't exactly vMAJOR.MINOR.PATCH
(development, pseudo-version, prerelease and modified `+dirty` builds), for
`nyx setup --update-threat-data`, or for any command other than setup and view. In those cases
the screen opens as it does today and shows nothing about releases. (amended by D3, D4)

## Out of scope

- Updating nyx for users who never open setup or view. They update by hand.
- Verifying a release's authenticity beyond its own SHA256SUMS, such as signatures or pinned keys.
  The user judged the release's checksum enough for now.
- Telling users how to update with `go install`. The hand-update line always gives the release
  page, because the `go install` path can't reach a new major version.

# Design

## External facts

- `GET https://api.github.com/repos/rafaelh/nyx/releases/latest` answers 200 with `tag_name`,
  `html_url`, `draft`, `prerelease` and `assets[]`, each with `name`, `size`,
  `browser_download_url` and `digest`. *Confirmed live* (v1.0.0, 2026-12-20).
- `/releases/latest` returns the most recent release that is neither a draft nor a prerelease, and
  404 when there is none. *From docs*. A 404 from the releases API has the body
  `{"message":"Not Found","documentation_url":…,"status":"404"}`. *Confirmed live* (by tag).
- Unauthenticated REST requests are limited to 60 an hour per IP (`x-ratelimit-limit: 60`).
  *Confirmed live*. A spent limit answers 403 or 429 with `x-ratelimit-remaining: 0`. *From docs*.
- A release carries bare binaries `nyx-darwin-amd64`, `nyx-darwin-arm64`, `nyx-linux-amd64`,
  `nyx-linux-arm64` (30–33 MB) and `SHA256SUMS`. *Confirmed live*. `make dist` and
  `scripts/release.sh` produce them.
- `SHA256SUMS` holds one line per binary: 64 lowercase hex digits, two spaces, the asset name, and
  `\n` (`shasum -a 256`). *Confirmed live*.
- `browser_download_url` (`https://github.com/rafaelh/nyx/releases/download/<tag>/<name>`) answers
  302 with an absolute `Location` on `release-assets.githubusercontent.com`, a signed URL that
  expires within an hour. *Confirmed live*. Older releases redirected to
  `objects.githubusercontent.com`. *From docs*.
- rename(2) over a running executable is safe on Linux and macOS. The running process keeps the
  old inode, and a later exec sees the whole new file. *From docs*. On macOS, replacing the file
  by rename (a new inode) avoids the kill that an in-place overwrite of a signed binary causes.
  Go's linker ad-hoc signs darwin/arm64 binaries. *From docs*, not tested on a Mac.
- Go stamps `debug.BuildInfo.Main.Version` with exactly `vX.Y.Z` for a build of a clean tagged
  checkout and for `go install …@vX.Y.Z`. Other builds get `(devel)`, a pseudo-version or a
  `+dirty` suffix. *From docs*. `scripts/release.sh` verifies the stamp on every release binary.

## Decisions

**D1. A new package `internal/selfupdate`.** It looks up the latest release, downloads the build,
checks it and installs it. It takes `egress.ThirdPartyHTTP` directly, as `threatdata` and
`keycheck` do. It imports neither `net/http` nor `golang.org/x/sys/unix`, because
`internal/egress/boundary_test.go` forbids both outside egress. The repository `rafaelh/nyx`
is a constant there.

**D2. Gating and start happen once, in `runScreens`.** `runScreens` (`internal/cli/view.go`) is
the one function both commands call to run their screens, and only once each. It takes an extra
start function from each caller. The check runs only when every gate passes:
- the build version matches `^v\d+\.\d+\.\d+$`, compared numerically by hand. ADR 0001 lists the
  approved libraries, so no `golang.org/x/mod`.
- `self_update` is true (D3).
- the network settings load (D4).
- `Deps.Executable` is set (D9).

`runSetup` passes a start function only on the editor path, after the `--update-threat-data`
branch. No other command calls `runScreens`. `openSetup` and `openViewFromSetup` run when the
user switches with V or S, so the check never starts there. An invalid config file fails
`openSetup` before `runScreens` runs, so it sends nothing.

**D3. The setting is `self_update`, a top-level boolean, on by default.** User decision. It is a
key outside the settings table, because every table row needs a `nyx recon --no-…` flag
(`config/table_test.go`). It follows `dns.tcp_only`:
- a key constant and a `strconv.ParseBool` parse whose problem is named by the key;
- the `DefaultText` and `SettingText` hooks, a `Settings` field, `check()` and `fileKeys()`;
- appended to `setup.SettingKeys`, edited as free text `true` or `false`;
- a normalising case in `configedit` `value()`, so `1` or `TRUE` doesn't show as unread.

A loader `config.LoadSelfUpdate(path, explicit, env) (bool, error)`, shaped like
`LoadOutputDir`, reads only this key. Setup passes its absolute path as not explicit, because
setup may create the file. View passes `--config` as explicit when given, as `LoadOutputDir`
does.

**D4. Any unreadable network setting skips the check.** User decision. nyx skips the check when the
relay, dns or sources settings can't be read, as setup's key tests and threat-data update do.
B3 is amended to say so. The network comes from `newThreatKeeper(d)` with `configPath` and
`configNamed` set, then `loadNetwork` and `openNetwork`. Those already apply `sourceProblems` and
drop keys.

**D5. The release lookup sends no credentials, and any failure shows nothing.** No GitHub key or
gh token is sent, so no secret is on this path; 60 an hour is ample for one check a run. nyx
shows nothing for any of these:
- a non-200 answer;
- JSON that doesn't parse;
- a draft or prerelease;
- a `tag_name` that isn't strictly `vX.Y.Z`;
- a tag that isn't newer than the running version.

The hand-update link is built from the validated tag
(`https://github.com/rafaelh/nyx/releases/tag/<tag>`), never taken from `html_url`.

**D6. egress gains a per-request body limit and a longer timeout cap.** `ThirdPartyRequest` gains
`MaxBody int64`: 0 keeps today's 10 MiB, and the value is capped at 256 MiB. `maxThirdPartyWait`
rises from 120 s to 10 minutes. No current caller passes more than 120 s, so none changes.
- The binary download sets `MaxBody` to the asset's `size`, and its `Timeout` to 10 minutes.
- A body that is truncated, or whose length isn't `size`, fails the download.
- `SHA256SUMS` keeps the default limit.
- The doc comments on `ThirdPartyRequest.Timeout` and `ThirdPartyResponse` change to match.

**D7. selfupdate follows redirects itself, to listed hosts only.** egress never follows redirects.
selfupdate follows at most 3 hops through `Location`, resolving a relative one against the URL it
asked for. Its client is `Clients(false, …)` with `api.github.com`, `github.com`,
`release-assets.githubusercontent.com` and `objects.githubusercontent.com`, so egress refuses any
other host.

The hosts are not added to `cli.declaredSources`, because they are not procedure sources.
`api.github.com` already is one, so a broker set for it applies to the check as it does to
key tests.

**D8. Install replaces the real file atomically.** The steps run in order:
1. `os.Executable`, then `filepath.EvalSymlinks`, so a symlink's target is replaced.
2. Before any download, create and remove a temporary file in that directory with
   `os.CreateTemp(dir, ".nyx-update-*.tmp")`. This probe replaces `unix.Access`, which the
   boundary test forbids. It also catches read-only file systems and sticky directories.
3. Download `SHA256SUMS`, then find the line for `nyx-<GOOS>-<GOARCH>`.
4. If the file on disk already has that hash, skip the download and report success. Another nyx
   process already installed it (D15).
5. Download the binary into memory, then check its SHA256 against the line.
6. Write it with `atomicfile.Write(path, data, {Perm: 0o755, KeepPerm: true, Pattern:
   ".nyx-update-*.tmp"})`. That writes a temporary file in the same directory, fsyncs it and
   renames it into place, and it removes the temporary file on failure.

There is no lock: two updaters each rename a complete file with the same content. Accepted
consequences, documented in the help:
- the new file is owned by the user who ran nyx;
- a hard link to the old file keeps the old version;
- a clean `make build` of a tagged checkout is stamped `vX.Y.Z`, so it is replaced by the release
  build.

**D9. `Deps` gains `Executable func() (string, error)`.** `DefaultDeps` sets it to `os.Executable`.
Nil means no self-update, as nil `GHToken` means gh is missing. Without this, an in-process test
that sets a vX.Y.Z version would aim the install at the `go test` binary. Tests point the hosts
at TLS fakes through `egress.Options.SourceBaseURLs`, as the existing setup tests do.

**D10. Delivery goes through the Switcher, as a display-only banner.**
- `internal/term/screen` gains `Banner` (a `Line`) and `BannerMsg`. setup and viewer don't import
  selfupdate. `internal/setup`'s package doc says its UI does no network I/O.
- The updater runs in its own goroutine under a context derived from the command's. It sends
  its result on a channel of size 1, inside a `select` on `ctx.Done()`.
- `screen.NewSwitcher` takes an optional background `tea.Cmd`, which `Init` batches. The command
  waits on the channel or on `ctx.Done()`, and cli maps the result to a `BannerMsg`.
- The Switcher keeps the last `BannerMsg` and gives it to a screen it opens later, after `Init`
  and the window size. The Switcher otherwise replays nothing.
- Each screen stores the banner and draws it. Root is the wrong home, because only the Switcher
  knows when a screen is opened.

**D11. The message sits on the rule row under the tabs.** User decision. `screen.Rule` gains a
left-hand `Line`, drawn after a short `──` lead-in, with `─` filling the rest. The viewer's n/N
position keeps the far right. On a narrow terminal the message is cut with `…`. The URL is plain
text, with no OSC 8, because no frame emits OSC 8 today and `Fit` is not escape-aware. Without
a banner, both screens draw exactly as today, so the existing frame goldens hold.

**D12. The messages and their reasons use fixed wording.**
- Success, in `RoleGood`: `nyx v1.1.0 is installed: restart nyx to use it`.
- Failure, in `RoleCaution`: `nyx v1.1.0 can't be installed (<reason>):
  https://github.com/rafaelh/nyx/releases/tag/v1.1.0`.
- The reason is one of a fixed set: `no write access to <dir>`, `no build for <os>/<arch>`,
  `the download failed`, `its checksum doesn't match SHA256SUMS`, `SHA256SUMS has no line for
  <asset>` or `the install failed`. Error text never reaches the screen, so neither a signed URL
  nor relay credentials can. `<dir>` goes through `term/sanitize`.

**D13. Quitting cancels the updater and waits for it.** After `screen.Run` returns,
`runScreens` cancels the updater's context, waits for its goroutine, then closes the network
session. HTTP stops on cancel, and `atomicfile.Write` is bounded local I/O, so the wait is short
and any temporary file is removed. Exit codes are unchanged. A second signal hard-exits as
today and can leave one hidden `.nyx-update-*.tmp` beside the executable.

**D14. Help and docs change.**
- `nyx setup` and `nyx view` long help: the view help drops "It contacts no network" and "only
  output_dir is read from the file".
- `nyx help passive-boundary`, its "setup" and "third-parties" sections.
- The README: updates and how to turn them off.
- The CLAUDE.md Architecture line, which names the sources that key checks and threat-data
  updates contact, now also names self-update's.
- The goldens `help-setup.txt`, `help-view.txt` and `help-passive-boundary.txt`, and setup's frame
  goldens for the new Settings row.

**D15. An update already on disk skips the download.** When the file on disk already matches the
`SHA256SUMS` line, nyx skips the download and shows the success line. This covers an old process
running beside one that has just updated.

### Settled without asking

- **Unauthenticated lookup:** see D5. A spent limit fails silently as B2 allows.
- **Version comparison:** both sides are strictly `vX.Y.Z`, so a hand-rolled numeric compare
  suffices (ADR 0001).
- **No lock:** each install is a complete atomic rename of identical content.
- **No request log:** setup and view carry no `RelayRecorder`, so nothing is logged, as with
  key tests.

## Files

- `internal/selfupdate/` (new): release lookup, version gate, asset choice, `SHA256SUMS` parse,
  redirects, write probe, install, and the result type with its reason.
- `internal/egress/thirdparty.go`: `MaxBody`, the `maxThirdPartyWait` cap and the doc comments.
- `internal/config/`: new `selfupdate.go` (key, parse, `LoadSelfUpdate`), the hooks in
  `config.go`, and `fileKeys()` in `settings.go`.
- `internal/setup/backend.go` (`SettingKeys`), `internal/setup/configedit/store.go` (`value()`
  normalisation), `internal/setup/view.go` and `model.go` (store and draw the banner).
- `internal/viewer/frame.go` and `viewer.go`: store and draw the banner.
- `internal/term/screen/screen.go` (`Rule` with a message, `Banner`) and `switch.go` (background
  command, keep and replay the `BannerMsg`).
- `internal/cli/cli.go` (`Deps.Executable`, default), `setup.go` and `view.go` (start function,
  `runScreens` start, cancel and wait), `passive_boundary_topic.go`, and the setup and view help.
- `internal/cli/testdata/plain/help-setup.txt`, `help-view.txt`, `help-passive-boundary.txt`, and
  `internal/setup/testdata/frames/*`.
- `README.md` and `CLAUDE.md`.

## Tests

**selfupdate unit tests** use a fake `egress.ThirdPartyHTTP` and a temporary "executable".
- The lookup:
  - a newer tag installs the build;
  - the same, an older or a non-strict tag (`v1.2.0-rc1`, `1.2.0`) does nothing and downloads
    nothing;
  - 403, 429, 500, a transport error and unparseable JSON each produce no result.
- Failures, where the file must stay byte-for-byte unchanged:
  - no asset for the platform gives `no build for …`;
  - no `SHA256SUMS`, or no line for the asset, gives the matching reason;
  - a hash mismatch gives the checksum reason;
  - a truncated or short body gives `the download failed`;
  - a redirect to an unlisted host, more than 3 hops, or a relative `Location` resolved wrongly
    fails, and the relative case must resolve against the requested URL.
- An unwritable directory gives `no write access`, and no download request is made.
- A successful install keeps the file's permission bits and leaves no `.nyx-update-*.tmp`.
- A file on disk that already matches downloads `SHA256SUMS` only and reports success (D15).
- The version gate accepts `v1.0.0` and rejects `devel`, `v1.0.1-0.2026…-abc`, `v1.0.0+dirty`
  and `v1.1.0-rc.1`. The comparison crosses majors (`v1.9.9` < `v2.0.0`) and compares numbers,
  not text (`v1.10.0` > `v1.9.0`).

**egress:** `MaxBody` is honoured above 10 MiB and still capped at 256 MiB. 0 keeps 10 MiB. A
`Timeout` above 120 s is honoured up to 10 minutes.

**config and configedit:**
- `self_update` defaults to true;
- `false`, `0` and `FALSE` are read and shown normalised;
- an invalid value is a problem named by the key, and `LoadSelfUpdate` returns an error for it;
- `DefaultText` and `SettingText` are wired, so an absent file gives no problem.

**screen:**
- the Switcher replays a `BannerMsg` to a screen opened after it arrived;
- `Rule` with a message draws the lead-in, the message, the fill and the right end, and cuts with
  `…` when narrow;
- `Rule` without a message is unchanged.

**Integration, in `internal/cli/integration`** with `clitest.SetupHarness`, TLS fakes for the four
hosts through `SourceBaseURLs`, a temporary "executable" through `Deps.Executable`, and version
`v1.0.0`:
- nyx setup and nyx view each install a newer release and show the success line. The file holds
  the new bytes.
- Switching with V and S several times sends exactly one API request. The line shows on both
  screens, including the one opened after the result arrived.
- With a relay set (`relayfixture`), every request goes through it and nothing goes direct.
- B2: an unwritable directory, no build, and a checksum mismatch each show the caution line with
  the reason and the release URL. The screen still responds to keys. A relay password set in the
  config never appears in the frame.
- B2 "a failed check shows nothing": an API 500 or a refused connection draws a frame identical
  to one with no update.
- B3 gates: each of these sends zero requests to the fakes and draws the frame without a banner:
  - versions `devel`, a pseudo-version, `+dirty` and a prerelease;
  - `self_update: false`;
  - an invalid relay, dns or sources setting;
  - an invalid `self_update` value;
  - an invalid config file, so setup doesn't open;
  - `nyx setup --update-threat-data`;
  - another command, such as `nyx recon list`.
- A `self_update: false` saved in setup takes effect on the next run, not the current one.
- Quit during a held download: q exits with the usual code, the file is unchanged, no temporary
  file remains, and the fake sees the request cancelled.

**Child-process tests, in `internal/cli/integration/process`:** a child installs with
`atomicfile` fault points at `FaultMidWrite` and at `FaultBeforeRename`, and is killed at each.
The executable is still the complete old bytes. After a run that completes, it is the complete
new bytes.

**Mutation check in /spec-develop** for:
- the checksum comparison;
- the atomic replace (temporary file and rename, not a write in place);
- the gates: no request when `self_update` is false or the version isn't strict;
- the host allowlist on redirects.

## Conventions

- `CLAUDE.md`: route network I/O through `internal/egress`, read settings through
  `internal/config`, keep keys out of output, use Australian English in messages, and put command
  behaviour tests in `internal/cli/integration` and child-process tests in
  `internal/cli/integration/process`.
- `docs/adr/0001-approved-libraries.md`: no new libraries.
- `internal/egress/boundary_test.go`: no `net`, `net/http`, `syscall` or `x/sys/unix` outside
  the allowed packages.

# Implementation

## Develop

Base commit: bd585bf7df85ca722e525d30bf8acc74b6200d93

The selfupdate package, the egress limits, the `self_update` setting, the Switcher banner and
the `runScreens` start function were built as `# Design` says. Three test writers wrote the
tests in parallel against shared stubs, then the code was written in order: selfupdate, egress,
config, configedit, screen, setup and viewer, then cli. Choices the design left open:
- A release with no `SHA256SUMS` asset gives `SHA256SUMS has no line for <asset>`. A
  `SHA256SUMS` that can't be downloaded gives `the download failed`.
- A failing `Options.Executable` or `EvalSymlinks` gives `the install failed`, before any
  download. So does a cancelled context just before the write, though a cancelled run shows
  Nothing.
- The asset check comes before the write probe, so no build for the platform is reported
  ahead of a read-only directory.
- A redirect target must be https, without userinfo or a port, on one of `Hosts()`.
  selfupdate checks this itself, besides egress refusing other hosts, so it never asks an
  unlisted host.
- `Rule` with a message too wide for its room cuts it to leave exactly one `─` before the end.
  Below 2 cells of room it draws the plain rule. The blanks are unstyled.
- An empty `self_update:` reads as on (unlike `dns.tcp_only`, whose empty value is off).
- The setup golden test's fake backend (`internal/setup/helpers_test.go`, not frozen) gained the
  `self_update` default `true`, so the regenerated frames show `self_update true (default)`.
  The frames differ only in that row and the Settings position (`n/12` to `n/13`).
- Setup's frame goldens and the help goldens were regenerated and read line by line.
  `CHANGELOG.md` gained a `## Version 1.1 (unreleased)` entry, at the user's request.
- The child-process test runs `selfupdate.Run` directly in the child, because setup and view
  need a terminal.

Frozen test fixed: in `TestSelfUpdate_TurningItOffInSetupTakesEffectNextRun`, the saved check
looked for the literal text `self_update: false`. configedit writes every setting as a string
(`self_update: "false"`, as `dns.tcp_only` is written, which D3 follows), so no implementation
of the design could pass it. It now reads the file back with `config.LoadSelfUpdate` and
requires off.

Behaviours and their tests:
- B1 install: selfupdate `TestRunInstallsANewerRelease`, `TestRunInstallsAcrossMajorsAndByNumber`,
  `TestRunKeepsThePermissionBits`, `TestRunReplacesASymlinksTarget`,
  `TestRunReplacesTheFileAtomically`, `TestRunBuildAlreadyInPlace`, redirect tests; version
  `TestStrict`, `TestNewer`; egress `TestBodyLimit`, `TestRequestTimeout`,
  `TestThirdPartyMaxBodyIsHonoured`.
- B1 screens and once a run: screen `TestRule_*`, `TestSwitcher_*`; setup and viewer
  `TestBanner_*`; integration `TestSelfUpdate_EachScreenInstallsTheNewerRelease`,
  `TestSelfUpdate_SwitchingScreensChecksOnce`, `TestSelfUpdate_GoesThroughTheRelay`,
  `TestSelfUpdate_QuitDuringADownload`; process `TestChildProcesses/SelfUpdateCrashPoints`.
- B2: selfupdate `TestRunNoBuildForThePlatform`, `TestRunSHA256SUMSProblems`,
  `TestRunChecksumMismatch`, `TestRunFailedBuildDownload`, `TestRunNoWriteAccess`,
  `TestRunNoExecutable`, `TestRunInstallFails`, `TestRunDoesNothingWhenTheLookupFails`,
  `TestRunDoesNothingForAReleaseThatDoesNotCount`; integration
  `TestSelfUpdate_AReleaseThatCantBeInstalledSaysWhy`, `TestSelfUpdate_ARelayPasswordNeverShows`,
  `TestSelfUpdate_AFailedCheckShowsNothing`.
- B3: config `TestSelfUpdate_*`, `TestLoadSelfUpdate_*`; configedit `TestStore_*SelfUpdate*`,
  `TestSettingKeys_EndWithSelfUpdate`; integration `TestSelfUpdate_TurnedOffNeverChecks`,
  `TestSelfUpdate_AnUnreadableSettingNeverChecks`, the version, invalid-file,
  `--update-threat-data` and other-command gate tests, and
  `TestSelfUpdate_TurningItOffInSetupTakesEffectNextRun`.

Mutation checks (each undone from the `verified` save point):
- checksum comparison disabled in `install`: `TestRunChecksumMismatch` fails.
- `atomicfile.Write` replaced by an in-place `os.WriteFile`: `TestRunReplacesTheFileAtomically`
  and `TestChildProcesses/SelfUpdateCrashPoints` fail.
- the `Hosts` check dropped from `listed`: `TestRunRedirectsOnlyToListedHTTPSHosts` fails.
- the `self_update` gate in cli's `selfUpdate` ignored: `TestSelfUpdate_TurnedOffNeverChecks` and
  `TestSelfUpdate_TurningItOffInSetupTakesEffectNextRun` fail.
- the strict-version gate ignored: `TestSelfUpdate_ABuildThatIsNotAReleaseNeverChecks` fails.

Frozen test files (staged at step 6): internal/selfupdate/{fake,run,version}_test.go,
internal/egress/thirdparty_limits_test.go, internal/config/selfupdate_test.go,
internal/setup/configedit/store_selfupdate_test.go, internal/setup/banner_test.go,
internal/viewer/banner_test.go, internal/term/screen/banner_test.go, internal/term/screen/{frame,switch}_test.go
(signature updates only), internal/cli/integration/selfupdate/{selfupdate,terminal,world}_test.go,
internal/cli/integration/process/{selfupdate_crash,crash}_test.go, and the clitest stub harness.go.

## Known limitations

- B1 "nyx checks at most once per run, however often the user switches": the tests switch only
  after the result has arrived. The check starts once in `runScreens`, before the screens run,
  and no test switches while it is still in flight.
- B1 "the screen opens and responds as usual while this happens": responsiveness during a held
  download is shown only by q exiting promptly. A tab change is tested after the result.
- B1 "Any nyx started at any moment runs either the old version or the complete new one": the
  crash test kills a child at the fault points of an install that `selfupdate.Run` drives
  directly, not through `nyx setup` or `nyx view`.
- B2 "A failed check shows nothing": the refused-connection case shows only that the frame has
  no banner. Nothing listens, so it can't show that a check was attempted.
- B2 "no write access": the tests are skipped when run as root.
- B1, D8: the macOS behaviour of replacing a signed running executable by rename is from docs and
  is not tested on a Mac.

# Verification

## Result

The goal is met on Linux. Opening setup or view on a vX.Y.Z build installs a newer release and
asks for a restart, and `self_update: false` stops every request. macOS is unconfirmed (see
B1). `make test` (vet on all targets, then the race suite) and `make lint` pass after the review.

- **B1: partly met, per `## Known limitations`.** The code does all of it.
  - `runScreens` starts the check once, before the Switcher runs, and never from `openSetup` or
    `openViewFromSetup`. So switching while a check is in flight can't start a second one, but
    no test switches before the result arrives.
  - The integration tests show the install, the line on both screens, the relay and quitting.
    They show responsiveness during a held download only through q.
  - The crash test drives `selfupdate.Run` directly. It reaches the same `atomicfile.Write` call
    that setup and view reach.
  - The macOS rename of a signed running executable is still unconfirmed. It can't be probed
    from Linux.
- **B2: partly met, per `## Known limitations`.** Each reason, the release URL, the relay
  password check and "a failed check shows nothing" are tested. The refused-connection case
  can't show that a check was attempted. The no-write-access tests are skipped when run as root.
- **B3: met.** The tests cover every gate, including each unreadable setting, the version forms,
  `--update-threat-data`, another command and a change that takes effect on the next run.
- **Frozen tests:** two changes since freezing, neither a discrepancy.
  - In `TestSelfUpdate_TurningItOffInSetupTakesEffectNextRun`, the recorded fix reads the saved
    file back with `config.LoadSelfUpdate` and still requires off.
  - `config/selfupdate_test.go` gained `TestLoadSelfUpdate_ErrorsReportOff`, and the review added
    tests to `thirdparty_limits_test.go` and `run_test.go`. No existing test was changed or
    loosened.
- **External facts:** checked with read-only probes on 2026-12-21.
  - Go stamping: a scratch module built at a clean tag reads `v1.2.3`, one dirty at the tag
    `v1.2.3+dirty`, and one a commit past the tag a `+dirty` pseudo-version.
  - The live `/releases/latest` still has the stated fields and the five assets, and a download
    URL still answers 302 to `release-assets.githubusercontent.com`.
  - The 404 shape of `/releases/latest` is still *from docs*. No behaviour rests on it, because
    any non-200 answer shows nothing.
- **Discrepancy (docs only):** the former Follow-up said `CHANGELOG.md`'s 1.1 entry tells v1.0.0
  users to update by hand once. The entry, worded as the user asked, doesn't say that. See
  Decisions.

## Code review

There were four batches. egress and selfupdate ran in parallel with screen and viewer. Then
config and setup ran, then cli and docs. Every file in the diff against `before-review`
appears in a batch report.
- **Fixed, B1:** `selfupdate.install` now downloads only from
  `https://github.com/rafaelh/nyx/releases/download/<vX.Y.Z>/<name>` (`fromRelease`). This
  stops a rewritten API answer, through a broker for api.github.com, pointing at another
  repository whose own SHA256SUMS vouches for its build. New test:
  `TestRunDownloadsOnlyFromTheRelease`.
- **Simplified, B1:** egress reads a `MaxBody` response with a known Content-Length into one
  sized buffer (`readSized`), so the 30 MB build isn't copied twice. Results match `readCapped`.
  New tests: `TestReadSized` and `TestThirdPartyMaxBodyWithContentLength`.
- **Simplified, B1:** redirect hosts are matched with `dnsname.Normalise`, as egress matches
  them. `Hosts()` clones a package slice, `holds` compares arrays, and a table in
  `install_failed_test.go` is flattened.
- **Simplified, B3:** config has one `selfUpdateDefault`, and the `selfUpdateText` helper is
  inlined. `checkSelfUpdate` reports off for an invalid value, as `checkTCPOnly` does, and the
  error is unchanged.
- **Simplified, B1 screens:** `Rule` builds its row in plain appends. `runScreens` drops a nil
  `start` branch that no caller uses, and `updateBanner` sets the role in each case.
- **Docs, D14:** the setup help's garbled gate sentence was reworded. In the passive-boundary
  topic, "Setup's other network action" is now "Setup also runs … when asked". Both goldens were
  regenerated.
- **Left unfixed:** a hostile API answer can still offer an older genuine nyx build under a
  newer tag. Closing that needs a frozen test changed (see Decisions).
- **Left unfixed:** `checkSelfUpdate` and `checkTCPOnly` are near copies, and setup and view
  parse the config file two or three times at start. Both are minor, and D3 and D4 prescribe the
  separate loader.
- **Left unfixed:** helpers repeated across the frozen integration test files.

# Follow-ups

**Decisions:**
1. The CHANGELOG hand-update note.
   - (a) Add a sentence to `## Version 1.1 (unreleased)` in `CHANGELOG.md`, such as "nyx 1.0
     can't update itself, so update to 1.1 by hand once."
   - (b) Put it only in the GitHub release notes for v1.1.0.
   - Recommend (a), because 1.0 users read the changelog before they have self-update. Either
     way, carry the entry into the release notes and drop "(unreleased)" when 1.1 is tagged.
2. The release-URL check added in review (`fromRelease` in `internal/selfupdate/selfupdate.go`,
   called from `install`).
   - (a) Keep it as it is. A genuine release is unaffected.
   - (b) Revert it, with `TestRunDownloadsOnlyFromTheRelease` in
     `internal/selfupdate/run_test.go`.
   - (c) Also require the URL's tag to equal the release's tag. That closes the downgrade gap,
     but needs `TestRunInstallsAcrossMajorsAndByNumber` (frozen, `run_test.go`) and the fake in
     `fake_test.go` to use matching tags.
   - Recommend (a). Protection against a downgrade is the kind of authenticity `## Out of scope`
     leaves out.

**Deferred work:** the project keeps no central list of deferred work.
1. Tests for the gaps in `## Known limitations`:
   - switching screens while the check is still in flight;
   - a tab change during a held download;
   - a kill at the fault points through `nyx setup` or `nyx view` rather than `selfupdate.Run`;
   - a refused-connection case that proves a check was attempted.
2. A shared on/off parser for `checkSelfUpdate` (`internal/config/selfupdate.go`) and
   `checkTCPOnly` (`internal/config/dns.go`).

**Manual steps:**
1. On a Mac (darwin/arm64, and darwin/amd64 if available), confirm that replacing a running
   signed binary by rename works:
   - Once a release after v1.1.0 is published, run the v1.1.0 release binary with `nyx view` in a
     scratch directory.
   - Wait for "nyx v1.1.x is installed: restart nyx to use it", then quit.
   - Check that the process wasn't killed, and that `nyx --version` now prints the new version.
2. Repeat the same live run on Linux against GitHub, once with a SOCKS5 relay set in
   `nyx setup`, to see the real redirect to `release-assets.githubusercontent.com` succeed.
3. When v1.1.0 is tagged, tell v1.0.0 users in the release notes to update by hand once.

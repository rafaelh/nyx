# nyx changes for sandboxed, unattended runs

These changes let nyx run as the discovery runner of the continuous pentest platform. There, each
run is a disposable sandbox with no direct internet route. Every connection goes through platform
egress services, and API keys never enter the sandbox.

Keep every change generic: a setting that any nyx user could use, such as running behind a proxy or
a corporate resolver. Platform-specific mapping belongs in the runner wrapper, not in nyx.

References are to the nyx repository at the commit reviewed (2026-11-29).

## How nyx will be run

| Concern | Platform service | nyx setting needed |
|---|---|---|
| Target connections (port checks, TLS, HTTP) | Egress SOCKS5 relay: per-run IP allowlist, connection logs, recording | `egress.socks5` (change 1) |
| DNS | Egress resolver: query logging, volume limits | `dns.resolvers`, `dns.tcp_only` (change 2) |
| Third-party sources | Source broker: reverse proxy with one hostname per provider, swaps placeholder keys for real ones | `sources.base_urls`, `sources.ca_file` (change 3) |
| Evidence of TLS traffic | Relay records the encrypted stream; platform decrypts it with nyx's key log | `tls.key_log_file` (change 4) |

## Required

### 1. Dial target connections through a SOCKS5 relay

**Why.** nyx dials targets directly. In the sandbox the only route out is the egress relay.

**Change.**

- Add an `egress.socks5` setting (`host:port`). When it's set, every target connection goes through
  one SOCKS5 dialer:
  - port checks: `internal/egress/tcp.go:73`
  - TLS handshakes: `internal/egress/tls.go:147`
  - HTTP: `internal/egress/http.go:477`
- Send the IP address to the relay, not the hostname. nyx already resolves and pins addresses, so
  its eligibility rules are unchanged and the relay can check each IP against its allowlist.
- Map SOCKS5 reply codes onto the existing closed/filtered classification in `classifyDial`
  (`tcp.go:98`), so port results stay accurate:
  - `0x05` connection refused → closed
  - `0x04` host unreachable, `0x06` TTL expired, or a timeout → filtered
  - `0x02` not allowed by ruleset → refused by policy, reported separately from closed or filtered
- Skip the UDP route probe (`tcp.go:132`) when a relay is set. It tests this machine's routing,
  which means nothing behind a relay.
- `golang.org/x/net/proxy` is already available through `golang.org/x/net`.

**Done when.**

- A test relay sees every target connection, and none goes direct.
- Each SOCKS5 reply code produces the expected port state.
- With no relay set, behaviour is unchanged.

### 2. Configurable resolvers, with DNS over TCP only

**Why.** Resolvers are fixed at `1.1.1.1`, `8.8.8.8` and `9.9.9.9`. The sandbox can reach only the
egress resolver, through a private endpoint that carries TCP.

**Change.**

- Expose the existing `Options.ResolverAddrs` (`internal/egress/egress.go:88`, default set at
  `:163`) as `dns.resolvers`.
- Add `dns.tcp_only`. Today `resolver.Query` sends UDP first and uses TCP only after a truncated
  response (`internal/egress/dns.go:97`).
- Expose the existing `Options.LocalResolverAddr` as `dns.local_resolver`, so `nyx ip --active` and
  the other local lookups also use a configured resolver.

**Done when.**

- With these settings, every DNS query goes to the configured resolver over TCP.
- Defaults are unchanged when the settings are absent.

### 3. Third-party base URLs and a CA file for third-party sources

**Why.** The source broker holds the real API keys and acts as a reverse proxy, with one internal
hostname per provider. nyx needs to send each source's requests to the broker's hostname, and trust
the broker's internal certificate for those requests only.

**Change.**

- Expose the existing `Options.SourceBaseURLs`, applied in `rebase`
  (`internal/egress/thirdparty.go:175`), as `sources.base_urls`: a map from a source hostname to a
  base URL. A key is one hostname, a declared host or one a declared pattern matches, so a patterned
  source is brokered one hostname at a time.
- Add `sources.ca_file`, applied only to the shared third-party client
  (`internal/egress/egress.go:172`). It must never be added to the target clients' trust.
- No change to key handling. `attachKey` (`thirdparty.go:193`) and `newRequest` (`:220`) put a key
  in a query parameter, a JSON body field or a header. The broker swaps a placeholder value in any
  of those places, so the config file can hold placeholders, for example
  `keys.shodan: CTP-PLACEHOLDER-SHODAN`.

**Done when.**

- With `sources.base_urls` set, every third-party request goes to its mapped base URL with the path
  and query unchanged.
- `sources.ca_file` is trusted for third-party requests, in addition to the system roots. Target
  connections don't trust it: a target certificate gets the same verdict with or without it.
- Redaction still hides the placeholder values in output.

### 4. TLS key logging for target connections <- next

**Why.** nyx reports on certificates and TLS versions: expired, self-signed and wrong-name
certificates, and services that offer only TLS 1.0 or 1.1. If the egress relay decrypted and
re-encrypted nyx's traffic, nyx would see the relay's certificate and those findings would be wrong.

The relay therefore passes TLS through untouched and records the encrypted stream. The platform
decrypts the recording with nyx's key log. TLS authenticates every record, so a key log can decrypt
the recording but can't change what it says, and the evidence still counts as witnessed.

**Change.**

- Add `tls.key_log_file`. When it's set, give `tls.Config.KeyLogWriter` a writer to that file:
  - in `targetTLSConfig` (`internal/egress/tls.go:48`)
  - in the target HTTP transport's TLS configuration (`internal/egress/http.go`)
- Use the NSS key log format, which is what Go writes. Open the file once, append to it, and make
  concurrent writes safe.
- Don't log keys for third-party connections.

**Done when.**

- A recorded TLS session from a test run decrypts with the key log file.
- Without the setting, no key log is written.

## Recommended

### 5. Evidence references on findings in the export

**Why.** The platform validates a finding by matching it against what its egress services recorded.
`nyx recon export` carries each finding's `attrs`, but it isn't clear that a finding points to the
exact responses, DNS answers or connections it was derived from.

**Change.**

- Give each `finding` record in the export references to the observations it came from: address,
  port, URL, DNS name and type, and the time of the request or connection.
- Optionally, add a per-request correlation header, for example `X-Nyx-Request-Id`, set by a
  `http.request_id_header` setting and recorded in each observation. Document it in
  `docs/passive-boundary.md`, which currently says nyx puts nothing extra in headers.

**Done when.** Every exported finding can be traced to at least one observation with a time and a
network identity.

### 6. A versioned export schema

**Why.** The export is documented as stable, so it's the right contract for the runner. The `--json`
envelope isn't documented.

**Change.**

- Add a schema version to the export, either as a header line or as a field on every line.
- Publish a JSON Schema for the export lines.
- Add a contract test in CI that fails when a field is renamed or removed without a version bump.
- Document the `--json` envelope.

**Done when.** A consumer can reject an export whose schema version it doesn't support.

### 7. Configurable run identification

**Why.** The User-Agent is fixed at `nyx/<version>` (`internal/egress/http.go:29`). The SOC and target
WAF logs need to tie traffic back to a specific platform run.

**Change.** Add `http.user_agent_suffix`, appended to the User-Agent of target and third-party
requests, for example `nyx/1.4 (run=7f3c…)`.

**Done when.** Requests carry the suffix when it's set, and the default User-Agent is unchanged
otherwise.

### 8. Machine-readable progress

**Why.** Full active runs take 35 minutes or more. The orchestrator needs to tell a slow run from
a stuck one without parsing terminal output.

**Change.** If nyx doesn't already have one, add `--progress=jsonl`. It writes one JSON object per
event to stderr: run start, procedure start and end, jobs completed and remaining, warnings, and run
end with the exit code.

**Done when.** A consumer can follow a run's progress from stderr alone.

### 9. Write only under the output directory

**Why.** Sandboxes have a read-only root filesystem with one writable scratch directory.

**Change.** Confirm, and test, that `nyx recon` with `--config` and an absolute `output_dir` writes
nothing outside `output_dir`. That includes caches under `XDG_*` and threat-data downloads. Fix
anything that does.

**Done when.** A recon run succeeds with only `output_dir` writable.

## Already supported: how the runner will use nyx

No change is needed in nyx for these.

- **Scope.** The runner passes explicit roots, `--cidr` netblocks and `-x` exclusions from the
  platform's scope snapshot. It doesn't use `--org` or `--asn` in unattended runs.
- **Candidates.** Ranked candidates (related domains, netblocks and organisations) become proposals
  in the platform's ownership approval queue.
- **Deadlines.** The runner passes `--timeout` a few minutes below the sandbox's wall-clock limit, so
  nyx writes its files and exits 7 (partial) before the sandbox stops it. If `SIGTERM` arrives
  anyway, nyx exits 143 and the next run resumes.
- **Confirmations.** `--allow-large-netblocks` avoids the only prompt.
- **State.** The engagement directory, including `.nyx/`, is saved as an artifact after each run and
  restored into the next run for the same scope.
- **Job types.** `skip`, `--resume` and `--redo` define cheaper and fuller jobs, such as a daily
  `--passive` run and a weekly active run. A plain run refreshes the engagement, and a run cut short
  by `--timeout` is continued by the next.
- **Rates.** `rate.dns`, `rate.per_host`, `rate.per_source` and `concurrency` are set from the run's
  rate profile. The egress services enforce global limits as well.
- **Threat data.** It's refreshed at build time with `make threat-data`, so nothing is downloaded at
  run time. Check that the Spamhaus DROP and ipapi.is terms allow company use.
- **Builds.** The platform builds nyx from a pinned commit with `CGO_ENABLED=0` and `-trimpath`,
  with the version set through ldflags, so the User-Agent and export carry it.

## Keep as they are

- **A standalone binary, not a library.** The `internal/` packages and the process boundary, plus a
  versioned export, make a better interface than linking nyx into platform code.
- **API keys only in the config file.** This works well with placeholder keys.
- **The passive boundary and address guards** (no private, loopback or metadata addresses for
  hostnames). They duplicate the relay's checks, which is the point of defence in depth.

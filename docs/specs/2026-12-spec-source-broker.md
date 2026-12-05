# Spec: Send third-party source requests through a broker

## Goal

Let nyx send its third-party source requests to a reverse-proxy broker that has one hostname per
provider and its own internal CA, such as a broker that holds the real API keys and swaps them in
for placeholder keys. With the settings set, each mapped source hostname's requests go to the broker
and verify against the broker's CA. Target connections, their certificate trust verdicts and nyx's
results are unaffected. With the settings absent, nyx behaves exactly as today. The settings are
generic: any user can use them, for example behind a corporate API gateway or a TLS-inspecting
proxy.

## Behaviours

**Mapping**

B1. A config setting `sources.base_urls` maps source hostnames to base URLs. Every third-party
    request to a mapped hostname goes to the base URL's scheme, host and port instead. Everything
    else about the request is unchanged: its path, query, method, body, headers, API key,
    User-Agent, timeout and per-source rate limit. Its Host header and TLS server name are the
    broker's.

B2. A key is one hostname that nyx contacts as a third-party source: a declared source host, or a
    hostname that one of nyx's declared source patterns matches (e.g. `s3.eu-west-1.amazonaws.com`).
    Keys are normalised as request hosts are: case-insensitive, with a trailing dot ignored. Pattern
    keys such as `*.blob.core.windows.net` are not accepted (B6), and requests to other hostnames
    that the same pattern covers are not remapped.

B3. Mapping applies to every third-party request in every command: recon procedures, `nyx ip`,
    `nyx cve`, setup's key tests and the threat-data update. Each request, including an RDAP
    referral, is matched by its own hostname. A hostname with no mapping is contacted directly, as
    today.

B4. In `nyx recon`, a remapped request is refused when either of these holds:
    - its broker host is a hostname the scope classifies as in scope or excluded;
    - its broker host is an IP address inside an in-scope netblock or an excluded address range.

    The refusal is the same as today's refusal of a source with that classification. The source
    hostname's own check still applies, so a request is refused when either host is refused. The
    addresses a broker hostname resolves to are not checked, as for a source hostname today.

**Trust**

B5. `sources.ca_file` names a PEM file holding one or more CA certificates. Every third-party
    request trusts them in addition to the system roots, whether or not `sources.base_urls` is set.
    Target connections are unchanged, including `nyx ip --active`'s TLS and web probes. Their
    handshakes behave as today. Every target certificate gets the same trust verdict it gets without
    the setting, including one signed by that CA.

**Validation and commands**

B6. These values are invalid. Each is reported as `INVALID_INPUT` naming the key, without quoting a
    URL's username or password:
    - a base URL that isn't `scheme://host[:port]` with at most a lone trailing `/`, i.e. one with
      no host, a path, a query, a fragment, or a username or password;
    - a port outside 1–65535;
    - a scheme other than `https`, or `http` with a host that isn't loopback. Loopback means:
      - `localhost`, in any case and with an optional trailing dot;
      - `127.0.0.0/8`, including in IPv4-mapped form;
      - `::1`;
    - an `http` base URL while a relay is set, by `egress.socks5` or `--socks5`;
    - an empty key, a pattern key, or a hostname that no source nyx declares matches;
    - two keys that name the same hostname once normalised but are written differently (in case
      or a trailing dot). A key written twice exactly is a YAML parse error for the whole file,
      reported as any duplicate key is today;
    - a CA file that's missing, unreadable, holds no certificate, or holds a `CERTIFICATE` block
      that doesn't parse. Other PEM block types are ignored;
    - an unknown key under `sources`.

    These are accepted:
    - IPv6 literals in brackets;
    - explicit ports.

    A leading `~` in `ca_file` expands as in other path settings. An empty `ca_file` is unset.
    (amended by D2, D4)

B7. An invalid `sources.*` value, or an unknown key under `sources`, affects commands as follows:
    - `nyx recon`, `nyx recon export` and `nyx cve` fail with `INVALID_INPUT`, as they do for any
      invalid setting.
    - `nyx ip` and `nyx setup --update-threat-data` stop before sending anything. They read
      `sources.*` from the config file, as they do the relay and `dns.*`. Other invalid settings
      still don't stop them.
    - `nyx setup` opens the file, as it does for an invalid `dns.*` value. While the saved file is in
      that state, its key tests and the Threat data tab's update send nothing and say that the
      sources setting is invalid.

    A key written twice exactly is a YAML parse error, not a `sources` value: every command
    reports it as it reports a parse error today, and `nyx setup` doesn't open the file.
    (amended by D4)

B8. Both settings are set only in the config file. No flag sets them. `nyx setup` neither shows nor
    edits them. It keeps them unchanged when it saves, except when it overwrites a file it can't
    read, as today.

**Route**

B9. A broker host of `localhost` means `127.0.0.1` and is never looked up.
    - Under a relay, a remapped request sends the relay the broker's host, not the source's
      (`127.0.0.1` for `localhost`). An `https` loopback base URL reaches the relay's own loopback.
    - With `dns.resolvers` or `dns.tcp_only` set and no relay, the broker's hostname is resolved
      through nyx's resolver, as a source hostname is today.

**Output**

B10. Results, evidence, exports, progress counts and stored engagement data name the source's own
     URL and host, never the broker's. They are the same with or without the settings. Error and
     warning text, wherever it appears (stderr, `meta.warnings`, `nyx ip`'s failure messages, the
     threat update's reasons, command errors), follows B11 instead. (amended by D3)

B11. An error or warning that egress returns for a failed remapped request names the source's
     hostname. A refusal, connection failure or certificate failure also names the broker host. A
     certificate failure on a remapped request points to `sources.ca_file`. Messages a procedure
     writes about the broker's response (its status or body) are as today. (amended by D1)

B12. Key handling is unchanged. A placeholder in `keys.*` is sent where a real key would be. It is
     masked wherever a real key is masked, including in errors that quote a broker URL.

**Other**

B13. `--resume` doesn't redo completed jobs when these settings change.

B14. With both settings absent, every command behaves exactly as today.

B15. The user guide documents both settings, and says:
     - which hostnames are accepted as keys, and that a patterned source can be brokered only one
       hostname at a time;
     - what a broker sees: the full request, including the key;
     - that a placeholder should be distinctive, since every occurrence of it in output is masked;
     - that the broker must pass absolute URLs in its responses (pagination links, RDAP referrals)
       through unchanged, since nyx refuses links to undeclared hosts;
     - where the passive-boundary guide describes the relay and how third-party hostnames are
       resolved, that the relay and resolvers see the broker's hostname for remapped requests, and
       that an `http` broker isn't allowed under a relay.

## Out of scope

- Pattern keys, and sending the broker the original source hostname. Declined: a broker with one
  hostname per provider couldn't tell accounts or regions apart, so keys are hostnames only.
- A base URL with a path prefix. It's rejected, not joined to the request path.
- `http` base URLs to hosts that aren't loopback, and any `http` base URL under a relay.
- `sources.ca_file` replacing the system roots. Declined: it's trusted in addition to them.
- Requiring `sources.base_urls` for `sources.ca_file`. Declined: the CA file is allowed alone, for
  TLS-inspecting proxies.
- Leaving errors for remapped requests as Go produces them. Declined: they name the source and the
  broker (B11).
- Checking the addresses a broker hostname resolves to against scope.
- Flags for these settings, and showing or editing them in `nyx setup`.
- Naming the source or broker host in a procedure's own message about a response's status or
  body (D1).
- Keeping the broker out of error and warning text in JSON envelopes and recorded failure
  messages (D3).
- Reporting a key written twice exactly as a `sources` problem that setup still opens (D4).

# Design

## External facts

- **viper v1.21.0 map keys.** *Confirmed live* (probe test against the pinned module, 2026-12-05).
  `v.Get("sources.base_urls")` returns the nested map with dotted keys such as `api.shodan.io`
  intact, but lowercases every key and silently merges keys that differ only in case
  (`API.Shodan.io` and `api.shodan.io` become one entry). It lowercases section names at every
  level, so `Sources:` reads as `sources`. Non-string values (e.g. `crt.sh: 5`) come through as
  their YAML type. This is why D5 reads the section with yaml.v3.
- **yaml.v3 (go.yaml.in/yaml/v3 v3.0.6) rejects an exactly repeated mapping key** with `mapping key
  "<key>" already defined`, which fails the whole document. *From source* (noted in the SOCKS5 relay
  spec's External facts). D4 relies on it.
- **Go 1.27 `crypto/x509` with a copy of `SystemCertPool` plus added certs.** *Confirmed (source,
  `$GOROOT/src/crypto/x509/verify.go:566-582`).* On Windows, macOS and iOS the platform verifier
  runs first. If it fails and the pool holds added roots, the Go verifier runs with them. On other
  platforms the copy already holds the system roots. So D10's pool trusts the CA "in addition to
  the system roots" on every supported target.
- **`x509.SystemCertPool` returns a copy**, and mutating it affects no other pool. *Confirmed
  (`go doc crypto/x509.SystemCertPool`, go1.27.4).*
- **`net/http` wraps every certificate verification failure in `*tls.CertificateVerificationError`**
  (Go 1.20+), whose `Err` is the x509 error (`x509.UnknownAuthorityError`, `x509.HostnameError`,
  `x509.CertificateInvalidError`). *From docs.* D13 checks it with `errors.As`. The tests pin it
  with a real TLS server, so a wrong assumption fails a test.
- **A `http.Transport` with its own `DialContext` or `TLSClientConfig` doesn't attempt HTTP/2
  unless `ForceAttemptHTTP2` is set.** *Confirmed (source, go1.27.4 `net/http/transport.go:489`,
  per the SOCKS5 relay spec).* D10 and D11 set it.
- **`url.Parse` accepts things B6 rejects.** *From docs.* It doesn't range-check the port, accepts an
  empty port (`https://h:`), and records `https://h/?` as `ForceQuery` with an empty `RawQuery`
  and `https://h#` as an empty `Fragment`. D6 checks the raw string.
- **`httptest.NewTLSServer`'s certificate** is self-signed and names `127.0.0.1`, `::1` and
  `example.com`, not `localhost`. *From docs.* A `localhost` broker test needs a generated
  certificate (several tests already call `x509.CreateCertificate`, e.g.
  `internal/egress/tls_test.go`).

No external data is embedded, so nothing needs fetching again.

## Decisions

D1. **B11 covers the errors egress returns** (refusal, connection, TLS, timeout, relay). A
procedure's own message about a broker's response, such as `HTTP 502` or `HTTP 401 (key
rejected…)`, is as today. *User decision.* Procedures don't know a request was remapped, and B10
asks for outputs that don't change with the settings. B11 amended.

D2. **A CA file with any `CERTIFICATE` block that fails to parse is invalid.** Other PEM block types
are ignored. *User decision.* A half-broken bundle must not silently drop the CA you meant to
trust. B6 amended.

D3. **B10 excludes error and warning text.** That text follows B11 wherever it lands: stderr,
recon's `meta.warnings`, `nyx ip`'s per-source failure messages, the threat update's reasons and
command errors. *User decision.* Otherwise B10 and B11 can't both hold. B10 amended.

D4. **A key written twice exactly is a YAML parse error for the whole file**, as for any
duplicate key today, so `nyx setup` won't open it. Only keys that differ in case or a trailing
dot reach the `sources` check. *User decision.* B6 and B7 amended.

D5. **Config type and reader.** New `internal/config/sources.go`:

```go
type Sources struct {
    BaseURLs map[string]string   // normalised source host → "scheme://host[:port]"
    CAFile   string              // as written after ~ expansion, for messages
    CAs      []*x509.Certificate // parsed from CAFile
}
```

- `Settings.Sources` and `Network.Sources` carry it.
- `checkSources(data []byte, probs *clierr.Problems) Sources` reads the whole `sources` section in
  one pass over the file's yaml.v3 node tree. It matches `sources`, `base_urls` and `ca_file`
  case-insensitively, as viper does. It does the unknown-key, shape, duplicate and CA checks in
  that one pass. viper isn't used for this section, because it merges case-only duplicates
  (External facts).
- `check` (config.go:341) calls it next to `checkDNS`.
- `LoadNetwork` needs the raw bytes as well as the viper, so `readNetworkConfig` (relay.go:234)
  returns both.
- `fileKeys()` (settings.go:497) gains `{"sources", shapeAny}`, so `checkFile` doesn't flag the
  section as an unknown top-level key.
- Problems are named `sources`, `sources.base_urls`, `sources.ca_file` or `sources.<unknown>`.
  None is fatal for setup: `configedit` treats only `config` and `""` as fatal
  (configedit/store.go:147), so setup opens the file (B7). The messages follow the dns form, e.g.
  `sources.base_urls: api.shodan.io: invalid value "http://b.example": http is allowed only to a
  loopback host`.

D6. **Base URL validation** (B6), checked on the raw string as well as on `url.Parse`'s fields:
- Reject any `?` or `#`, an opaque URL, userinfo, an empty host, and a path other than `""` or
  `/`.
- The port must be digits in 1–65535. An empty port (`https://h:`) is rejected. Leading zeros are
  normalised away (`:0443` becomes `:443`), because the Host header copies the port as written.
- The scheme must be `https`, or `http` with a loopback host: `localhost` (any case, optional
  trailing dot), an address in `127.0.0.0/8` (IPv4-mapped allowed, unmapped before checking) or
  `::1`.
- The host is normalised (lowercase, trailing dot dropped) and the value is stored as
  `scheme://host[:port]`. Bracketed IPv6 literals stay bracketed.
- A value containing `@` is never quoted in a message, as `relayValue` does (relay.go:191).
  Other values are quoted.
- Keys must not be empty and must not contain `*`. They are normalised with
  `dnsname.Normalise`, after which two keys must differ.
- A non-string key or value is invalid. A `sources` value that isn't a mapping is a problem
  named `sources`.

D7. **CA file.** `ca_file` is expanded with `expandHome` (config.go:427) using `env.home()`. A
relative path is relative to the working directory, as for other path settings. An empty string
is unset. The file is read and parsed at load time, so each `LoadNetwork` call in setup re-reads
it. Every `CERTIFICATE` block must parse with `x509.ParseCertificate` (D2), and there must be at
least one. Problems are named `sources.ca_file` and give the path, never the file's content.

D8. **Cross-field checks live in `internal/cli`**, because `internal/config` can't import the
packages that declare sources. A new `internal/cli/sources.go` holds:
- `declaredSources(procs []run.Procedure) []string`: the union of every procedure's `Sources()`
  in the full `Deps.Procedures` list, not the list after `--skip` or `--only`, plus
  `iplookup.SourceHosts()`, `cve.Host`, `threatdata.SpamhausHost`, `threatdata.IpapiHost` and a
  new `keycheck.Hosts()`.
- `sourceProblems(src config.Sources, declared []string, relaySet bool, probs *clierr.Problems)`:
  - Each key must match a declared host or pattern via an exported `egress.MatchSource`, which
    is today's `matchSource` renamed.
  - When the effective relay is set (the file's `egress.socks5` or `--socks5`), no base URL may
    be `http`.
  - Both problems are named `sources.base_urls`.
- Callers:
  - recon (recon.go, after `effectiveRelay`), `nyx cve` (cve.go) and `recon export` (export.go,
    with the file's relay, as export takes no `--socks5`).
  - `lookupNetworkConfig` (relay_lookup.go:26), for `nyx ip` and `--update-threat-data`.
  - `threatKeeper.loadNetwork` (threat.go:53), so setup's `Test`, `GHSignIn` and
    `UpdateThreatData` all refuse. That needs the procedure list on `threatKeeper`.

D9. **Configured brokers get their own egress field, separate from the test hook.**
- `Options.Brokers map[string]*url.URL` is keyed by normalised exact host and parsed once.
- `Options.WithSources(config.Sources) Options` sets it, and also `SourceRoots` (D10).
- `rebase` consults `Brokers` first, exact host only. `SourceBaseURLs` stays a test-only hook with
  its pattern fallback, unchanged.
- D11–D13 (localhost dial, broker refusal, error wrapping) apply only when `Brokers` matched, so
  the 25 test files that use `SourceBaseURLs` with `http://127.0.0.1` fakes behave as today. Some
  egress tests put `127.0.0.0/8` in scope (egress_test.go:138).
- `WithSources` is called wherever `WithDNS` is: recon (recon.go:190), ip (ip.go:204), cve
  (cve.go:236), setup key tests (setup_info.go:88) and the threat update (threat.go:60).

D10. **Trust.**
- `WithSources` builds `Options.SourceRoots *x509.CertPool` only when `CAs` is non-empty: a copy of
  `x509.SystemCertPool()` (an empty pool if that errors) with each CA added.
- `egress.New` sets `tr.TLSClientConfig = &tls.Config{RootCAs: SourceRoots}` and
  `ForceAttemptHTTP2 = true` on the shared third-party transport only (egress.go:229).
- Target clients build their own `tls.Config` (tls.go:47) and compute verdicts with `certTrust(...,
  nil)` against the system store, so B5's target behaviour needs no code. It does need a test.

D11. **`localhost` brokers.**
- The rebased URL keeps `localhost`, so the Host header, SNI and certificate name are the broker's
  (B1).
- Dialling maps a dial host of `localhost` to `127.0.0.1` before anything else:
  - in `dialSource` (relay; the relay is sent `127.0.0.1`, B9);
  - in `dialSourceResolved` (resolvers; no lookup);
  - in plain mode, through a dial function installed only when some broker host is `localhost`.
    It uses a zero `net.Dialer`, as the transport's default does, with `ForceAttemptHTTP2`.
- With no `localhost` broker, plain mode keeps a nil `DialContext` (B14).
- A broker hostname under resolvers or a relay goes through the existing paths (B9).

D12. **Broker refusal** (B4).
- `sourceURL` looks up the broker before the source's `policyRefusal`, so every refusal of a
  remapped request can name it (B11).
- When a policy with a scope is installed:
  - a broker IP literal, unmapped, with `localhost` taken as `127.0.0.1`, is refused when
    `Scope.InScopeIP(a)` holds or `Scope.ExcludedFor(a, true)` blocks it (CIDR exclusions only:
    "an excluded address range");
  - a broker hostname is refused when `ClassifyHost` gives in-scope or excluded.
- The message has `policyRefusal`'s form, `host <h> is <class>; third-party clients never contact
  it`. `nyx ip`, `nyx cve`, setup and the threat update install no policy, so they don't refuse.

D13. **Errors for remapped requests** (B11, B12).
- One `defer` in `thirdParty.Do` wraps every error on a remapped request as `fmt.Errorf("host %s
  via broker %s: %w", source, brokerHostPort, err)`. That keeps `errors.Is`/`As`, `Timeout()` and
  `*RelayError` for the callers that classify them (iplookup/sources.go:212, batch/relay.go:23,
  keycheck.go:142, threatdata/update.go:435).
- `scrub` checks the raw chain for `*tls.CertificateVerificationError` before dropping it, and
  appends a hint to the message:
  - for `x509.UnknownAuthorityError`: `; if the broker's certificate is from a private CA, add
    the CA to sources.ca_file`;
  - for any other certificate failure: `; check the broker's certificate and sources.ca_file`.
  - Every certificate failure therefore points to `sources.ca_file`, without calling a hostname
    mismatch a CA problem.
- The redactor masks the whole message, including a broker URL's placeholder query parameter.
  The source hostname and broker host are added outside `scrub`. They are not secrets, but they
  pass through the redactor too, so a placeholder that is a substring of a hostname would mask
  part of it (B15's docs note covers it).

D14. **Setup wording** (B7). `networkProblem` (relay_lookup.go:65) gains sources:
- sources only: `the sources setting in <path> is invalid: <why>`;
- sources mixed with others: name each, e.g. `the sources and DNS settings in <path> are invalid:
  <why>`.
- The existing relay and DNS wording is unchanged when sources is valid.

D15. **No code for B8, B10, B13 and B14.**
- B8: setup's `configedit` edits only the keys it shows and keeps other blocks byte for byte;
  `Overwrite` of an unreadable file is as today.
- B10: rebasing happens inside egress, and no response carries the rebased URL; redirects
  aren't followed.
- B13: job keys are unchanged.
- B14: with both settings absent, `Brokers` and `SourceRoots` are nil, so no TLS config or dial
  function is installed.
- Each still gets a test.

D16. **Docs** (B15).
- A new section in [docs/sources.md](../sources.md), `## Sending source requests through a broker`,
  documents both settings with an example. It covers:
  - accepted keys, and patterned sources one hostname at a time;
  - that the broker sees the full request including the key;
  - distinctive placeholders: every occurrence is masked, including inside a hostname in an
    error;
  - passing absolute URLs through unchanged;
  - the `http` loopback rule.
- [docs/passive-boundary.md](../passive-boundary.md):
  - "What the relay receives" says the relay sees the broker's hostname for remapped requests,
    and that an `http` broker isn't allowed under a relay;
  - the third-party DNS paragraph says the resolvers see the broker's hostname.
- README's documentation line for sources mentions the broker.

## Files

- `internal/config/sources.go` (new): `Sources`, `checkSources`, base URL and CA parsing.
- `internal/config/config.go`: `check` calls `checkSources`; `Settings.Sources`.
- `internal/config/settings.go`: `fileKeys` gains `sources`.
- `internal/config/dns.go`, `relay.go`: `Network.Sources`; `readNetworkConfig` returns the bytes
  too; `LoadNetwork` calls `checkSources`.
- `internal/egress/egress.go`: `Options.Brokers`, `Options.SourceRoots`, `WithSources`, `New`
  (TLS config, plain-mode localhost dial).
- `internal/egress/thirdparty.go`:
  - `MatchSource` exported;
  - `sourceURL` looks up the broker first;
  - broker refusal;
  - error wrapping in `Do`;
  - certificate hint in `scrub`.
- `internal/egress/egress.go` (`dialSource`) and `internal/egress/sourcedial.go`: the localhost
  mapping.
- `internal/cli/sources.go` (new): `declaredSources`, `sourceProblems`.
- `internal/cli/recon.go`, `export.go`, `cve.go`, `ip.go`, `relay_lookup.go`, `threat.go`,
  `setup.go`, `setup_info.go`: call `sourceProblems` and `WithSources`; `networkProblem` wording;
  the procedure list on `threatKeeper`.
- `internal/setup/keycheck/keycheck.go`: `Hosts()`.
- `docs/sources.md`, `docs/passive-boundary.md`, `README.md`, `docs/nyx-changes.md` (change 3,
  see Follow-ups).

## Tests

Test helpers:
- a broker fake: an `httptest` TLS server, or one with a generated `localhost` certificate, that
  records each request's method, path, query, headers, body and Host, and the TLS server name;
- a CA file written from its certificate;
- source canaries that fail the test if contacted directly;
- the existing fake SOCKS5 (`egresstest.NewSOCKS5`, `Dests()`) and fake resolver.

Behaviours marked **[mutation]** are where a bug does the most harm (key leak, contact with a
target, trust) and get a mutation check in `/spec-develop`.

- **B1** (egress unit): a remapped GET, HEAD and POST each arrive at the broker with the same path,
  query, method, body, headers, key (in a header, a query parameter and a JSON body field),
  User-Agent and timeout. The Host header and SNI are the broker's. The per-source limiter is the
  source's: two sources mapped to brokers still pace separately, and a remapped source paces as
  unmapped.
  - External error: the broker refuses the connection, times out, or answers 502. The first two
    are B11 errors. The 502 comes back to the procedure as a response.
- **B2** (config unit, egress unit):
  - A declared host and a pattern-matched host (`s3.eu-west-1.amazonaws.com`) are accepted as keys.
  - `S3.EU-WEST-1.amazonaws.com.` maps the request to `s3.eu-west-1.amazonaws.com`.
  - A sibling (`s3.us-east-1.amazonaws.com`) goes direct, which a canary shows.
- **B3** (integration):
  - Each command sends one mapped request to the broker: recon (fake procedure), `nyx ip`,
    `nyx cve`, a setup key test and the threat-data update.
  - An unmapped source in the same run goes direct.
  - An RDAP referral to a mapped registry goes to the broker, and one to an unmapped registry
    goes direct.
- **B4 [mutation]**:
  - Egress unit: a broker hostname that scope classifies as in scope, one it classifies as
    excluded, an IP in an in-scope netblock, an IP in an excluded CIDR (including IPv4-mapped),
    and `localhost` with `127.0.0.0/8` in scope are each refused, and the broker receives
    nothing.
  - A broker IP that belongs only to a name-excluded host is not refused.
  - A refused source host is still refused when mapped, and its error names the broker.
  - Integration: `nyx recon` with an in-scope broker hostname fails that job (exit 7), sends the
    broker nothing, and a re-run with the scope fixed completes it.
  - Batch: in the same run, other sources' jobs still complete.
- **B5 [mutation]**:
  - With only `ca_file`, an unmapped third-party request to a TLS server signed by the CA succeeds.
  - Without `ca_file` it fails with a certificate error.
  - A system-trusted server still works with `ca_file` set (use `SSL_CERT_FILE` in a
    single-process test, or check that the pool includes the system copy).
  - Target side: a target HTTP response and an `nyx ip --active` TLS probe against a server whose
    certificate the CA signed get the same `CertTrust` verdict (`untrusted-chain`) with and
    without `ca_file`.
  - The target HTTP transport's `TLSClientConfig.RootCAs` is nil.
- **B6 [mutation for the http rules]** (config unit, through `config.Check` and `config.Load`):
  - One table row per invalid case:
    - no host;
    - a path;
    - `?` alone;
    - `#` alone;
    - a query;
    - a fragment;
    - userinfo, where the message holds neither the username nor the password;
    - ports `0`, `65536` and an empty port;
    - `ftp`;
    - `http` to a non-loopback name and to `10.0.0.1`;
    - an empty key and a `*` key;
    - an undeclared key, through the cli check;
    - case and trailing-dot duplicates;
    - a missing CA file, an unreadable one (skipped on Windows and as root), and one with no
      certificate;
    - a CA file with a valid and a malformed `CERTIFICATE` block;
    - an unknown key under `sources`, `Sources:` and `BASE_URLS:`;
    - a non-mapping `sources`;
    - a non-string value.
  - Accepted rows:
    - `http://localhost`, `http://LOCALHOST.`, `http://127.0.0.5` and `http://[::ffff:127.0.0.1]`;
    - `http://[::1]:8080`;
    - `https://[2001:db8::1]:8443/`;
    - `:0443`, normalised to `:443`;
    - `ca_file: ""`;
    - a CA file holding a certificate plus a private key block;
    - `~/ca.pem` expanded.
  - A key written twice exactly is a `config` parse error.
  - `http` with `egress.socks5` in the file, and with `--socks5`: rejected.
- **B7** (integration, one test per command):
  - `nyx recon`, `nyx recon export` and `nyx cve` exit 2 with `INVALID_INPUT` naming the key.
  - `nyx ip` and `--update-threat-data` exit 2 and send nothing, which canaries and the broker
    show. An invalid unrelated setting doesn't stop them.
  - `nyx setup` opens a file with an invalid `sources` value. A key test, the GitHub sign-in
    test and the Threat data tab send nothing and say the sources setting is invalid.
  - Mixed sources and DNS problems name both.
  - Fixing the file on disk lets the next key test send.
- **B8** (integration): setup saves an edit and keeps the `sources` block byte for byte. No
  `--base-url` or `--ca-file` style flag exists (`--help` lists none).
- **B9 [mutation]** (egress unit and integration):
  - Under the fake relay, a remapped request's `Dests()` is the broker's `host:port`, never the
    source's.
  - With `localhost`, `Dests()` is `127.0.0.1:port`.
  - With `dns.resolvers` and no relay, the fake resolver receives the broker hostname's A/AAAA
    queries and no `localhost` query, which a resolver canary shows. The plain mode reaches a
    `localhost` broker with no lookup.
- **B10** (integration): a recon run, an `nyx ip` and an `nyx cve` with brokers for every source
  give byte-identical results CSVs, evidence, export, `--json` result fields and stored
  engagement rows to the same runs mapped through the test hook. The broker's hostname appears
  in none of them.
- **B11** (egress unit):
  - Connection refused, a timeout, a refusal and a certificate failure (unknown authority and
    hostname mismatch) on a remapped request each name the source host and the broker
    `host:port`.
  - Certificate failures point to `sources.ca_file` with the hint for their cause.
  - `errors.Is(err, context.DeadlineExceeded)`, `Timeout()` and `IsRelayError` still hold through
    the wrapper.
  - An unmapped request's errors are unchanged.
  - Integration: `nyx ip`'s failure message and `nyx cve`'s error name both hosts.
- **B12 [mutation]**: with a placeholder `keys.shodan`, the broker receives it in the query, and an
  error that quotes the broker URL (connection refused) shows it masked. So do `--debug` output
  and `meta.warnings`.
- **B13** (integration): complete a recon run, add `sources.*`, run `--resume`: no completed job
  reruns and the broker receives nothing. Interrupt a run part-way with brokers set, then
  `--resume` with them cleared: only the unfinished jobs run, against the sources directly.
- **B14** (egress unit, integration):
  - With no settings, the third-party transport's `TLSClientConfig` and `DialContext` are as
    today (nil in plain mode).
  - `Brokers` is nil.
  - The existing integration suite passes unchanged.
- **B15**: docs are reviewed in `/spec-verify` against each bullet.

Crash or interrupt: the settings hold no secrets of their own (keys stay in `keys.*`). An
interrupt during a remapped request cancels it as today, and the error is wrapped and masked,
which the B12 test with a cancelled context covers.

## Conventions

- [CLAUDE.md](../../CLAUDE.md): network I/O only in `internal/egress`; settings through
  `internal/config`; command errors returned to `cli.Execute`; Australian English; integration
  tests via `clitest.New(t)`.
- [docs/passive-boundary.md](../passive-boundary.md): third-party requests never contact
  in-scope or excluded hosts. B4 extends this to broker hosts.
- The SOCKS5 relay and configurable resolvers specs (`docs/specs/done/2026-11-spec-socks5-relay.md`,
  `2026-11-spec-configurable-dns-resolvers.md`) set the precedents followed here: settings read
  outside the table, `LoadNetwork`, `networkProblem`, never quoting userinfo, and `localhost` as
  `127.0.0.1`.

# Follow-ups

- Change 3 in `docs/nyx-changes.md` still describes keys as "source host or pattern" and says the CA
  is "rejected for target connections". Update it to match B2 and B5, or point it to this spec.

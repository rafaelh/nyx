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

- Change 3 in `docs/nyx-changes.md` now matches B2 and B5 (done during implementation).

# Implementation

## Develop

Base commit: 6f635d7a5e9486ce2f8e1220c21a3155239432f6

Frozen test files (staged before any implementation; all failed on assertions against compile-only
stubs): `internal/config/sources_test.go`, `internal/egress/broker_test.go`,
`internal/egress/broker_trust_test.go`, `internal/egress/broker_trust_internal_test.go`,
`internal/egress/broker_errors_test.go`, `internal/egress/egresstest/broker_test.go`,
`internal/cli/sources_internal_test.go`, `internal/cli/integration/lookup/broker_test.go`,
`internal/cli/integration/recon/broker_test.go`, `broker_settings_test.go`, `broker_output_test.go`,
`broker_resume_test.go`, and `internal/cli/integration/setup/broker_test.go`.

Six `spec-test-writer` agents wrote the tests in parallel, one per file group: config, egress
routing, egress trust and errors, cli checks with `nyx ip` and `nyx cve`, recon integration, and
setup with the threat-data update. Before they started I wrote compile-only stubs (`config.Sources`,
`checkSources`, `Options.Brokers`, `Options.SourceRoots`, `WithSources`, `MatchSource`,
`declaredSources`, `sourceProblems`, `keycheck.Hosts`) and a shared broker fake,
`internal/egress/egresstest/broker.go`. The fake is an HTTPS server on loopback, with a certificate
from a generated CA naming `localhost`, that records each request's method, path, query, headers,
body, Host and server name. Every new test failed on its assertions before any code was written.

How each behaviour is pinned:
- **B1, B2, B4, B9, B14** in `internal/egress/broker_test.go`:
  - B1: the request reaches the broker unchanged, with the key in a header, a query or a body
    field; Host and SNI are the broker's; the timeout and per-source pacing are kept; a 502 comes
    back as a response.
  - B2: a pattern-matched host is keyed exactly; a sibling goes direct.
  - B4: a broker hostname or address in scope or excluded is refused, and a name-excluded host's
    address isn't.
  - B9: under the relay `Dests()` holds the broker's host:port or `127.0.0.1`; the resolver is
    asked for the broker's hostname and never for `localhost`.
  - B14: with no settings, the transport is as today.
- **B5, B11, B12** in `broker_trust_test.go`, `broker_trust_internal_test.go` and
  `broker_errors_test.go`:
  - B5: the CA is trusted for an unmapped request, and the pool equals the system pool plus the
    CA. A target response and a probe get the same verdict with or without the CA, and target
    `RootCAs` is nil.
  - B11: connection refused, timeout, refusal, relay failure and both kinds of certificate failure
    are wrapped, and each certificate failure carries its hint. An unmapped request's error is as
    `net/http` gives it.
  - B12: a placeholder in the query is masked in a connection error and under cancellation.
- **B6** in `internal/config/sources_test.go`, through `Load`, `Check` and `LoadNetwork`: every
  invalid and accepted row, plus exact duplicates as `config` parse errors. Undeclared keys and
  `http` under a relay are in `internal/cli/sources_internal_test.go`, with `declaredSources`,
  `keycheck.Hosts` and the `networkProblem` wording.
- **B3, B7, B10, B11 and B12 per command** in `internal/cli/integration/{lookup,recon,setup}/broker*_test.go`.
- **B8, B13** in the setup and recon integration tests.
- **B15** is reviewed by `/spec-verify`.

Code:
- `internal/config/sources.go` reads the section with yaml.v3 nodes (D5). It skips a file that
  doesn't decode into a map, because decoding into a node keeps a key written twice that the
  parse error already reports.
- `checkSources` takes the home directory as an extra argument, for `~` expansion (D7).
- `readNetworkConfig` returns the bytes too, and `fileKeys` gains `sources`.
- `egress.WithSources` builds `Brokers` and `SourceRoots`.
- `sourceURL` looks up the broker before both refusals and returns a `brokerRoute`. `Do` wraps
  any error in a `brokerError` that unwraps to the original and forwards `Timeout()`.
- `scrub` records a certificate hint on `scrubbedError`, which only the broker wrapper appends, so
  an unmapped request's text is unchanged.
- The `localhost` mapping is `localhostAsIP`, used by `dialSource`, `dialSourceResolved` and a
  plain-mode `dialLocalhost`. The plain-mode dialler is installed only when a broker is `localhost`.
- In the cli, `sources.go` holds the cross-field checks. They are called by recon, export, cve,
  `lookupNetworkConfig` and `threatKeeper.loadNetwork`, which now carries the procedure list.
- `networkProblem` names `sources` alone, or lists sources, relay and DNS (for example "the
  sources and relay settings"). The design gave exact text only for sources alone and sources with
  DNS.
- `threatKeeper.update` and `ipConfig` take a `config.Network` in place of `config.DNS`, so one
  call in the existing `relay_lookup_internal_test.go` changed.

Beyond the design:
- The help for `nyx ip --config`, `nyx setup` and `--update-threat-data` now names the sources
  settings, and the plain help goldens were regenerated. The diff is only that wording.
- `docs/abusive-networks.md` and the passive-boundary "Other effects" bullet say the same.
- `docs/nyx-changes.md` change 3 was updated to match B2 and B5. That settles the follow-up the
  design left.

I added `localhost_dial_internal_test.go` for the `localhost` dial helper and plain-mode
installation. The routing writer noted that reaching a `localhost` broker can't show the lookup
was skipped, because Go's dialler tries every address.

Changes to frozen tests:
- `egresstest/broker_test.go`, the fake's own self-test: `"POST"` became `http.MethodPost` for
  lint.
- `TestUnmappedRequestErrorsAreUnchanged`, with the user's agreement: the connection-refused case
  now tries up to three fresh closed ports. It failed about 1 in 12 full egress runs when a
  parallel test's listener took the closed port, giving "connection reset" in place of "refused",
  and passed 20 of 20 runs alone. After the change it passed 15 of 15 full runs.

The writers raised two questions:
- A setup parse error that showed `api.****.io`. It is the documented masking of a placeholder
  that is a substring of a hostname: the harness's test key was a substring of the host.
- `null` values. A `null` `ca_file` or `base_urls` is read as unset; a `null` base URL value is
  invalid, like an empty one. Neither is pinned by a test.

External facts were as `## External facts` says. One addition: decoding into a yaml.v3 `Node`
doesn't reject a duplicate key, but decoding into a map does.

Mutation checks. Each code change was made by hand, the tests run, and the change undone by hand.
Every check made at least one test fail, except the two noted in the B12 row.

| Behaviour | Code change | Tests that failed |
| --- | --- | --- |
| B4 | Disable the broker refusal | `TestBrokerHostInScopeOrExcludedIsRefused`, `TestRemappedPolicyRefusalNamesSourceAndBroker`, `TestReconBroker_BrokerAddressInScopeFailsItsJob` |
| B4 | Skip the check of a broker hostname | `TestBrokerHostInScopeOrExcludedIsRefused`, `TestReconBroker_InScopeBrokerHostnameFailsItsJob` |
| B5 | Don't install `SourceRoots` | 23 tests, including `TestSourceCAFileTrustsAnUnmappedSource` and `TestSourceCAFileAddsToTheSystemRoots` |
| B5 | Give the target TLS config a root pool | `TestTargetTLSConfigHasNoRoots` |
| B6 | Allow `http` to any host | `TestSourcesSetting_Rejects` and 2 more |
| B6 | Allow `http` under a relay | `TestSourceProblems`, plus the recon, setup-update, ip and cve integration tests |
| B9 | Drop the `localhost` mapping | `TestMapLocalhostDialsTheLoopbackAddress`, `TestLocalhostBrokerIsNotLookedUp`, `TestBrokerUnderRelaySendsTheBrokersHost` |
| B9 | Don't rebase to the broker | 26 tests |
| B12 | Remove the redaction in `scrub` or in the broker wrapper, one at a time | None, because the other layer still masks the placeholder |
| B12 | Remove both redactions together | `TestPlaceholderKeyReachesBrokerAndIsMaskedInErrors` |

The recon placeholder test still passes with both removed, because recon's report layer masks keys
too.

## Simplify

Four reviewers looked at reuse, simplification, efficiency and altitude.

Fixed:
- The `localhost` mapping is now in one place. `New` wraps whichever dialler it chooses (relay,
  resolver or, for a `localhost` broker in plain mode, a plain `net.Dialer`) in `mapLocalhost`.
  This replaces the separate calls in `dialSource` and `dialSourceResolved`, and removes
  `dialLocalhost`. It also fixes `dialSourceResolved`, which mapped `localhost` only to recognise
  it as an address and then dialled `localhost` itself, so the system resolver looked it up (D11).
  `isLocalhost` and `hasLocalhostBroker` replace the inline checks in `New` and `brokerRefusal`.
- `brokerRefusal` hands a hostname broker to `policyRefusal` rather than repeating it.
  `sourceURL` calls `policyRefusal` once for both routes.
- `brokerHostPort` uses `weburl.DefaultPort`.
- `brokerError.Timeout` is removed. `errors.As` already reaches `scrubbedError.Timeout` through
  `Unwrap`.
- `scrubbedError` keeps the certificate error, which isn't a cause, rather than a hint already
  worded for brokers. `brokerRoute.wrap` writes the hint.
- `WithSources` no longer normalises hosts that config has already normalised.
- In `checkBaseURLs`, a duplicate key deletes the broker as it is found, so the `dup` map is
  gone.
- `configedit.Store.Check` clears `sources.ca_file` before it validates an edit, as it already
  does for the list files, so entering a setting doesn't read and parse the CA file.

Skipped:
- `Options.WithNetwork`, or one shared network check in config. D9 places `WithSources` next to
  `WithDNS`, and the frozen tests call `WithSources`.
- Moving `declaredSources` into `sourceProblems`, or folding the check into `effectiveRelay`. The
  frozen `sources_internal_test.go` pins the signature, and D8 places the check in each command.
- Holding parsed URLs in `config.Sources.BaseURLs`. The frozen config tests compare strings.
- Parsing the file once in `sourcesSection`. The map decode is what rejects a key written twice,
  and `check` doesn't stop on a parse error.
- Test-helper duplication, which is all in frozen tests. This covers:
  - the closed-port helpers, which could use `127.0.0.1:1`
  - `brokerErrEgress` and `brokerErrCanary` against `routingEgress` and `routingCanary`
  - `caTrustServer` against `egresstest.NewBroker`
  - the recon recording server against a plain `egresstest.Broker`
  - the sources settings helpers in lookup and recon
  - the config test helpers that copy the dns and relay ones
  - `setupBrokerForward`, which could be `httputil.ReverseProxy`

  Changing them needs the user's agreement.
- Shortening `TestBrokerRequestKeepsItsTimeout`'s 500 ms delay. The test runs in parallel, so
  the gain is small.

## Known limitations

- B9: plain mode's "never looked up" is shown only by the dial function being installed and
  mapping `localhost` (unit tests), not by watching this machine's resolver.
- B5: "target `RootCAs` is nil" is checked on `targetTLSConfig`. The transport built inside
  `fetch` can't be reached from a test.
- B5: the system-roots check skips on a machine with no system roots.
- B1: the pacing tests use wall-clock bounds (about 400 ms to 1.2 s) and could fail on a heavily
  loaded machine. They passed `-race -count=5`.
- B4: a recon engagement's scope only grows. The test of "a re-run with the scope fixed" therefore
  repoints the broker on the same engagement, or uses a new engagement for the netblock and
  exclusion cases.
- The wording for sources problems mixed with relay problems isn't given by the design. It is
  pinned only as naming each setting.
- The GitHub sign-in test reaching a broker isn't tested. Its refusal while the settings are
  invalid is.

# Verification

## Result

Checked against base `6f635d7`: 44 files differ. The affected packages (`internal/config`,
`internal/egress/...`, `internal/cli/...`, `internal/setup/...`) build, vet and pass. The goal is
met: with the settings set, mapped hostnames go to their broker and trust its CA, while target
connections and results are unchanged. With the settings absent, no TLS config, dial function or
broker map is installed.

- **B1** met. `sourceURL` swaps only the scheme and host for the broker's. Path, query, method,
  body, headers, key, User-Agent and timeout are untouched, and pacing still uses the source's
  pattern.
- **B2** met. Keys are normalised with `dnsname.Normalise`, `*` keys are rejected, and the lookup
  is by exact host, so siblings go direct.
- **B3** met. Every third-party request goes through `thirdParty.Do`. `WithSources` is applied
  in recon, `nyx ip`, `nyx cve`, the key tests (including the GitHub sign-in test, through
  `testKey`) and both threat-update paths.
- **B4** met. `brokerRefusal` checks a hostname broker with `policyRefusal`, and an address
  broker (`localhost` as `127.0.0.1`, unmapped) with `InScopeIP` and the CIDR-only
  `ExcludedFor(a, true)`. The source's own check still runs.
- **B5** met. `SourceRoots` (a copy of the system pool plus the CAs) is set only on the shared
  third-party transport. Target TLS configs are unchanged.
- **B6** met. I probed `parseBaseURL` with extra edge cases: an empty port, a zone, an unbracketed
  IPv6 address, `+1`, a space, an encoded slash, userinfo, an empty host, a scheme-relative URL and
  an opaque URL. Each was rejected with a fitting reason. `HTTP://LocalHost.`, `:0443` and an
  IPv4-mapped loopback address were accepted and normalised. Undeclared keys and `http` under a
  relay are rejected in `internal/cli/sources.go`.
- **B7** met. Recon, export and cve add the cross-field problems to their own problems.
  `lookupNetworkConfig` and `threatKeeper.loadNetwork` stop `nyx ip`, `--update-threat-data` and
  setup's tests. Sources problems aren't fatal to `configedit`, and `networkProblem` names
  sources.
- **B8** met. No flag exists, setup edits only the keys it shows, and `Store.Check` doesn't read
  the CA file.
- **B9** met. `mapLocalhost` wraps whichever dialler `New` installs. The relay is sent the
  broker's `host:port`. The resolvers are asked for the broker's hostname, and never for
  `localhost`.
- **B10** met. No response carries the rebased URL, and the output tests compare
  byte for byte.
- **B11** met. `brokerRoute.wrap` names the source and the broker on every error of a remapped
  request, adds the `sources.ca_file` hint for a certificate failure, and keeps
  `errors.Is`/`As` and `Timeout()` through `Unwrap`.
- **B12** met. The whole wrapped message passes through the redactor.
- **B13** met. Job keys are unchanged, and the resume tests pin it.
- **B14** met. With both settings absent, `Brokers` and `SourceRoots` are nil, and the plain-mode
  transport is as before.
- **B15** met. `docs/sources.md` covers every bullet, and `docs/passive-boundary.md` covers both the
  relay and the resolvers.

External facts: I probed the `url.Parse`, `*tls.CertificateVerificationError`, `httptest`
certificate and yaml.v3 duplicate-key facts against the pinned toolchain and modules. Each holds.
The `httptest` certificate also names `*.example.com`, which doesn't matter here. The known
limitations are gaps in the tests, not in behaviour. Plain mode's "never looked up" holds by
construction, because the dial is to an IP literal.

Changed during verification:
- `docs/passive-boundary.md`: the setup paragraph said a key test goes "to that source alone". It
  now adds that a mapped hostname's key test or update request goes to its broker instead.

# Spec: Send all of nyx's traffic through a SOCKS5 relay

## Goal

Let nyx run where its only route out is a SOCKS5 relay. When a relay is configured, every
connection nyx makes goes through it, port results come only from what the relay reports, and a
problem nyx can attribute to the relay is never reported as a port state or a negative answer.

## Behaviours

**Setting and flags**

B1. A config setting `egress.socks5` names the relay as `host:port`. The host is an IP address
(IPv6 in brackets) or `localhost`, which means `127.0.0.1` with no name lookup, and the port is
1–65535. An optional username and password are two further settings under `egress`, also set only
in the config file.
- When a relay is set, every connection nyx opens goes to the relay, and nothing else leaves the
  machine. This holds in `nyx recon`, `nyx ip`, `nyx cve`, `nyx setup`'s key tests, and the
  threat-data update (`nyx setup --update-threat-data` and the Threat data tab).
- These values are rejected as `INVALID_INPUT` by `nyx recon`, `nyx recon export`, `nyx cve` and
  `nyx ip`:
  - a hostname;
  - a scheme prefix such as `socks5://` (the hint says to drop it);
  - anything that isn't `host:port`;
  - only one of the username and password;
  - either of them empty, or longer than 255 bytes.
- `nyx setup` handles an invalid value as B3 says.

B2. `nyx recon`, `nyx ip` and `nyx cve` take `--socks5 host:port`, which overrides the config
file's relay for that run, under the same rules as B1.
- nyx sends credentials only to the relay the file names. A flag relay with a different address or
  port gets none. `localhost` counts as `127.0.0.1` in this comparison.
- No flag turns off a configured relay.
- The username and password never appear in any output, including messages, debug events,
  `--json`, setup's error for a config file that won't parse, and a key test's reason.

B3. `nyx ip` and the threat-data update read the config file only for the relay.
- `nyx ip` gains `--config`, replacing today's behaviour where it is an unknown flag. The threat-data
  update honours `--config`, but only for where it reads the relay from: the threat-data directory
  stays where it is today.
- With no config file at the default path, they run as today. They fail before sending anything
  when:
  - a file named by `--config` doesn't exist;
  - the file can't be read or parsed;
  - its relay value is invalid.
- Other invalid settings in the file, including unknown keys, don't stop them.
- `nyx setup` doesn't show or edit the relay setting. It opens a file whose relay value is invalid,
  and that value doesn't block saving.
- Setup's key tests and threat-data update use the relay as saved in the file. While the saved
  value is invalid, they send nothing and say the relay value is invalid.

**Where traffic goes**

B4. Target connections send the relay the target's IP address, never a hostname. These are port
checks with their banner read, HTTP GET/HEAD, and `nyx ip --active`'s TLS handshakes.
- Which targets, addresses and ports nyx contacts is unchanged, and so are the rules for non-public
  addresses.
- HTTP Host headers and TLS SNI still carry the hostname.
- Loopback and private addresses are reached from the relay's network.

B5. DNS lookups go to the same resolvers as today, over TCP through the relay, addressed by the
resolver's IP address.
- A relay refusal or failure for one resolver moves on to the next, as a transport error does today.
- The lookup fails, as a transient failure, only when every resolver failed. It is never recorded as
  a negative answer.
- When the relay refuses connections to every resolver, the command stops sending and says once that
  the relay refuses the resolvers, naming them and the relay. Apart from that message, it behaves as
  B9.

B6. Third-party API calls send the relay the source's hostname. Which sources nyx contacts, and the
checks on them, are unchanged.

**Outcomes of a target connection**

B7. For a target connection, the relay's reply to the connect request decides the outcome. This
machine's routes to the target play no part.

| Relay reply | Port check | HTTP and TLS |
|---|---|---|
| success | open, and its banner is still read | the request or handshake proceeds |
| `0x05` connection refused | closed | report a refused connection |
| `0x06` TTL expired, or no reply within the connect timeout | filtered (`no-answer` in `nyx ip`) | report what a direct connect timeout reports today |
| `0x03` network unreachable or `0x04` host unreachable | filtered (`no-answer` in `nyx ip`) | report what a direct host-unreachable reports today |

The connect timeout counts from when nyx sends the connect request: reaching and authenticating with
the relay doesn't use any of it.

B8. A `0x02` (not allowed by ruleset) reply to a target connection is never reported as closed,
filtered or a negative answer.
- In `nyx recon`, the job (a port check or an HTTP request) fails and is retried on the next run. Its
  message says the relay refused that address and port, and the run exits 7. This differs from
  nyx's own refusal of an HTTP request, which completes the job with nothing recorded.
- In `nyx ip --active`, the port, TLS or web entry is `not-probed`, with a transient failure saying
  the relay refused it.
- An HTTP request to a host with several addresses tries the next address after a relay refusal or
  failure, as it does after a refused connect today. It fails as this behaviour or B10 says only
  when no address connected and at least one was refused or failed by the relay.

**Relay failures**

B9. The relay is unusable when any of the following happens up to and including authentication.
This includes the relay closing the connection or not replying within the connect timeout.
- it can't be reached;
- it doesn't accept the connection;
- the SOCKS5 handshake fails;
- it demands credentials nyx wasn't given;
- it replies `0x08` to a third-party hostname.

The command then stops sending and reports the problem once, naming the relay by `host:port`. It
never turns this into a port state or a negative answer.
- `nyx recon` exits 7 and keeps the remaining work for the next run.
- `nyx ip` and `nyx cve` report the remaining inputs as transient network failures.
- The threat-data update fails as a network failure.
- A setup key test shows `could not check` with a reason naming the relay, and changes no key
  record.

When the relay rejects nyx's credentials, the same happens, except that the error is
`AUTH_FAILED` and not transient:
- `nyx recon` and the threat-data update exit with `AUTH_FAILED`'s code;
- `nyx ip` and `nyx cve` mark the remaining inputs `AUTH_FAILED`.

B10. Some failures after nyx sends the connect request fail only that connection, as a relay
failure that names the relay and the reply, never a port state or a negative answer:
- the relay closes the connection without replying;
- it replies `0x01` (general failure) or `0x07` (command not supported);
- it gives any other reply that B7, B8, B9 and B11 don't name;
- it gives any reply other than success to a DNS or third-party connection, except B9's `0x08` to a
  third-party hostname.

In `nyx recon` the job is retried on the next run. A third-party call that fails this way is a
transient network failure, as a direct failure is today. (amended by D10)

B11. When the relay replies `0x08` (address type not supported) to an IPv6 target, nyx sends no more
IPv6 target connections in that run and warns once.
- In `nyx recon`, that work stays pending for the next run, and the run exits 7.
- In `nyx ip --active`, the remaining IPv6 port, TLS and web entries are `not-probed`, with one
  failure saying the relay doesn't support IPv6.

**Other effects**

B12. While a relay is set, `nyx ip` doesn't use this machine's resolver:
- a single-label hostname input is rejected as `INVALID_INPUT`, with a hint that says a relay is set
  and doesn't suggest `--active`;
- the fallback to the machine's resolver, when public DNS finds no address, is skipped;
- a private address's PTR shows what it shows without `--active` today.

B13. While a relay is set, nyx doesn't run `gh`, because gh's own traffic can't go through the relay.
- When `keys.github` is blank, `nyx recon` warns once that the gh sign-in isn't used because a relay
  is set. The `github` procedure is then not configured, as it is today when gh has no sign-in.
- A `keys.github` key in the file is used as normal, through the relay.
- `nyx setup` doesn't check or test gh's sign-in on a blank `github` row, and says why.

B14. When a relay is set, every command that contacts the network names it by `host:port`, never with
credentials, in the same way:
- `nyx recon` names it in the run header, the summary and the `--json` envelope's `meta`;
- `nyx ip`, `nyx cve` and `nyx setup --update-threat-data` say once in their human output, unless
  `--quiet` is given, that the relay was used, and name it in their `--json` envelope's `meta`.
  (amended by D21)

B15. Completed target jobs stay completed whichever route they took. Changing the relay, or setting
or clearing it, doesn't redo them.

B16. Still true: `--passive`, and `nyx ip` without `--active`, make no target connections, so in
those runs the relay carries only DNS and third-party traffic.

B17. With `egress.socks5` unset and no `--socks5`, every command behaves as it does today, except that
`nyx ip` and the threat-data update fail on a config file that can't be found, read or parsed (B3).

B18. The user guide documents the setting, the credentials and the flag, and says:
- what the relay receives:
  - every target address and port;
  - every DNS query, in readable form: the names, including candidate names, and the addresses
    asked for PTR;
  - every source hostname, though the content of those calls stays encrypted;
  - the username and password, unencrypted;
- port results come only from the relay's reply codes. The guide lists the codes nyx relies on and
  warns about three kinds of relay:
  - one that reports success before it has connected makes every port look open;
  - one that answers `0x01` to failed connects leaves those jobs failing;
  - one that has lost its own route, or is slow to answer connect requests, makes ports look
    filtered;
- the relay must allow TCP port 53 to `1.1.1.1`, `8.8.8.8` and `9.9.9.9`;
- loopback and private addresses are on the relay's network;
- `nyx ip` and the threat-data update read the relay from the config file;
- nyx doesn't use the gh sign-in while a relay is set.

## Out of scope

- Choosing the DNS resolvers, a TCP-only DNS setting, source base URLs and a source CA file. They
  are planned separately in `docs/nyx-changes.md`.
- Other proxy kinds: SOCKS4, HTTP CONNECT, and UDP through the relay.
- A relay named by hostname. Declined: looking up the name would be traffic that doesn't go through
  the relay.
- A check before target work that the relay reports failed connects honestly. Declined: the guide
  documents what nyx relies on instead.
- Redoing target jobs when the relay changes. Declined: completed jobs stay completed whichever route
  they took.
- A flag that turns off a configured relay for one run. Declined: there is no direct route in the
  sandbox, and the file can be edited.
- Refusing loopback and private addresses behind a relay. Declined: the rules are unchanged, and the
  guide says those addresses are the relay's.
- Failing each job separately when the relay is down. Declined: the run stops once instead (B9).
- Splitting this into a series. Declined: one spec.
- Showing or editing the relay in `nyx setup`.

# Design

## External facts

- **SOCKS5 wire format (RFC 1928).** *From docs.* Greeting `05 n methods…`, where method `00` is no
  auth, `02` is username/password and `FF` means none acceptable. A request is `05 01 00 atyp addr
  port`, with atyp `01` IPv4, `03` domain (a length byte, then 1–255 bytes) and `04` IPv6. The reply
  is `05 rep 00 atyp bnd.addr bnd.port`, with rep `00` success, `01` general failure, `02` not
  allowed by ruleset, `03` network unreachable, `04` host unreachable, `05` connection refused, `06`
  TTL expired, `07` command not supported and `08` address type not supported. The fake relay pins
  these bytes in tests.
- **Username/password sub-negotiation (RFC 1929).** *From docs.* `01 ulen user plen pass`, with each
  length 1–255, answered by `01 status`, where `00` is success and anything else is failure. This
  is where B1's 255-byte limit comes from.
- **`golang.org/x/net` v0.63.0 `internal/socks`.** *Confirmed (source).* It sets one deadline from
  the ctx across the greeting, auth and CONNECT (`client.go:26-28`) and returns a non-success reply
  as `errors.New("unknown error " + reply.String())` (`client.go:116`). It can't give B7's split
  timeout or a typed reply code (D1).
- **net/http HTTP/2 selection.** *Confirmed (source, go1.27.4 `net/http/transport.go:489`).* A
  Transport with a custom `DialContext` (or `TLSClientConfig`) doesn't attempt HTTP/2 unless
  `ForceAttemptHTTP2` is set (D10).
- **miekg/dns v1.1.73 framing.** *Confirmed (source, `client.go:20`).* `isPacketConn` decides the
  framing. A `net.Conn` that isn't a `net.PacketConn` gets TCP's 2-byte length prefix, so a relay
  connection wrapped in `dns.Conn` speaks DNS over TCP (D9).
- **yaml v3 parse errors.** *From source (read during design).* Most carry only a line number. Two
  can echo file content: `cannot unmarshal !!str \`<up to 7 chars>…\`` and
  `mapping key "<key>" already defined` (D12, D15).
- **Public resolvers keep idle TCP connections open for a few seconds (RFC 7766 §6.2.3 recommends
  it).** *Assumed.* It doesn't change the design: D9 retries once on a fresh connection when a
  reused one fails, so a resolver that closes idle connections sooner only costs a reconnect.
- **viper `IsSet` is true for a key present with an empty string value and false for a missing key.**
  *Assumed.* A config test pins it. If it's wrong, D12 reads presence from the parsed map instead.
- **OpenSSH `ssh -D` replies success before its remote connect completes.** *Assumed, not used.*
  The guide warns about this kind of relay in general terms (B18) and names no product.

## Decisions

D1. **A SOCKS5 client of nyx's own** in `internal/egress/socks5.go`: RFC 1928 CONNECT and RFC 1929
username/password, CONNECT only. It doesn't use `golang.org/x/net/proxy`, because that client puts
the handshake and CONNECT under one deadline and reports reply codes only as strings (External
facts). B7's timing and the B8–B11 split need both phases timed separately and the reply as a byte.

D2. **The relay's configuration and its per-command session are separate.**
- `config.Relay` is the immutable parsed value: `Addr netip.AddrPort` (unmapped; `localhost`
  becomes `127.0.0.1`), `Username string` and `Password config.Secret`.
- `egress.NewRelay(cfg config.Relay, onDown func(error)) *Relay` is the runtime session. It holds
  the down latch (D6), the IPv6 latch (D11) and the DNS idle pool (D9).
- The CLI makes one session per command run, per setup key test and per threat-data update, and
  sets it in that run's `egress.Options.Relay`. `Deps.Egress` never carries a session, so harness
  runs don't share latches.
- `nyx ip`'s per-address `NewProbe` Egresses copy the same Options, so they share the session and
  its latches.

D3. **One dial function.** `Egress.dialTCP(ctx, dest)` in `internal/egress/dial.go`, where `dest` is
an address and port or a hostname and port. Target TCP (`tcp.go:73`), the TLS probe (`tls.go:147`),
HTTP's `dialFirst` (`http.go:477`) and the DNS exchange (`dns.go:124`) all call it. Under a relay,
so does the third-party transport (D10).
- Without a relay it does what those sites do today: `net.Dialer{Timeout: ConnectTimeout}`, then
  `DialMap`. `localRoute` moves into this direct path, so it runs in one place and never sees a
  relay error.
- With a relay it dials only the relay. `DialMap`, `LocalResolverAddr` and `udpRoute` are not used,
  so the relay receives the real target address.
- Under a relay, DNS never uses UDP (D9).

D4. **Reply codes map straight to outcomes, with no synthetic errnos.**
- `*egress.RelayError` carries the relay, the destination, the reply byte (or the phase that failed)
  and one of these sentinels: `ErrRelayUnusable`, `ErrRelayAuth` (which wraps `ErrRelayUnusable`),
  `ErrRelayRefused`, `ErrRelayNoIPv6` and `ErrRelayFailed`.
- One function, `relayOutcome`, turns a target CONNECT reply into each client's result. The
  classifiers `classifyDial`, `requestFailure` and `handshakeFailure` call it first, before any
  errno logic.

| Reply | Port check | HTTP | TLS probe |
|---|---|---|---|
| `00` | open, banner read | proceeds | proceeds |
| `05` | `Closed` | `NoService{refused}` | `NoService{refused}` |
| `06`, or no reply within the connect timeout | `Filtered` | `NoService{timeout}` | `NoService{timeout}` |
| `03`, `04` | `Filtered` | `NoService{other}` | `NoService{other}` |
| `02` | error `ErrRelayRefused` | error | error |
| `08` to an IPv6 target | error `ErrRelayNoIPv6`, and the latch is set | error | error |
| `01`, `07`, `08` to an IPv4 target, any other byte, or closed without a reply | error `ErrRelayFailed` | error | error |

- `NoService{other}` is what today's classifier gives a remote EHOSTUNREACH (B7).
- For DNS and third-party connections, any non-success reply is `ErrRelayFailed`, except `08` to a
  hostname (D10).
- `thirdParty.scrub` keeps the relay sentinels in its error chain. Today it drops every cause
  except the ctx ones.

D5. **Two timers.** The relay phase (the TCP connect to the relay, the greeting and auth) is bounded
by `ConnectTimeout`. The CONNECT request→reply phase gets a fresh `ConnectTimeout`. For an HTTP
request, `HTTPTimeout` still starts at the first dial, as today. Cancellation in either phase returns
`ctx.Err()`, never a relay error.

D6. **The down latch stops all sending.**
- The first B9 failure, or B5's "every resolver refused", sets `Relay.down` (the first error wins)
  and calls `onDown(err)` once.
- From then on every `dialTCP` and every DNS pool checkout returns that error without contacting
  anything.
- In recon, `onDown` cancels the run context with the error as its cause. That's the CLI's
  `context.WithCancelCause` at `internal/cli/recon.go:192`, which the deadline uses today. A job
  that swallows errors (`serveraddr`, `web/favicon.go`, `web/crawl.go`) therefore sees `ctx.Err()`
  before its error comes back, and isn't recorded as complete.

D7. **A per-job recorder for relay failures makes "never a negative answer" structural.**
- The runner puts a recorder in each job's ctx (`egress.WithRelayRecorder`).
- Every egress client method that returns a relay error to its caller records it there. A failure
  that `dialFirst` recovered from by connecting another address isn't recorded.
- In `runOne`, a job whose recorder holds a relay error is not completed, even if `Run` returned
  nil. `ErrRelayNoIPv6` leaves it pending (D11); any other relay error fails it with that error's
  message (B8, B10).
- No procedure needs auditing.

D8. **An HTTP request to a host with several addresses** (`dialFirst`): a relay refusal, a relay
failure or the IPv6 latch moves on to the next address. If no address connected and any relay error
occurred, the first relay error is returned. Otherwise the result is as today. `ErrRelayUnusable`
returns at once.

D9. **DNS goes through the relay, over TCP, with an idle pool per resolver** [user]. Direct DNS is
unchanged.
- A query takes an idle connection to its resolver from `Relay`'s pool, or opens a new one through
  the relay to the resolver's IP. It returns the connection after a clean answer and closes it after
  an error or timeout.
- Up to 4 idle connections are kept per resolver. One idle for more than 10 s is dropped at
  checkout. Checkout tests `Relay.down` first (D6).
- If a reused connection fails, the query retries once on a fresh connection. Only a fresh
  connection's failure counts as that resolver failing.
- Any non-success CONNECT reply moves on to the next resolver (B5, B10).
- If, in one query, every resolver's CONNECT got `02`, the down latch is set with "the SOCKS5
  relay <relay> refuses connections to the resolvers 1.1.1.1:53, 8.8.8.8:53, 9.9.9.9:53" (B5).
- Otherwise, when every resolver failed, the query returns an error, which is transient and never
  an RCode.
- Worst case per resolver attempt is 2 × `ConnectTimeout` + `DNSTimeout`. Normally a pooled
  connection skips both relay phases. `nyx ip`'s phase deadlines are unchanged, and a lookup they
  cut short is a `TIMEOUT`, as today.

D10. **Third-party calls** [user: B9 wins over B10]. Under a relay only, the shared transport gets
`DialContext` (`dialTCP` with the source hostname, sent as atyp `03`) and `ForceAttemptHTTP2: true`.
Direct dialing stays exactly as today (B17).
- `08` to a hostname sets the down latch (B9).
- Any other non-success reply is `ErrRelayFailed`, which takes the existing transient
  `NETWORK_ERROR` paths.
- B6 is tested in egress unit tests from the fake relay's CONNECT log; `rebase` is not changed.

D11. **The IPv6 latch** [user: pending, not failed].
- An `08` reply to an IPv6 target sets `Relay.noIPv6`. Every later IPv6 target dial returns
  `ErrRelayNoIPv6` without contacting the relay.
- Recon:
  - Those jobs are not recorded and are not counted as failed. They are counted as relay-pending
    (`Result.RelayPending`).
  - The runner warns once: "the SOCKS5 relay <relay> doesn't support IPv6; IPv6 target work is
    kept for the next run".
  - `partialError` gains a trigger, so a run with relay-pending jobs exits 7 with the message "the
    SOCKS5 relay <relay> doesn't support IPv6; N IPv6 jobs are kept for the next run".
- `nyx ip --active`: the entries stay `not-probed`, with one failure per address (today's rule in
  `probeRun.fail`) and one warning per call (`warnOnce`).

D12. **Settings, validation and redaction.**
- Names [user]: `egress.socks5`, `egress.socks5_username` and `egress.socks5_password`. They are
  added to `Settings`, `rawSettings`, `setDefaults` and a checker. Presence comes from viper's
  `IsSet` (External facts).
- Parsing (`config.ParseRelay`):
  - It accepts `IP:port`, `[IPv6]:port` and `localhost:port`, with a port of 1–65535.
  - An IPv4-mapped IPv6 address is unmapped. A zone is rejected.
  - A `scheme://` prefix is rejected with the hint "drop the socks5:// prefix".
  - A hostname, or anything that isn't `host:port`, is rejected.
- Credentials:
  - Only one of the two set, either empty, or either over 255 bytes is rejected. These checks
    apply even without `egress.socks5`.
  - Credentials without `egress.socks5` are otherwise accepted and ignored [user].
  - A credential problem passes `""` as its `clierr.Problem` value and never quotes the value in
    its message, because `settingChecker.bad` puts the value into the JSON error's `input`.
- Redaction [user]:
  - The password joins every redactor of a command that has a relay: recon's `keyRedactor`,
    `nyx cve`'s, `nyx ip`'s (`ip.go:150`), the threat update's (`threat.go:45`), and setup's key
    test and gh paths (`keycheck.go:130`, `setup.go:125`).
  - The username is written only to the relay socket, never into a message or event. Tests pin
    that, and it isn't redacted, because redacting a short common username would mask ordinary
    words.

D13. **`--socks5` on recon, ip and cve** is a plain flag like `--timeout`, not bound to viper. It
uses `ParseRelay`, and its problems are named `socks5`.
- The effective relay is the flag's address if one is given, and otherwise the file's.
- Credentials go with it only when the effective address equals the file's (both already
  normalised).

D14. **`config.LoadRelay(path, explicit, env)`** reads the file and parses it with viper as `Load`
does. It reads only the three `egress` keys and checks them as D12 does. Everything else, including
unknown keys and invalid values, is ignored.
- A missing default file means no relay.
- An explicit missing file, an unreadable or unparseable file, or an invalid relay value is a
  problem.
- `nyx ip` and the threat update call it before anything is sent. `nyx ip` calls it before
  `ParseInputs`, because B12 changes input parsing.

D15. **Setup.**
- `configedit`'s snapshot attaches `egress.*` problems to no row, and leaves them out of the save
  gate (`firstInvalid`) and `apply`'s reopen check.
- `fileError` also masks the two credential scalars.
- `Backend.Test` and `UpdateThreatData` call `LoadRelay` on the saved path when each test or update
  starts:
  - no file means no relay;
  - an unparseable file, or an invalid relay value, gives "could not check: the relay setting in
    <path> is invalid: <why>" (for the tab, "failed: …") and sends nothing. There's no direct
    fallback.
- A relay error during a test is `TestUnknown`, with a reason naming the relay. It already changes
  no key record.

D16. **gh.**
- Recon: `borrowGHToken` doesn't run gh when the effective relay is set. If a gh-eligible procedure
  (blank key, not skipped) exists, it passes the warning "<src>: the gh sign-in isn't used because a
  SOCKS5 relay is set; set keys.<src> to use a key" through a new `run.Config.StartWarnings`. The
  runner emits it with `Runner.warn` after `run_start`, so it is also in `meta.warnings`. `github`
  stays not configured (`ReasonNoKey`).
- Setup: `GHSignIn` doesn't run gh unless `LoadRelay` on the saved file cleanly says there's no
  relay. Otherwise it returns a new `GHState`, `GHRelay`, shown as "gh not used: a SOCKS5 relay is
  set" (or "… the relay setting is invalid").

D17. **`nyx ip` under a relay** (B12): `ipConfig` sets `Local: nil`, which `resolveLocal` already
handles. `nonPublicSources`' PTR branch also requires `Local != nil`, so a private PTR is exactly
the result without `--active`. `inputs.classify` rejects a single-label name with the hint "a SOCKS5
relay is set, so nyx ip doesn't use this machine's resolver; give a fully qualified name".

D18. **Lookup outcomes.**
- A helper in `internal/lookup/batch` maps relay errors: unusable gives a transient
  `NETWORK_ERROR`; auth gives an `AUTH_FAILED` that isn't transient.
- Later inputs carry the latched error's message, which names the relay. The full problem is
  reported once, as a warning.
- `nyx cve` stops the way `Client.stop` already does for a refused key.
- The retry hints keep the route: `retryCommand` in `ip.go:174` adds `socks5` and `config`, and
  `cve.go:116` adds `socks5`.

D19. **Threat update.** `Update`'s failure coding maps `ErrRelayAuth` to `AUTH_FAILED` and
`ErrRelayUnusable` to a transient `NETWORK_ERROR`. When both sources fail with the same relay error,
`threatOutcome`'s message is that one relay message.

D20. **The recon stop and its exit codes.** `runRecon` and `reconFailure` detect the relay cause,
as `errDeadline` is detected.
- Unusable: the summary is written and the run exits 7 (`PARTIAL`, transient), with "the SOCKS5
  relay <relay> is unusable: <why>; the remaining work is kept for the next run".
- Auth: `AUTH_FAILED` (exit 1) with no summary, as for every non-partial error.
- Jobs in flight are cancelled and not recorded, so they stay pending.

D21. **Display and meta** [user: the note is hidden by `--quiet`].
- The relay is shown as its normalised address (`127.0.0.1:1080`, `[::1]:1080`).
- Recon: `run_start` gains a `relay` field, rendered in the header line ("via SOCKS5 relay
  127.0.0.1:1080"), and the human summary gains a line for it.
- `meta.relay` is a string, or `null` without a relay, and always present in the recon, lookup
  (`lookupMeta`) and threat envelopes.
- `nyx ip`, `nyx cve` and the threat update write `note: sent through the SOCKS5 relay <relay>` to
  stderr beside the hint lines. It is hidden by `--quiet` and `--json`.

D22. **Test infrastructure.**
- `egresstest.SOCKS5` is a fake relay. It scripts a reply per destination, a delay per phase, the
  auth it requires (or that it closes or stalls), and keeps a log of every CONNECT with its atyp
  and address. It forwards successful CONNECTs to loopback fakes through its own map.
- `egresstest.DNS` gains a TCP listener on the same port.
- The harness gains `h.relay(...)`, which writes the config or flag only.
- A behavioural egress test builds an Egress with a relay pointed at the fake and exercises TCP,
  HTTP, the TLS probe, DNS, `DNSWithTimeout`, third-party and `Local`. It asserts that the relay
  saw every connection and the canaries stayed silent.
- A narrow source scan forbids `net.Dialer{`, `net.Dial(`, `DialUDP`, `tls.Dial` and miekg's
  self-dialling `Exchange`/`ExchangeContext` outside `dial.go` and `local.go`.

Critic findings dropped:
- A debug event for every non-success CONNECT reply. Egress has no event sink, the spec doesn't ask
  for one, and failed jobs already carry the reply at `--debug`.
- "`--config other.yaml` turns the relay off". The file `--config` names is the configured relay,
  so B2's wording holds.
- Changing `rebase` under a relay. B6 is tested at the egress level instead (D10).

## Files

- `internal/egress`:
  - new: `socks5.go` (the client), `dial.go` (`dialTCP`), `relay.go` (`Relay`, its latches, the DNS
    pool, `RelayError` and the sentinels, `WithRelayRecorder`);
  - edits: `egress.go` (`Options.Relay`, the third-party transport), `tcp.go`, `tls.go`, `http.go`
    (`dialFirst`, the classifiers), `dns.go`, `thirdparty.go` (`scrub`), `local.go`;
  - `egresstest/socks5.go` (new) and `egresstest/dns.go` (the TCP listener).
- `internal/config`: `config.go` (the `Egress` section, `ParseRelay`, `LoadRelay`, the checker),
  `secret.go` if redactor values need a helper.
- `internal/cli`:
  - `recon.go`: the flag, the effective relay, the session and `onDown`, `borrowGHToken`,
    `reconFailure`;
  - `partial.go`: the relay-pending trigger;
  - `ip.go`: `--config`, `--socks5`, `LoadRelay` before `ParseInputs`, `Local: nil`, retry hint;
  - `cve.go`: `--socks5`, retry hint;
  - `threat.go`: `LoadRelay`, outcome;
  - `setup.go` and `setup_info.go`: `Test`, `GHSignIn`, the threat tab;
  - `lookup.go`: `lookupMeta.relay`, the note line;
  - `cli.go`: plumbing, redactors.
- `internal/recon/run`:
  - `runner.go` and `procedurerun.go`: the recorder per job ctx, the relay-pending count,
    `StartWarnings`, the IPv6 warning;
  - `result.go`: `RelayPending`.
- `internal/recon/report`: the `run_start` relay field, a summary line, `Meta.Relay`.
- `internal/lookup`:
  - `batch`: the relay error mapping;
  - `iplookup`: `inputs.go`, `lookup.go`, `sources.go` (PTR branch), `active.go`;
  - `cve`: the client stop on relay errors.
- `internal/setup`: `backend.go` (`GHRelay`), `tabs.go` (text), `configedit/store.go` (snapshot,
  `fileError`).
- `internal/setup/keycheck`: no change beyond receiving Options with a relay.
- `internal/threatdata/update.go`: failure coding.
- Docs:
  - `docs/configuration.md`: settings, credentials, `LoadRelay` rules for ip and the threat update;
  - `docs/passive-boundary.md`: what the relay receives, and loopback/private addresses;
  - the command pages for `--socks5` and `nyx ip --config`;
  - a relay section covering reply codes, the three warned relay kinds, TCP 53 to the three
    resolvers, and gh (B18);
  - `docs/output.md` / JSON pages: `meta.relay`.

## Tests

Mutation-check marks (`/spec-develop`): **B1** (nothing but the relay is dialled), **B2**
(credentials only to the file's relay; never in output), **B4** (IP, never hostname, to the relay),
**B5/B8/B9/B10** (a relay problem never becomes a port state or a negative answer, including through
the D7 recorder), **B15** (no redo).

The external dependency for every behaviour is the relay (the fake). DNS resolvers and sources are
loopback fakes behind it.

- **B1.**
  - Config tests for each rejected value. The scheme-prefix hint. Zones. IPv4-mapped IPv6.
    `localhost`. Port bounds.
  - Credentials: one only, empty, 256 bytes, set without a relay (accepted).
  - `recon`, `recon export`, `cve` and `ip` each exit 2 on an invalid file value.
  - The D22 behavioural test across every client, and the D22 source scan.
  - Harness tests: a relay recon run (active, authorised) and the canaries record no hit; likewise
    `nyx ip --active`, `nyx cve`, a key test and the threat update. Each asserts the fake relay
    saw its connections.
- **B2.**
  - The flag overrides the file.
  - Credentials:
    - sent when the flag address equals the file's (`localhost` vs `127.0.0.1`);
    - not sent for another port or address;
    - a flag relay that demands auth gives B9's unusable outcome.
  - Non-leak: a recon run with debug on and the relay rejecting auth, under `--json` and human
    output, plus an `INVALID_INPUT` for an empty password. Neither the username nor the password
    appears on stdout, on stderr, in events or in `input`.
  - Setup's parse error for a file containing a password. A key test reason from an auth failure.
- **B3.**
  - `nyx ip --config` with a missing file, an unreadable file, an unparseable file and an invalid
    relay: exit 2, and the fake relay and canaries see nothing.
  - A file with unknown keys and bad unrelated values: `ip` and the threat update still run.
  - No default file: unchanged.
  - The threat update with `--config`: reads the relay; the threat-data directory is unchanged.
  - Setup opens and saves a file with an invalid relay.
  - Key test and tab update with an invalid saved relay: "could not check", nothing sent.
  - The saved file becomes unparseable mid-session: could not check.
- **B4.** The fake relay's log shows atyp 01/04 with the target IP for port checks, HTTP and TLS.
  The HTTP Host header and SNI carry the hostname (the loopback fake records them). A private
  in-scope netblock address is sent to the relay. The `nonPublic` refusals are unchanged.
- **B5.**
  - A per-resolver refusal, failure or timeout moves on.
  - All three fail: a transient error, and no NXDOMAIN record is stored.
  - All three get `02`: one message naming the resolvers and the relay, the run stops, exit 7, and
    the next run resumes.
  - Pool: reuse after a clean answer; close after a timeout; retry once when a reused connection
    has been closed by the resolver; drop at 10 s idle; checkout after down sends nothing. These
    are kept apart from the reply-code matrix.
- **B6.** The CONNECT log shows atyp 03 with the source hostname. A source refused by scope is
  still refused before any dial.
- **B7.**
  - The reply-code matrix (D4) for the port check, HTTP and TLS.
  - Slow auth (just under `ConnectTimeout`) followed by a fast CONNECT gives open, not filtered. A
    CONNECT reply later than `ConnectTimeout` gives filtered.
  - `udpRoute` stubbed to EHOSTUNREACH with a relay `04` still gives filtered.
- **B8.**
  - Recon `02`: the job fails, its `--debug` message names the relay, address and port, it is
    retried next run, and the run exits 7.
  - `nyx ip` `02`: `not-probed` with a transient failure.
  - HTTP multi-address: `02`, then success gives a response; `02`, then closed fails as B8.
  - A swallowing procedure (`serveraddr`, `favicon`) under a relay error isn't completed (D7).
- **B9.** Each unusable trigger: can't reach, closes, stalls, bad version, no acceptable method,
  demands auth not given, `08` to a hostname.
  - Recon: exit 7, one message, the summary written, pending work done on the next run with a
    working relay, and the jobs in flight not recorded.
  - Auth rejected: recon exits 1 `AUTH_FAILED` with no summary; `ip` and `cve` mark the remaining
    inputs `AUTH_FAILED`; the threat update exits with `AUTH_FAILED`.
  - `ip` and `cve`: remaining inputs transient `NETWORK_ERROR`, one warning.
  - Key test: could not check, record unchanged.
  - An interrupt (signal) during the relay handshake is `INTERRUPTED`, not unusable, and no
    credential appears.
- **B10.** `01`, `07`, an unknown byte and close-after-CONNECT each fail only that connection. The
  recon job is retried. A third-party call gives a transient `NETWORK_ERROR`. One item failing in a
  batch (`nyx cve` with one ID's call failing at the relay): the rest return and exit 7.
- **B11.**
  - Recon: IPv6 `08`. Later IPv6 jobs send nothing, one warning, the jobs are relay-pending (not in
    `failed_jobs`), and exit 7 with the IPv6 message. The next run with an IPv6-capable relay
    completes them. IPv4 work is unaffected.
  - `nyx ip --active`: IPv6 entries are `not-probed` with one failure each.
- **B12.** A single-label input gives exit 2 with the relay hint (no `--active` mention). No local
  fallback (the fake local resolver isn't asked). A private address's PTR equals the result without
  `--active`.
- **B13.**
  - Recon with a blank `keys.github` and a relay: gh is not run (the fake gh records no call), one
    warning, and `github` is not configured.
  - A key in the file is used through the relay.
  - Setup: the blank github row shows the relay text and gh is not run.
- **B14.**
  - Recon: the header, summary line and `meta.relay`.
  - `ip`, `cve` and the threat update: the note once on stderr; none under `--quiet` or `--json`;
    `meta.relay`.
  - `meta.relay` is `null` without a relay.
  - No credential in any of them.
- **B15.** Complete jobs without a relay, then re-run with a relay (and change it): no target job
  is redone (job keys unchanged).
- **B16.** `--passive` with a relay: the log has only DNS and third-party CONNECTs. Likewise
  `nyx ip` without `--active`.
- **B17.** The existing suite passes unchanged without a relay. `ip` and the threat update fail on
  an explicit missing or unparseable file. The third-party transport has no `DialContext` without a
  relay.
- **B18.** Doc tests (`docsSection`) for each listed point: the reply codes, the three relay kinds,
  TCP 53 to the three resolvers, loopback/private addresses, ip/threat reading the file, and gh.

Re-run order: B9 and B11 each pin "first run stops, second run completes the rest" with job counts.

## Conventions

- CLAUDE.md hard invariants: only `internal/egress` does network I/O (`dial.go`, `socks5.go` and
  `egresstest/socks5.go` stay inside it), and the passive boundary.
- Stable interface: `meta.relay` is an added key (compatible). No existing key changes. Error codes
  and exit codes are unchanged.
- Australian English in messages and docs. `--socks5` has no US variant to alias.
- `config.Secret` for the password. No setting from the environment.
- Tests: `t.Parallel()`, the harness, and `h.setenv` only.
- Commit prefixes `feat:` and `docs:`.

# Follow-ups

- None needing a person. A platform relay must allow TCP 53 to the three resolvers (documented under
  B18).

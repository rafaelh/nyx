# Spec: Configurable DNS resolvers and TCP-only DNS

## Goal

Let nyx run where the only DNS it can reach is one particular resolver over TCP, such as a sandbox
whose egress resolver is reachable only through the SOCKS5 relay or through a private TCP endpoint.
In such an environment a recon run gets its lookups answered, and nyx itself sends nothing over UDP
and no DNS to any other resolver (the `gh` program nyx runs is outside this, see B12). With the new
settings absent, nyx behaves exactly as today.

## Behaviours

B1. `dns.resolvers` lists one or more resolvers. When set, every query nyx sends through its own
    resolver (recon procedures, `nyx ip`'s lookups, the Team Cymru lookups) goes to these instead of
    `1.1.1.1`, `8.8.8.8` and `9.9.9.9`. As today, each query starts at the next resolver in turn and
    fails over through the rest; the list order carries no priority.

B2. `dns.tcp_only: true` sends every DNS query nyx makes over TCP and never over UDP: to the
    configured or default resolvers, to `dns.local_resolver`, and for third-party hostnames (B3).
    With `dns.tcp_only` true and no `dns.local_resolver`, `nyx ip --active` treats its three
    machine-local lookups as it does under the relay: a single-label name is rejected as invalid
    input, a name the resolvers don't find is not retried, and a non-public address's PTR shows what
    it shows without `--active`. The hint for the single-label name says that `dns.tcp_only` is set
    without `dns.local_resolver`. With `dns.tcp_only` false or absent, nyx sends UDP first and TCP
    after a truncated answer, as today.

B3. Without the relay, when `dns.resolvers` is set or `dns.tcp_only` is true, the hostname of every
    third-party request nyx makes, in every command, is resolved through nyx's resolver (the
    configured or default resolvers, honouring `dns.tcp_only`) rather than the system resolver.
    Examples are the NVD, Spamhaus, ipapi.is, key-test hosts, recon source APIs, cloud-storage hosts
    and RDAP referrals. Otherwise these hostnames use the system resolver, as today.
    - A hostname with several addresses is tried one address at a time until one connects, its
      IPv4 addresses first and then its IPv6 ones. (amended by D6)
    - A failed lookup is the same transient failure as an unreachable source.
    - These lookups count against the DNS rate: `rate.dns` where the command reads it, otherwise
      the built-in rate.
    - Third-party addresses get no new guard.
    - DNS to the configured resolvers is the only contact added.

    Under the relay, the relay resolves these hostnames, as today.

B4. `dns.local_resolver` names the resolver `nyx ip` uses for its machine-local lookups instead of
    this machine's own resolver. Those lookups are single-label hostnames, the `--active` retry of a
    name public DNS didn't find, and PTR lookups for private addresses. They still honour this
    machine's hosts file and search domains. Other name sources this machine's resolver consults
    (such as `.local` multicast names or per-domain resolvers) are not used. Under the relay these
    lookups stay refused, as today.

B5. A resolver address (in `dns.resolvers` or `dns.local_resolver`) is written as one of:
    - an IP
    - `localhost`, taken as `127.0.0.1` as for the relay
    - `IP:port` or `[IPv6]:port`, the port lying in 1–65535

    The port defaults to 53.
    - Loopback and private addresses are accepted.
    - An IPv4-mapped IPv6 address is taken as IPv4.
    - A single address is accepted where `dns.resolvers` expects a list.
    - An absent or empty `dns.resolvers` or `dns.local_resolver` means the default.

    The following are rejected with `INVALID_INPUT` naming the key:
    - a hostname, or an empty list entry
    - one string holding several addresses
    - a bad or out-of-range port
    - an IPv6 zone
    - an unspecified (`0.0.0.0`, `::`) or multicast address
    - a duplicate entry (`10.0.0.2` and `10.0.0.2:53`)
    - a list for `dns.local_resolver`
    - a `dns.tcp_only` value that isn't a boolean

B6. An invalid `dns.*` setting stops `nyx recon`, `nyx recon export` and `nyx cve`, like any invalid
    setting. `nyx ip` and `nyx setup --update-threat-data` stop before sending anything when a `dns.*`
    setting is invalid or a key under `dns` is unknown, as they do for an invalid relay; other
    invalid settings still don't stop them. In `nyx setup`, a file with an invalid `dns.*` value or
    an unknown key under `dns` opens. While the saved file is in that state, a key test and the
    Threat data tab's update send nothing and say that the DNS setting is invalid.

B7. Under the relay, DNS goes through it to the configured resolvers, and `dns.tcp_only` has no
    effect, since the relay already sends DNS only over TCP. The docs' list of what the relay must
    allow names whichever resolvers are configured.

B8. No command-line flag sets these settings. `nyx setup` neither shows nor edits them. It opens a
    file that has them, valid or not, and keeps them unchanged when it saves.

B9. With the settings absent, empty or false, every command sends exactly the DNS and third-party
    traffic it sends today, and its output is unchanged. Help and the user guide change as B10 says.
    (amended by D14)

B10. The user guide, help and output say where lookups now go:
    - `docs/configuration.md` documents the three settings.
    - Wherever the user guide or help says lookups go to the public resolvers, it says they go to the
      configured resolvers (the public ones by default).
    - Help and the guide say that `nyx ip`, the threat-data update and key tests read the relay and
      the `dns.*` settings from the config file.
    - The guide says `nyx ip`'s local lookups go to `dns.local_resolver` when it is set.
    - Wherever `nyx ip`'s output says an address came from public DNS, it says it came from the
      configured resolvers when `dns.resolvers` is set, and from public DNS otherwise. (amended by
      D9)
    - Where `nyx ip`'s messages name this machine's resolver, they name `dns.local_resolver` and its
      address when it is set. (amended by D5)

B11. Changing a `dns.*` setting does not repeat completed lookups; only pending and failed jobs use
    the new resolvers.

B12. `dns.*` does not apply to `gh`. nyx's use of the gh sign-in is unchanged by these settings, and
    gh's own traffic follows this machine's configuration.

B13. When `dns.resolvers` is set and every configured resolver answers REFUSED or gives no answer,
    the lookup is a transient failure, as a lookup that no resolver answers is today:
    - In `nyx recon`, a job that fails on it is retried on a later run, and the run exits 7. A
      best-effort lookup (an NS host's or a mail host's addresses, a DKIM selector) carries on
      without the answer, as it does today when no resolver answers. (amended by D8)
    - In `nyx ip`, the input fails as it does today when no resolver answers.

    A SERVFAIL answer is handled as today. With the default resolvers, a REFUSED answer is handled as
    today. Under the relay, a relay that refuses connections to every configured resolver stops the
    run as unusable, as today.

B14. Under `nyx ip --active`:
    - An address that only `dns.resolvers` gave is treated as an answer from the public resolvers,
      so it is not contacted if it is non-public.
    - An answer from `dns.local_resolver` is treated as one from this machine's resolver.
    - A non-public address's PTR is never asked through `dns.resolvers`, only through
      `dns.local_resolver`. When the two name the same server, that server receives those PTR
      queries, and the guide says so. (amended by D13)

    Recon's refusal to dial a non-public address that a target name resolves to is unchanged,
    whichever resolver gave it.

## Out of scope

- Refusing a configured resolver that is in scope, or that is an excluded host or address: DNS
  lookups to target-owned systems are already allowed.
- Naming the resolvers in use in the summary, the `--json` meta or the console log of a successful
  run. Errors that already name the resolvers name the configured ones.
- Sending local lookups through the relay when `dns.local_resolver` is set: under the relay they stay
  refused.
- Deferring `dns.tcp_only`, `dns.local_resolver` and B3 to a later spec: the no-relay deployment is
  real.
- Making a refusal from the default resolvers a transient failure: that would change today's
  defaults.
- Querying the configured resolvers primary-first: rotation, as today, was chosen.
- Sending `nyx ip`'s local lookups over TCP straight to this machine's configured nameservers, or
  leaving them on the system resolver as an exception to `dns.tcp_only`: they are refused instead.
- Racing IPv6 against IPv4 (Happy Eyeballs) for a third-party hostname nyx resolves itself: one
  address at a time, IPv4 first, was chosen (D6).
- Making best-effort recon lookups fail their job on this failure: they carry on (D8).
- Wording recon's refusal of a non-public address ("… from public DNS") by the setting: no user
  sees it, and the addresses may come from an earlier run's resolvers (D9).
- Warning about, or refusing, a `dns.local_resolver` that is also in `dns.resolvers` (D13).

# Design

## External facts

- **Go's resolver frames DNS by the connection its `Dial` returns.** *Confirmed (source, go1.27.4
  `net/dnsclient_unix.go:176-197`).* `Resolver.exchange` dials `"udp"` then `"tcp"` (only `"tcp"`
  under resolv.conf's `use-vc`). A conn that is not a `net.PacketConn` gets the 2-byte TCP length
  prefix, so a `Dial` that always returns a TCP conn makes every query TCP (D5).
- **`net.Resolver{PreferGo: true}` reads the hosts file and resolv.conf.** *Confirmed (source,
  `net/conf.go:241-251`, `:395-470`; `net/dnsconfig_unix.go`, built for every non-Windows target).*
  With `PreferGo`, cgo is never used, the order is files then DNS, and resolv.conf's `search` and
  `ndots` apply. `.local` mDNS and other nsswitch sources need cgo, so they are not used (B4). With
  no resolv.conf, Go uses its default nameservers; a custom `Dial` ignores the server it is given.
- **macOS resolv.conf holds the primary service's search domains.** *Assumed.* B4's "search
  domains" on macOS is only as good as `/etc/resolv.conf`; per-domain resolvers in
  `/etc/resolver/` are not read, which B4 already says.
- **viper turns a string into a list.** *From source.* `GetStringSlice` uses cast's
  `strings.Fields` (cast `caste.go`), and `Unmarshal` into a `[]string` splits on `,`
  (`viper@v1.21.0/viper.go:981`, `stringToWeakSliceHookFunc`). Either would silently accept one
  string holding several addresses, so `dns.resolvers` is read with `v.Get` (D1).
- **YAML flow syntax.** *From docs (YAML 1.2).* An unquoted `[::1]` is a flow sequence holding
  `::1`, and an unquoted `[::1]:53` does not parse. IPv6 resolvers must be quoted (D15).
- **miekg/dns v1.1.73 over a `net.Conn`.** *Confirmed (source, relay spec).* A `dns.Conn` around
  a non-PacketConn uses TCP framing, which the relay's pool already relies on (D4).
- **REFUSED is RCODE 5, SERVFAIL 2 (RFC 1035 §4.1.1).** *From docs.*
- **Public resolvers keep idle TCP connections open for a few seconds (RFC 7766 §6.2.3).**
  *Assumed.* A sandbox forwarder that closes them sooner costs one reconnect (D4).

## Decisions

D1. **Settings and parsing** in a new `internal/config/dns.go`.
- `config.DNS{Resolvers []netip.AddrPort; TCPOnly bool; Local netip.AddrPort}` is `Settings.DNS`.
  The zero value is the default.
- `ParseResolver(s) (netip.AddrPort, why, hint)` follows `ParseRelay`, but the port is optional
  (default 53). It accepts an IP, `localhost` (127.0.0.1, with or without a port), `IP:port` and
  `[IPv6]:port`. The address is unmapped. A zone, an unspecified or multicast address, a hostname,
  a scheme, a bad or out-of-range port, and a bare `[IPv6]` (hint: drop the brackets or add a
  port) are rejected.
- `rawSettings.DNS` is typed `any`, and `setDefaults` sets nothing under `dns`. So
  `UnmarshalExact` never reports a `dns` child, and its checker reads `v.Get`:
  - `dns` that is not a mapping is a problem named `dns`;
  - each unknown child is a problem named `dns.<key>` ("unknown setting");
  - `dns.resolvers`: a string is one entry, and a list's entries must each be a non-empty
    string; anything else is rejected. A string with a space or comma in it is "several
    addresses in one string", with the hint to make it a list;
  - duplicates are found after normalising (`10.0.0.2` and `10.0.0.2:53`; `localhost` and
    `127.0.0.1`);
  - `dns.local_resolver`: a list is rejected with the hint "give one address; quote an IPv6
    address" (D15);
  - `dns.tcp_only`: the existing toggle rule (`strconv.ParseBool` of the string form, as
    `permutations.enabled`). YAML `true` reads as "true" and `1` as "1"; a list or mapping is
    rejected. An empty value is false.
- An empty `dns.resolvers` (`""` or `[]`) or `dns.local_resolver` is the default.
- Problems name their key and may quote the value (no secrets here).

D2. **Loading.** `config.LoadNetwork(path, explicit, env) (Network{Relay Relay; DNS DNS}, error)`
reads the file once and checks the relay's three keys and everything under `dns` with the same
code as `Load`. Every other key, unknown or invalid, is ignored. `LoadRelay` stays and is used only
to decide whether to run gh (B12).
- Users: `nyx ip` (through `lookupRelayConfig`, which becomes `lookupNetworkConfig`, before
  `ParseInputs`), the CLI threat update, setup's key tests (both paths, D10) and the Threat data
  tab.
- `nyx recon`, `nyx recon export` and `nyx cve` get the checks through `config.Load` (B6).

D3. **Egress options.**
- New fields: `ConfiguredResolvers bool` (set only from config: the B13 rule, the B3 trigger and
  D9's wording) and `DNSTCPOnly bool`.
- `ResolverAddrs` (the harness points it at the fake) is replaced by the configured list when
  `dns.resolvers` is set. `LocalResolverAddr` (a test hook today) is set from
  `dns.local_resolver`.
- One helper, `Options.WithDNS(config.DNS)`, is called wherever a command builds its Options:
  - recon (`recon.go:192`, beside `WithSettings`);
  - cve (`nvdHTTP`), which also sets `RateDNS` from its loaded settings. cve sends no DNS today,
    so this changes nothing without `dns.*`;
  - ip (`ipEgressOptions`);
  - key tests: `testKey` takes `config.Network` instead of `config.Relay`;
  - the threat update (`threatKeeper.update`).
- ip, the threat update and key tests keep the built-in DNS rate (B3: they don't read
  `rate.dns`).

D4. **Direct TCP-only DNS reuses the relay's idle-connection pool.**
- The pool in `relay.go` (`idle`, `checkout`, `checkin`, the 10 s idle limit, 4 per resolver)
  moves into a small `dnsPool` type. `Relay` holds one, and so does an `Egress` built with
  `DNSTCPOnly` and no relay.
- `ask` without a relay and with `DNSTCPOnly` behaves like `askViaRelay`: take an idle
  connection, or dial the resolver directly over TCP (`net.Dialer`, `ConnectTimeout`); retry once
  on a fresh connection when a reused one is closed or reset, but not after a timeout (relay
  D25). Without `DNSTCPOnly`, `ask` is unchanged (B2, B9).
- `Egress.Close()` drops the direct pool. Setup's key tests and the Threat tab call it where they
  close the relay session today.
- Why: at the default `rate.dns` (50/s), a connection per query would open about 50 TCP
  connections a second to one sandbox forwarder.

D5. **Local lookups.**
- `localNet`'s `Dial` dials `LocalResolverAddr` over TCP whatever network it is asked for when
  `DNSTCPOnly` is set (External facts), and as today otherwise.
- The CLI alone decides whether `nyx ip` has a local resolver. It sets `Local: nil` when a relay
  is set, or when `dns.tcp_only` is true and `dns.local_resolver` is not set, judged from the
  config, not from Options. Egress gets no new guard: `Local()` has one caller (`ip.go:215`).
- `ParseInputsViaRelay` becomes `ParseInputs(raw, active, noLocal string)`, where `noLocal` is the
  hint for a single-label name, or `""` when there is a local resolver. A single-label name is then
  rejected whether or not `--active` is given, as under the relay. The tcp_only hint: "dns.tcp_only
  is set without dns.local_resolver, so nyx ip doesn't use this machine's resolver; give a fully
  qualified name". The relay keeps its hint and wins when both apply.
- `notFound` drops ", or add --active to also ask this machine's resolver" only under tcp_only
  without a local resolver. Under the relay it is unchanged (B9). See Follow-ups.
- With `dns.local_resolver` set, the messages that name this machine's resolver name it instead:
  "dns.local_resolver (<addr>)" in `inputs.go:112`, `lookup.go:143` and the `ErrLocalTimeout`
  text. The resolver's name reaches iplookup through its config, and egress's timeout error
  through an Options field. Without it, the wording is unchanged.

D6. **Third-party hostnames through nyx's resolver** (B3).
- In `egress.New`, when there is no relay and either `ConfiguredResolvers` or `DNSTCPOnly` is set,
  the shared third-party transport gets `DialContext = e.dialSourceResolved` and
  `ForceAttemptHTTP2 = true`. A custom `DialContext` turns HTTP/2 off unless forced; the relay sets
  the same flag. Otherwise the transport is untouched (B9).
- `dialSourceResolved(ctx, network, hostport)`:
  - an IP-literal host is dialled directly;
  - otherwise A and AAAA are asked in parallel through a `resolver` on the same Egress: the DNS
    rate, the rotation, TCP-only and the B13 rule;
  - a non-success RCode (SERVFAIL, or REFUSED under the default resolvers) is an error naming the
    RCode;
  - addresses: IPv4 first, then IPv6, each family in answer order [user]. Each is dialled in turn
    with `net.Dialer{Timeout: ConnectTimeout}` until one connects; the last dial error is
    returned;
  - it fails only when neither family gave an address. A real error beats not-found (as
    `resolvePublic`, `iplookup/lookup.go:186-198`). Not-found (NXDOMAIN or no address) is a
    `*net.DNSError` with `IsNotFound`, naming the host.
- Every failure takes the existing transient `NETWORK_ERROR` path through `thirdParty.scrub`
  (B3).
- No `nonPublic` check and no `DialMap` (B3: no new guard).

D7. **The B13 rule in `resolver.Query`.**
- With `ConfiguredResolvers`, a REFUSED answer counts as a failed attempt (a new counter,
  `dnsRefused`, kept apart from the relay's `refused` count of `0x02` replies) instead of being
  kept as `last`.
- The order after the loop:
  1. a kept SERVFAIL (`last`) is returned as today;
  2. the relay check (every resolver's CONNECT got `0x02` → down latch) as today;
  3. a relay fault beats `lastErr` as today;
  4. otherwise, when any attempt was REFUSED, the error is "dns query <name> <type>: every
     resolver refused or gave no answer (<resolvers>)", wrapping `lastErr` when there was one.
     Without a REFUSED it is today's error.
- With the default resolvers, nothing changes.
- Recon procedures that return the error (all but the best-effort sites) fail the job, which is
  retried and makes the run exit 7. `nyx ip`'s `resolverFailure` makes it a transient
  `NETWORK_ERROR`.

D8. **Best-effort lookups carry on** [user]. `serveraddr.Observations` (the dnsroot NS hosts' and
email's mail hosts' addresses) and email's DKIM selectors are unchanged, and the relay's per-job
recorder is not extended. The guide says that a resolver that always refuses a name makes every
recon run exit 7 until the name is answered or the job is no longer wanted.

D9. **"From public DNS" follows the setting, in `nyx ip` only** [user]. `iplookup/active.go:77`'s
`not_contacted` value is "non-public address from the configured resolvers" when `dns.resolvers` is
set, and unchanged otherwise. It gets the flag through the iplookup config. Recon's refusal
(`egress/http.go:403`) is unchanged: only tests read it, and its addresses may come from an earlier
run's resolvers.

D10. **Setup.**
- Because `dns` problems are named `dns` or `dns.<key>`, `configedit`'s snapshot treats them as
  non-fatal (it fails only on `config` or `""`, `store.go:148-150`) and attaches them to no row.
  So the file opens, the save gate and `apply`'s reopen check ignore them, and `Doc` keeps the
  keys unchanged on save (B8). No `configedit` code changes. Tests pin each step.
- `Backend.Test` and the github test inside `GHSignIn` both call `LoadNetwork` on the saved path
  before sending:
  - an invalid DNS setting gives `TestUnknown` with "the DNS setting in <path> is invalid: …" and
    sends nothing;
  - otherwise the network settings go into `testKey`.
  - `GHSignIn` still decides whether to run gh with `LoadRelay` alone, so an invalid `dns.*`
    doesn't change the gh row (B12), only its test.
- `UpdateThreatData` uses `LoadNetwork`, with the same DNS wording after "failed: ".
- Wording rule: when every problem is a `dns` one, the DNS wording; otherwise today's relay
  wording.

D11. **Under the relay** no path changes. `askViaRelay` already asks `ResolverAddrs`, so the
configured list goes through the relay, and the "refuses connections to the resolvers" message
already names them. `DNSTCPOnly` is ignored (the relay is already TCP) and the direct pool is not
built. Local lookups are refused first. The third-party transport keeps the relay's `dialSource`
(B7).

D12. **B11 needs no code.** Job keys hold no resolver. A test pins that a re-run with changed
`dns.*` redoes no completed job.

D13. **PTR overlap is documented, not checked** [user]. The guide (passive-boundary.md, `nyx ip`'s
local lookups) says that when `dns.local_resolver` is also in `dns.resolvers`, that server receives
the PTR queries for private addresses.

D14. **Help and docs** [user: B9 amended].
- Help: `procedures_topic.go:36` and `:67`, `config.go:374` (`--rate-dns`: "across the configured
  resolvers (the public ones by default)"), `setup.go:41-45` and `:65` (the update reads the relay
  and the `dns` settings), and `ip.go:44` (the `--config` usage). Goldens are regenerated with
  `-update-plain`.
- Guide:
  - `configuration.md`: the three settings, the address forms with quoted IPv6, what
    `nyx ip`/the update/key tests read, the D8 consequence, and what setup does with them.
  - `passive-boundary.md`: every "public resolvers" sentence; `nyx ip`'s local lookups and
    `dns.local_resolver` with D13; and in "What the relay must allow", TCP 53 to the configured
    resolvers (1.1.1.1, 8.8.8.8 and 9.9.9.9 by default). `TestRelayDocs_ResolversThroughTheRelay`
    still needs all three addresses in one unit.
  - `sources.md`, `candidates.md`, `abusive-networks.md` and `commands.md`, per the sentences
    listed in the Files section.
- `CLAUDE.md`: the key-test and passive-boundary invariants mention DNS to the configured
  resolvers.

D15. **IPv6 in YAML.** The guide shows IPv6 resolvers quoted only. An unquoted `[::1]` under
`dns.resolvers` is a valid one-entry list and accepted. Under `dns.local_resolver` it is "a list",
whose hint says to quote an IPv6 address. An unquoted `[::1]:53` is a YAML parse error for the
whole file, as any other.

Critic findings dropped:
- None outright. The recon half of the wording was put back to the user, who dropped it (D9).
  Dropping the guard egress had for "tcp_only without a local resolver" (D5) and keeping the
  relay's `notFound` hint (D5) were the critic's own suggestions, both taken.

## Files

- `internal/config`: new `dns.go` (`DNS`, `ParseResolver`, the checker, `Network`,
  `LoadNetwork`); `config.go` (`Settings.DNS`, `rawSettings.DNS`, `check`, the `--rate-dns`
  usage); `relay.go` (`LoadRelay` beside `LoadNetwork`, sharing the file read).
- `internal/egress`:
  - `egress.go`: the Options fields, `WithDNS`, the transport, `Close`;
  - `dns.go`: the B13 rule and the direct TCP-only `ask`;
  - `relay.go`: the pool extracted into `dnsPool`, perhaps in a new `dnspool.go`;
  - `local.go`: TCP `Dial`, the named timeout error;
  - new `sourcedial.go`: `dialSourceResolved`;
  - `egresstest/dns.go`: a UDP query count beside `TCPConns`.
- `internal/cli`:
  - `recon.go`, `cve.go` (`nvdHTTP`, `RateDNS`), `ip.go` (`lookupNetworkConfig`, `Local: nil`
    rule, `ParseInputs` reason);
  - `relay_lookup.go` (`lookupNetworkConfig`, the problem wording);
  - `threat.go`, `setup.go` (`Test`, `GHSignIn`'s test), `setup_info.go` (`testKey`, the Threat
    tab);
  - `procedures_topic.go`, help goldens;
  - `harness_test.go`: a TCP listener on the canary resolver's port, and helpers for `dns.*`.
- `internal/lookup/iplookup`: `inputs.go` (the `noLocal` hint), `lookup.go` (`notFound`, the local
  name), `active.go` (D9), its config struct.
- Docs: `configuration.md`, `passive-boundary.md`, `sources.md` (`:94`, `:171`, `:233`, `:280`),
  `candidates.md` (`:4`), `abusive-networks.md` (`:76`, `:138-143`), `commands.md` (`:37`).
  `CLAUDE.md`.

## Tests

Mutation-check marks (`/spec-develop`): **B2** (no UDP under tcp_only), **B3** (a third-party
hostname never reaches the system resolver once a setting is on), **B6** (invalid `dns.*` sends
nothing in ip, the update and key tests), **B9** (nothing changes without the settings), **B14**
(a non-public address from `dns.resolvers` is not contacted, and no PTR of it goes there).

External dependencies: the configured resolver (the fake `egresstest.DNS`, UDP and TCP), the
default resolvers (the canary, now UDP and TCP), source hosts (loopback fakes reached by a
hostname base URL such as `nvd.test` that only the fake DNS answers, so a system-resolver lookup
fails the test), and the relay (the fake SOCKS5).

- **B1.**
  - Egress: two configured resolvers are asked in rotation and fail over; the default list is not
    asked.
  - Harness: recon (`--passive`), `nyx ip` (with Cymru TXT) and a run with `dns.resolvers` set to
    the fake: the fake answers and the canary sees nothing.
- **B2.**
  - Egress: under `DNSTCPOnly`, the fake's UDP count stays 0 for configured and default
    resolvers. The local resolver's fake sees TCP only. A truncated UDP answer without
    `DNSTCPOnly` still falls back to TCP.
  - Pool: reuse after a clean answer, retry once after a reset, no retry after a timeout, drop at
    10 s idle, `Close`.
  - Harness: `nyx ip --active` with tcp_only and no `local_resolver`:
    - a single-label name exits 2 with the tcp_only hint (with and without `--active`);
    - a public NXDOMAIN isn't retried, and the local fake isn't asked;
    - a private address's PTR equals the result without `--active`.
  - The relay hint wins when both apply.
- **B3.**
  - Egress:
    - the resolving transport asks the fake for the source host and connects;
    - IPv4 is tried before IPv6, and a refused first address moves on;
    - NXDOMAIN, SERVFAIL, every resolver refused, and a timeout each give a transient error;
    - the queries wait on the DNS limiter;
    - an IP-literal host does no lookup;
    - HTTP/2 is negotiated with a TLS fake;
    - without the settings, the transport has no `DialContext`;
    - under a relay, the transport is the relay's.
  - Harness, with a hostname source: `nyx cve`, the threat update, a key test, the gh key test and
    a recon source procedure each resolve the source through the fake. A failed lookup gives each
    command's transient network failure (cve: `NETWORK_ERROR`, exit 7 with one ID failing and the
    rest returned; the update: a network failure).
- **B4.** An egress test with a hosts-file name can't be done portably, so it is a unit test of
  the Go resolver config: `localNet` returns a `PreferGo` resolver whose `Dial` goes to the
  configured address. Harness: `nyx ip --active` single-label, NXDOMAIN retry and private PTR go
  to the `local_resolver` fake. Under the relay they stay refused.
- **B5.** Config table tests for every accepted and rejected form in B5 and D1/D15, including
  `"10.0.0.2 10.0.0.3"`, `"10.0.0.2,10.0.0.3"`, unquoted `[::1]` in both keys, `[]`, `""`,
  `localhost:5353`, `::ffff:10.0.0.2`, `fe80::1%eth0`, `0.0.0.0`, `224.0.0.1`, port `0` and
  `65536`, and `tcp_only: yes` and `tcp_only: [true]`. Each problem names its key.
- **B6.**
  - `nyx recon`, `recon export` and `cve` exit 2 on an invalid value and on an unknown `dns`
    child.
  - `nyx ip` and `setup --update-threat-data` exit 2 with nothing sent (the fakes and the canaries
    are silent) for the same, and still run with an unrelated invalid setting.
  - Setup opens such a file, saves an edit with the `dns` block byte-for-byte unchanged, and its
    key test, gh key test and Threat tab update send nothing and say the DNS setting is invalid.
  - The saved file going invalid mid-session takes effect at the next test.
- **B7.** Relay plus `dns.resolvers`: the fake relay's CONNECT log names only the configured
  resolvers. tcp_only changes nothing (no direct dial, no pool). Every configured resolver `0x02`
  gives the relay-unusable stop naming them.
- **B8.** No `--dns*` flag exists (the root help golden). Setup shows no `dns` row.
- **B9.** The existing suite passes unchanged. With `dns.tcp_only: false` and empty
  `dns.resolvers` and `local_resolver`, a recon run's resolver traffic and output equal those of a
  run without the block (canary counts, summary).
- **B10.** Doc tests (`docsSection`) for each bullet. `not_contacted` wording with and without
  `dns.resolvers`. The `local_resolver` naming in the three messages.
- **B11.** Complete a recon run with one resolver fake, change `dns.resolvers` to a second fake,
  re-run: the second sees no query for completed jobs. A job failed on the first run is retried
  against the second.
- **B12.** Setup with invalid `dns.*`: gh still runs for the row, and only the test is refused.
  Recon with `dns.*` set: gh is run as before (the fake gh records the call).
- **B13.**
  - Egress: configured resolvers all REFUSED gives an error. One REFUSED and one SERVFAIL gives
    SERVFAIL. One REFUSED and one answer gives the answer. Default resolvers all REFUSED give
    SERVFAIL as today. Relay plus configured resolvers with a mix of `0x02` and REFUSED keeps the
    relay outcome.
  - Recon: a `resolve` job fails, is retried next run and exits 7, and no `unresolved` record is
    stored. A refused mail host's address lookup leaves the email job complete.
  - `nyx ip`: the input fails with `NETWORK_ERROR`, transient.
- **B14.** `nyx ip --active` with `dns.resolvers` answering a name with `10.0.0.5`: not contacted,
  with the configured wording. The same from `local_resolver`: contacted. A private input address:
  the `dns.resolvers` fake gets no PTR query. Recon's non-public refusal is unchanged.

Re-run order: B11 and B13 each pin "first run fails or completes, second run does the rest" with
job counts.

## Conventions

- CLAUDE.md hard invariants: only `internal/egress` does network I/O (`dialSourceResolved`, the
  pool and the local `Dial` stay inside it); the passive boundary (resolvers are DNS only, and DNS
  to target-owned systems is already allowed); key tests and the threat update contact their
  sources and, now, the configured resolvers only.
- No setting from the environment, and no flag for these settings (B8).
- Stable interfaces: no exit code, error code or JSON key changes. The `not_contacted` value
  changes only when `dns.resolvers` is set.
- Australian English in messages and docs.
- Tests: `t.Parallel()`, the harness, `h.set` for `dns.*`.
- Commit prefixes `feat:` and `docs:`.

# Follow-ups

- Under the relay, `nyx ip`'s not-found hint still suggests `--active`, which can't help there. A
  fix changes relay output, so it was left out (D5).
- Manual: in a sandbox, `rate.dns` may need lowering for a small forwarder; the guide's
  configuration page suggests checking it.

# Spec: Evidence references on exported findings

## Goal

The platform can validate each current finding that `nyx recon export` emits by matching it to
entries in the logs of its own egress services (relay, resolver and source broker). Every current
exported finding either names the requests its evidence came from, each with enough time and
network identity to find its log entry, or is marked as lacking them. When the user enables it,
the target can also find in its own logs each HTTP request that an exported reference names, by
the ID the reference shows.

## Behaviours

- B1. Each current `finding` line in `nyx recon export` carries references to the requests behind
  its evidence. A request is any request nyx made through its egress: a connection to the target
  (HTTP, TLS or TCP port check), a DNS query that nyx sends to a resolver, or a request to a
  third-party source. A lookup made through this machine's own resolver is not one, and is not
  referenced. (amended by D1)
- B2. Each reference identifies the request as the platform's services would log it:
  - the destination as nyx asked for it. For the target, this is the address and port, plus the
    URL for HTTP or the server name sent for a TLS handshake. For a third party, it is the
    hostname, port and URL. For DNS, it is the resolver's address, port and transport (UDP or
    TCP), and the name and record type queried;
  - the route: direct, through the relay, or through the source broker. Through the broker, it
    also gives the URL the broker received;
  - the local address and port that nyx's connection came from (its connection to the relay or
    broker when the route goes through one);
  - when the connection was opened and when the request was sent, in UTC to at least the
    millisecond;
  - for a request that failed or got no reply, its outcome (refused, timed out, no answer). A
    field that has no value for a request is left out, such as the connection-open time of a UDP
    query or of a refused connection.

  In a URL, these are replaced by `****`: nyx's configured keys; the value of any query parameter
  whose name, ignoring case, is on a fixed list of names for keys, tokens, signatures, passwords
  and sessions that docs/output.md gives; and any password in its user information. (amended by D3)
- B3. A piece of evidence is one stored observation from one source. A finding references every
  request in the attempt that produced each piece of the evidence it was derived from. This holds
  even when a later attempt failed or is still running. An attempt's requests include:
  - each redirect hop it follows;
  - each page;
  - each query in a chain;
  - requests it retried or that failed;
  - the DNS queries nyx made to reach the attempt's other requests.

  Evidence reported by two sources references the requests of both. A request behind several
  pieces of evidence is listed once. References are ordered by the time each request was sent,
  then by destination, and the order is the same for the same stored state.
- B4. Every current finding has at least one reference, including in `--passive` runs, when it is
  exported from an engagement whose evidence was all gathered by a version of nyx that records
  references.
- B5. A current finding is exported with an explicit marker that it has no references when its
  evidence has no recorded request because it was gathered by a version of nyx that did not record
  them. A finding where some evidence has references and some does not lists the ones it has and
  is marked as partly unreferenced.

  A finding gains references once the procedures behind its evidence perform that work again,
  either in a plain re-run that refreshes them or with `--redo` naming them. Work that a run keeps
  rather than repeats, as described in the refresh rules, keeps its marker. Evidence from a
  procedure nyx no longer has stays unreferenced while it is current.
- B6. A finding that is no longer current carries no references and no marker.
- B7. References never contain API keys, tokens, relay credentials or other secrets, whether or
  not the key is still configured at export time. The engagement's stored state does not keep them
  either. Target-supplied text in a reference, such as a URL path, is sanitised like other
  target-supplied text in the export.
- B8. When `http.request_id_header` names a header, every HTTP request that `nyx recon` makes to
  the target carries that header with a value no other request shares, and the reference to that
  request records the value. When it is unset, which is the default, no extra header is sent.
  Requests to third parties, DNS queries, TCP port checks and TLS-only handshakes never carry it.

  A name is refused before any request is made, in the same way as other invalid settings, when it
  is not a valid HTTP field name or when it matches any of these, ignoring case:
  - a header nyx itself sets on target requests;
  - Host, Connection, Content-Length, Transfer-Encoding, TE, Upgrade, Cookie or Authorization;
  - a `Proxy-*` header.
- B9. Existing export fields keep their names, types and order. References and the marker are
  additions to `finding` lines only, and lines of other kinds are unchanged.
- B10. docs/passive-boundary.md describes the request-ID header alongside the User-Agent it
  already documents. docs/output.md describes the references and the marker.

## Out of scope

- References on export kinds other than `finding`, and in the CSV outputs, `nyx recon query`, the
  viewer and the report.
- Backfilling references for evidence gathered by a version of nyx that did not record them,
  without performing its work again.
- Keeping requests from attempts superseded by a later attempt that produced the evidence.
- Sending the request ID on third-party, DNS, TCP or TLS-only requests.

# Design

## External facts

- `golang.org/x/net/http/httpguts.ValidHeaderFieldName(string) bool` checks an RFC 9110 token
  (field name). *Confirmed* from the module source, `x/net@v0.63.0/http/httpguts/httplex.go:196`,
  read 2026-12-10. `golang.org/x/net` v0.63.0 is already a direct dependency (`go.mod:15`).
- Go 1.27's `net/http/httptrace.ClientTrace` has `GotConn(GotConnInfo{Conn, Reused, WasIdle})` and
  `WroteRequest`. The HTTP/2 transport calls both, and its `GotConnInfo.Conn` is the `*tls.Conn`.
  *Confirmed* from the Go source (`net/http/httptrace/trace.go:90,293`,
  `net/http/internal/http2/transport.go:423,1351-1366,3201-3215`, go1.27.4, read 2026-12-10).
- `(*tls.Conn).NetConn()` returns the underlying conn. *Confirmed*: `crypto/tls/conn.go:163`.
- The HTTP transport may give a connection one request dialled to a different request, because the
  dial context is `WithoutCancel(req ctx)`. *From docs/source*: read in `net/http/transport.go`
  by the explorer, and it shapes D11.
- miekg/dns v1.1.74 writes a query through the `net.Conn` embedded in `dns.Conn`. It frames the
  message as TCP unless the conn implements `net.PacketConn` (`isPacketConn`, `client.go:20-30`,
  `Write` `client.go:359-372`). *Confirmed* from the module source, read 2026-12-10. A wrapped UDP
  conn must therefore keep `net.PacketConn`. D11 avoids wrapping it.
- Go's transport may retry an idempotent request on a stale pooled connection. *Assumed*. Each
  `GotConn`/`WroteRequest` pair is then recorded as its own request, and D10 covers that.
- The platform's relay, resolver and broker log the local address and port, the destination and a
  millisecond timestamp per connection or request. *Assumed*: the spec's goal implies it, and the
  reference shape in D15 carries all three.

## Decisions

**D1 (user) Lookups through this machine's resolver are not referenced.** Without `dns.resolvers`,
`dns.tcp_only` or a relay, third-party hostnames are resolved by Go's dialer through the system
resolver (`egress.go:300-314`), and nyx cannot see those queries. Only queries nyx sends itself
(`resolver.Query`, the DNS procedures and `dialSourceResolved`) are referenced. Under a relay, the
relay resolves a source hostname (SOCKS atyp 03), so nyx makes no query and records none. In
docs/output.md, say that setting `dns.resolvers` makes nyx's third-party lookups referenced.
B1 is amended.

**D2 (user) The state database becomes version 2.** `store.Open` migrates a v1 database in one
transaction, keyed on `user_version`, after `checkIDs` at `store.go:366`:
- `ALTER TABLE observations ADD COLUMN attempt INTEGER` (NULL means no recorded attempt);
- `ALTER TABLE observations ADD COLUMN evidence TEXT` (NULL except on analysis observations that
  carry evidence);
- `CREATE TABLE attempts(id INTEGER PRIMARY KEY, requests TEXT NOT NULL)`;
- `CREATE INDEX observations_attempt ON observations(attempt)`.

It then sets `user_version=2`. A new database is created at version 2 directly. An older nyx then
refuses the engagement, which stops it from upserting observations and leaving stale attempts.
`OpenReadOnly` still accepts version 1 (see D23).

**D3 (user) Secrets in recorded URLs are masked by name.** At record time, egress replaces with
`****` the value of each query parameter whose name, ignoring case, is on a fixed list, and any
userinfo password. The list: `key`, `apikey`, `api_key`, `api-key`, `token`, `access_token`,
`refresh_token`, `id_token`, `auth`, `authorization`, `password`, `passwd`, `pwd`, `secret`,
`client_secret`, `sig`, `signature`, `session`, `sessionid`, `session_id`, `sid`, `jsessionid`,
`phpsessid`, `x-amz-signature`, `x-amz-credential`, `x-amz-security-token`, `x-goog-signature`,
`x-goog-credential`. `/spec-develop` may add names, and docs/output.md lists the final set. It applies to every
recorded URL: target, source and broker URLs alike. The configured-key `Redactor` still runs over
the request when it is stored (D18). B2 is amended.

**D4 (judgement) A finding's evidence is the records that establish it.** It is not every record
the rule touched: scope, visibility and inventory lookups used only to filter or label a finding
(hostnames listed on an address, `vis.Shown`, `SaaSServed`, `ProviderServed`) are not evidence.
Reading every record touched would cite every resolution behind `Inv.Addrs()` and grow without
bound. `findings.Finding` gains `Evidence []kinds.Ref{Kind, Key}`, filled at each emit site
(`newFinding` and `evidenceSet.add`). Per generator:

| Generator | Evidence records |
|---|---|
| sensitivePaths | the `sensitive_hit` record(s) folded into the finding |
| webPosture | the `web_posture` record |
| certificates | the `web_service` record whose TLS attrs it reads |
| storage (exposure) | the `storage` record |
| email | the root's `email_posture` record |
| ports | the `open_port` and/or `reported_port` record(s) for the address and port |
| eolSoftware | the record whose technology, `Server` or banner gave the product and version (`web_service`, `web_posture`, `open_port` or `reported_port`) |
| originExposure | the `origin_check` record, the `historical_address` record and the `web_service` probe record it compares |
| takeovers | dns: the `unresolved` record and the `resolution` records of the CNAME chain; http: the `takeover_http` record; missing storage: the `storage`/`storage_account` record; dangling alias: the `resolution` records of the chain and the `unresolved` record |
| abusiveNetworks | the `ip` record for the address if one exists, otherwise the `resolution` records that gave it; for an ASN match, also the record that gave the ASN (`netblock_owner` or `ip_owner`) |

Refs are rebuilt from the values the rule already holds, since joined kinds derive their key from
attrs (`kinds.Keyed.Key`, `internal/recon/kinds/kinds.go:132`). Inventory only has to expose the
chain path it already walks (`chainEntries`, `internal/recon/inventory/inventory.go:231`) and the
hostnames behind an address. `/spec-develop` may adjust a row where the code shows a different
record carries the deciding attribute, and must keep this table's intent: the records whose
attributes the finding states.

**D5 (judgement) Evidence refs are persisted when the finding is derived.** They are not
recomputed at export, because export's settings, date and embedded datasets can differ from the
run's. `store.Obs` gains `Evidence []Ref`, written to `observations.evidence` as JSON (sorted and
deduplicated). The `Put` comparison blob (`putState`, `earlierStands`, `store.go:753-757`)
includes it, so an unchanged finding is not rewritten and a changed evidence list is. It is not
in `attrs`, so changes, CSV and the viewer are unaffected. `Runner.derive`'s skip signature is in
memory (`derive.go:114-117`), so the first derive of each run writes evidence for findings migrated
from v1.

**D6 (clear) An attempt is one `Run` of a job that ends in `Complete` or `CompleteKeeping`.**
`Store.Complete`/`CompleteKeeping` take the attempt's recorded requests (called at
`procedurerun.go:239,242`). When the op writes at least one observation, the writer inserts an
`attempts` row in the same transaction and sets `attempt` on the observations it writes. A job
that writes no observations, such as the rdap covered-address path (`rdap.go:343-345`), and a
failed job store no attempt.

**D7 (judgement) Which attempt an observation keeps.**
- The upsert (`store.go:135-137`) also updates when
  `attempt IS NOT excluded.attempt OR evidence IS NOT excluded.evidence`. A same-day re-run with
  unchanged attrs therefore takes the new attempt, as B5's "gains references" needs.
- An observation that stands (provisional, `earlierStands`) keeps its earlier attempt.
- An observation kept by `CompleteKeeping` (`dropUnmade` with `keep`) also keeps its earlier
  attempt.
- Analysis and guard `Put`s write `attempt` NULL.

**D8 (judgement) Orphaned attempts are swept, not tracked.** `FinishRun` and the `FinishRedo` and
`Retire` sweeps run
`DELETE FROM attempts WHERE NOT EXISTS (SELECT 1 FROM observations WHERE attempt=attempts.id)`.
An orphan can't be reached from export, which only goes from observation to attempt, so an orphan
left between sweeps is harmless.

**D9 (codebase) The request log is carried on the job context.** It follows `WithRelayRecorder` /
`noteRelay` (`internal/egress/relay.go:329-361`): mutex-guarded, because jobs start goroutines
(`dns/permutations.go:158`, `risk/email.go:256-270`). `runOne` attaches it
(`procedurerun.go:187`). `/spec-develop` may extend `RelayRecorder` rather than add a second
context value. Only recon attaches one, so `nyx ip`, `nyx cve`, key checks and the threat-data
update record nothing.

**D10 (judgement) Each attempt on the wire is its own request.** These are each recorded as a
request:
- every address `dialFirst` tries (`http.go:523-554`);
- every resolver tried in `Query`'s rotation (`dns.go:103-147`);
- the UDP-to-TCP fallback for a truncated answer (`dns.go:186`);
- `askPooled`'s retry on a fresh connection (`dns.go:236-248`);
- the parallel A and AAAA lookups in `lookupSource` (`sourcedial.go:84`);
- each address `dialSourceResolved` tries;
- each redirect hop and page (callers already make one `Get` per hop);
- commoncrawl's retries (`subdomains.go:415-445`);
- github's waits and retries;
- each transport-level retry (`GotConn`/`WroteRequest` pair).

A refusal inside nyx sends nothing and records nothing: the policy, an exclusion, the relay latch,
the relay's IPv6 latch and limiter cancellation.

**D11 (judgement) How each path gets its connection facts.**
- nyx-owned paths record directly, with no wrapper:
  - target HTTP: `dialFirst` has the conn, which is a new transport per request (`http.go:482`);
    `WroteRequest` from `httptrace` gives `sent_at`;
  - port checks: `dialAndRead` (`tcp.go:90`);
  - UDP DNS: `exchange` (`dns.go:195-205`), with `sent_at` stamped just before
    `ExchangeWithConnContext`;
  - pooled TCP DNS: `dnsPool` and `Relay.pool` entries keep the open time and local address.
- Under a relay, the local address is the relay socket's (`socksOpen`, `socks5.go:131`).
- Only the shared third-party transport, whose pool nyx doesn't own, gets a wrapping conn:
  - it holds the open time, the local address and the DNS queries made to open it, recorded into
    a connection-scoped log rather than the dialling job's, because the transport can give the
    conn to another job's request;
  - each request adds those facts from `GotConn` (through `NetConn()` for a `*tls.Conn`) and
    stamps `sent_at` on `WroteRequest`;
  - the nil `DialContext` (stdlib default) becomes an equivalent `net.Dialer` wrapper, with
    `ForceAttemptHTTP2` set so HTTP/2 stays on (`egress.go:311-314`);
  - update the test that asserts a nil dialer (`relay_test.go:223`) to assert the same behaviour.

**D12 (codebase) Target HTTP references carry no DNS queries.** Target requests dial addresses
recorded earlier (`Policy.vetted` → `Scope.DialAddrs`, `http.go:613-614`, `scope.go:403`), so the
attempt makes no lookup to reach them.

**D13 (judgement) Shared per-run fetches are not copied into other attempts.** The commoncrawl
`collinfo.json` fetch, the RDAP bootstrap and the per-ASN `IPOwner` cache belong to the attempt
whose context made them. B3 covers the requests in the producing attempt, and copying them would
change `ipsource`, which `nyx ip` shares.

**D14 (judgement) Request identity and order.** Each recorded request gets a random internal ID,
which is stored but not exported. A pooled connection's DNS queries can appear in several attempts,
so export lists a request once by that ID. References sort by `sent_at`, then destination
(`type`, address or host, port, URL or name), then the reference's canonical JSON, so the same
stored state always gives the same order.

**D15 (judgement) The export shape.** It is appended after the existing `exportLine` fields
(`export.go:108-119`, pinned by `TestExport_FieldOrder`):
- `references` is an array, present on every current `finding` line and absent elsewhere and on
  non-current findings;
- `unreferenced` is `"all"` or `"some"`, omitted otherwise.

Reference object fields, each omitted when it has no value:

| Field | Meaning |
|---|---|
| `type` | `http` (target HTTP or HTTPS), `tcp` (port check), `dns`, `source` (third party) |
| `address`, `port` | target address and port, or DNS resolver address and port |
| `host`, `port` | source hostname and port as nyx asked for it |
| `url` | the requested URL (`http`, `source`) |
| `server_name` | TLS server name of an HTTPS target request, absent when the host is an IP literal |
| `transport`, `name`, `record_type` | DNS: `udp`/`tcp`, the queried name and type |
| `route` | `direct`, `relay`, `broker`, or `relay-broker` (an https broker reached through the relay, documented as such) |
| `broker_url` | the URL the broker received |
| `local` | `ip:port` of nyx's socket (to the relay or broker when routed through one) |
| `opened_at`, `sent_at` | UTC, RFC 3339 with three-digit milliseconds and `Z` |
| `outcome` | see D16; omitted on success |
| `request_id` | the request-ID header value (B8) |

**D16 (judgement) Outcomes and `sent_at`.** `sent_at` is when the request left nyx:
- the write, for HTTP, source and DNS requests;
- the connect start, for a port check or a connect that failed before anything was written.

So every request has `sent_at`. `opened_at` is when the TCP connection was established, and is
absent for UDP and for a failed connect. A DNS reply of any rcode is a reply, with no outcome.

| `outcome` | When |
|---|---|
| `refused` | the destination refused the connection, or the relay replied `0x05` |
| `timeout` | the connect timed out, or the relay replied `0x06` or gave no reply in the connect timeout |
| `unreachable` | host or network unreachable, or relay `0x03`/`0x04` |
| `no-answer` | sent, but no reply before the deadline, or the connection closed without one (including an unanswered UDP query) |
| `failed` | any other failure after nyx sent something: TLS handshake failure, reset, relay `0x01`/`0x02`/`0x07`/`0x08`, a malformed reply |

**D17 (judgement) Times.** Times come from `egress.Options.Now` (the injected clock,
`egress.go:128`, `cli/recon.go:182-183`). They are stored at full precision as RFC 3339 nano UTC
and exported truncated to milliseconds.

**D18 (judgement) Where secrets are removed.**
- Egress records a source URL as it was sent. It builds the URL with the same
  `q.Set(param, value); q.Encode()` that `attachKey` uses (`thirdparty.go:346-349`), but with
  `****`, so parameter order and presence match the source's or broker's log. Then it applies
  D3's name list.
- The store passes each attempt's requests through its `Redactor` before writing, as it does for
  attrs (`store.go:705-716`).
- Export runs `cleanText` over every reference string (`internal/cli/clean.go:16`).
- Relay credentials never enter a reference: the route says `relay` and `local` is nyx's own
  socket.

**D19 (judgement) The marker.** For each current finding, export reads its stored evidence and
each evidence record's current procedure observations (analysis observations are skipped):
- a NULL finding `evidence` (derived by an older nyx) makes the finding `unreferenced: "all"`;
- an observation with NULL `attempt` is an unreferenced piece;
- requests from the other observations' attempts are merged by ID and sorted (D14);
- if the merged list is empty for any reason (an evidence record no longer observed during an
  interrupted run, an attempt that made no request, or a capture bug), the marker is `"all"`;
- otherwise it is `"some"` when any piece was unreferenced, and absent when none was.

B4's per-generator tests keep the defensive `"all"` from hiding a capture bug.

**D20 (codebase) The setting.** Add an `http.request_id_header` row in the settings table
(`internal/config/settings.go:53-56`) and a field on `config.HTTP` (`config.go:40-47`):
- a `textKind` whose `check` refuses a name that `httpguts.ValidHeaderFieldName` rejects, or that
  matches, ignoring case, `User-Agent`, `Accept`, `Accept-Language`, `Host`, `Connection`,
  `Content-Length`, `Transfer-Encoding`, `TE`, `Upgrade`, `Cookie`, `Authorization` or `Proxy-*`;
- refusal goes through `config.Load` problems, which give `INVALID_INPUT` and exit 2 before
  egress is built (`cli/recon.go:108-137`);
- the flag is `--request-id-header`;
- it is wired into egress options for recon only (not through `WithHTTP`, which `nyx cve` uses),
  and the header is added in the target fetch beside the User-Agent (`http.go:478`).

**D21 (judgement) The ID value is 128 random bits from `crypto/rand`, as 32 hex digits.** It is
generated per request on the wire (each address tried and each redirect hop), and the generator
is injectable through `egress.Options` for tests.

**D22 (clear) The setting is not part of any job key.** It changes the requests but not a job's
results, and `http.user_agent` isn't in job keys either.

**D23 (clear) Export reads version 1 and 2.** Inside the `View` transaction, export reads
`user_version` (on a WAL database `View` doesn't retry, `store.go:292-301`). A v1 database has no
attempts or evidence, so every current finding is `unreferenced: "all"` with `references: []`.
The new `Reader` methods return the finding evidence and the attempts' requests in that snapshot.

## Files

- `internal/egress`: new request-log file (types, context recorder, URL masking, ID generator);
  `http.go`, `thirdparty.go`, `egress.go` (wrapped source dialer, `ForceAttemptHTTP2`,
  `Options` for header name, ID generator), `dns.go`, `dnspool.go`, `tcp.go`, `sourcedial.go`,
  `dial.go`, `socks5.go`/`relay.go` (relay socket local address, relay pool entries).
- `internal/recon/run`: `procedurerun.go` (attach recorder, pass requests to `Complete`),
  `derive.go` (evidence onto `store.Obs`).
- `internal/recon/analysis/findings/*` (`Evidence` on `Finding`, every emit site),
  `internal/recon/inventory` (chain path and address sources), `internal/recon/origin` and
  `internal/recon/analysis/attribution` where refs must come back with values.
- `internal/recon/store`: `store.go` (v2 schema, migration, `Obs.Evidence`, attempt write, upsert,
  `putState` blob, `Reader` methods), `refresh.go` (orphan sweep).
- `internal/cli/export.go` (new fields, marker), `internal/cli/clean.go` if needed.
- `internal/config`: `settings.go`, `config.go`, new request-ID header check with its test.
- `internal/cli/recon.go` (wire the setting), help goldens (`internal/cli/testdata/plain/help-recon.txt`
  and any other golden that lists recon flags).
- `docs/output.md` (references, marker, fields, outcomes, masked parameter list, dns.resolvers
  note), `docs/passive-boundary.md` (request-ID header beside the User-Agent paragraph).

## Tests

Integration tests go in `internal/cli/integration` with `clitest.New(t)` and loopback fakes. A
clock that advances per call replaces the fixed one where ordering is asserted.

- **T1 Active export end to end.** Pins B1, B2, B3, B4 and B9. Run against a target fake that
  redirects once, an open and a closed port, a fake resolver, and a source fake. Export
  `--kind finding --current`. Assert:
  - every current finding has non-empty `references` and no `unreferenced`;
  - the redirect hop, the DNS queries and the closed port's `refused` outcome are present;
  - each type has its B2 fields and the absent fields are left out (no `opened_at` on UDP);
  - times have millisecond precision with `Z`;
  - order is by `sent_at` then destination;
  - existing fields keep their order (extend `TestExport_FieldOrder`), and non-finding lines are
    byte-identical to an export without the feature's fields.
- **T2 Passive run.** Pins B4. Every current finding has at least one reference, and no target
  request appears.
- **T3 Per-generator evidence.** Pins B4 and B3 in unit tests in
  `internal/recon/analysis/findings`. For each of the ten generators, a fixture finding has
  `Evidence` naming exactly D4's records, and never an empty slice.
- **T4 Routes.** Pins B2. Through the `egresstest` relay, references show `route: relay` and
  `local` equal to the relay socket's local address. Through a broker fake, they show
  `route: broker`, `broker_url` and the broker socket as `local`. With
  `dns.resolvers` set, a source request lists its A/AAAA queries.
- **T5 Secrets.** Pins B7 and B2 masking, and gets a mutation check.
  - Shodan through a broker fake: `url` and `broker_url` carry `key=****` in the parameter order
    sent.
  - A crawled target URL with `?token=abc&x=1` is recorded as `token=****&x=1`.
  - After the key is removed from the config, the export still has no key.
  - The raw `state.db`, `-wal` and `-shm` bytes don't contain the key.
  - A target path with control characters comes out sanitised.
- **T6 Old engagements and refresh.** Pins B5, and gets a mutation check on migration data
  preservation. Build a v1 database (store opened at v1 schema via a test helper or fixture):
  - export marks every current finding `"all"` with `references: []`;
  - after `store.Open` migrates it, existing observations, jobs and records are unchanged and
    `user_version` is 2;
  - a `--resume` run that does no work leaves the marker;
  - a plain re-run on the same day (fixed clock) refreshes the procedures and the findings gain
    references (this pins D7's upsert);
  - an engagement where only one procedure is redone (`--redo <one>`) yields `"some"`;
  - an observation from a procedure no longer registered stays an unreferenced piece.
- **T7 Later attempt failed or running.** Pins B3, and covers one item failing in a batch and an
  external-dependency error. Re-run with the target fake now failing one job (refused or 5xx)
  while the others succeed:
  - the failed job's findings keep their first attempt's references;
  - the others take their new ones;
  - the failed request's outcome is not in any reference.
  - Also export during a run (between ops) and assert the committed references are listed.
- **T8 Non-current finding.** Pins B6. A finding that goes non-current has neither field.
- **T9 Request-ID header.** Pins B8, and gets a mutation check on scoping.
  - Config table test: valid names are accepted; invalid tokens and each deny-listed name in mixed
    case (including `proxy-foo`) are refused; a test asserts that every header `targetHTTP` sets
    is refused, so the list can't drift.
  - Integration: with the setting, refused names give `INVALID_INPUT`/exit 2 and the fakes see no
    request.
  - With the setting, every target request (each hop and each address tried) carries a distinct
    value, and the reference records it.
  - Source, DNS and port-check fakes never see the header.
  - Unset: no target request has it.
- **T10 Determinism and re-run.** Pins B3 ordering. Exporting twice gives identical bytes. After a
  second identical run, export has the same shape, with only new times and the latest attempt's
  requests.
- **T11 Store unit tests.** Pin D6 to D8 and cover the interrupt case.
  - An attempt row is written only with observations.
  - An unchanged observation takes the new attempt.
  - Provisional-stands and `CompleteKeeping`-kept observations keep the old attempt.
  - The orphan sweep deletes only unreferenced attempts.
  - A Put's evidence change rewrites and an unchanged one doesn't.
  - `fault.Point("in-job-tx")` leaves neither the attempt nor the observations: the attempt and
    its observations roll back together.
- **T12 Egress unit tests per path.** Pin B2 and B3 details. For each path:
  - target HTTP (direct and relay), port check, UDP DNS with a truncation fallback to TCP, pooled
    TCP DNS reuse, and a source over a pooled and reused HTTP/2 connection (whose open time and
    local address are the connection's);
  - outcomes `refused`, `timeout`, `no-answer`, `unreachable` and `failed` from fakes;
  - a policy refusal records nothing;
  - a recorder-less context records nothing and panics nowhere.
- **Docs (B10)** are checked by review in `/spec-verify`. No test.

Interrupts don't need a separate secret test: no secret is ever stored (T5's raw-bytes scan
covers state after an interrupted run too, if run with `fault.Point("after-commit")`).

Mutation checks in `/spec-develop`: T5 (B7 secrets), T6's migration preservation (data loss) and
T9's header scoping (B8).

## Conventions

- [CLAUDE.md](../../CLAUDE.md):
  - network I/O through `internal/egress`, keeping target contact separate from third-party
    requests;
  - settings through `internal/config`, with refusal via `cli.Execute`;
  - preserve export field names and types;
  - SQLite transactions and write ordering stay in the concrete `store`;
  - give consumers the smallest interface;
  - command tests in `internal/cli/integration` with `clitest.New(t)`;
  - Australian English in docs and messages;
  - conventional commits.
- [docs/passive-boundary.md](../passive-boundary.md) for the User-Agent paragraph the header joins.
- [docs/output.md](../output.md#exporting-an-engagement) for the export's stability promises.
- [docs/architecture.md](../architecture.md) for the store, run and egress layering.

# Follow-ups

None.

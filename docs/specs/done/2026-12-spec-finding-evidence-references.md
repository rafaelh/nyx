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

# Implementation

## Develop

Base commit: 1046176a81f14ac1bdcc24fcee75882e441b33e4

Five test writers and five workers (egress; setting, wiring and docs; store; finding evidence;
run and export) built it against shared type stubs. Signatures the design left open:
- `egress.RequestRecord` is the design's "request" (`egress.Request` was already taken), read
  through the existing recorder as `(*RelayRecorder).Requests()`.
- `store.Ref{Kind, Key}`, with `kinds.Ref` an alias; `Store.Complete`/`CompleteKeeping` take the
  requests as a trailing variadic.
- Export reads `Reader.Evidence(kind)` and `Reader.References(refs)`, plus `egress.maskURL`.

Deviations from the design:
- Masked values are a literal `****`, inserted after `q.Encode()` (which would give
  `%2A%2A%2A%2A`); parameter order and presence still match what was sent.
- Export does not read `user_version`: `Reader.Evidence` checks for the `evidence` column in the
  same snapshot and returns nil on a version 1 database, giving every current finding `"all"`.
- An observation is a procedure's, for the marker, when it has an attempt, its producer has any
  `jobs` row, or its producer has an attempt-bearing observation; analyses match none of these.
- Every address a target fetch tries records its own `request_id`. Only the one that connects
  sends it; a refused address's value is never sent. `server_name` is recorded once the
  handshake starts, so a failed handshake keeps it.
- Plain third-party mode installs a recording `net.Dialer` with `ForceAttemptHTTP2`. Three more
  existing tests asserted a nil dialer and now assert the new transport:
  `TestPlainModeDialsLocalhostBrokersWithoutALookup`, `TestThirdPartyTransportWithoutDNSSettingsIsUnchanged`,
  `TestNoSourcesSettingsLeaveTheTransportAsToday`.
- Findings: a storage exposure also names the `storage_object` records that decide "public"; an
  origin exposure found through a sibling names that sibling's `web_service`; a link-only
  missing bucket names the `storage` record alone, as D4's table and its test say.
- The setting's value is capped at 100 characters, like the other text settings.
- `TestReconBroker_OutputIsTheSameAsADirectRun` leaves the `attempts` table and the
  `observations.attempt` column out of its brokered-vs-direct comparison (with the user's consent).
- Closed-port fixtures (`egresstest.ClosedAddr`, used by `closedAddr`, `reconBrokerClosedPort`,
  `setupBrokerClosedAddr`, `tdClosedURL`) hold the port with a bound, non-listening socket on
  Linux, as iplookup's helper already did. Under full-suite load, a freed port was reused or
  self-connected, so "refused" became a connection or `no-answer`.

Behaviours and the tests that pin them:
- B1: `TestReferences_ActiveExport`, `TestReferences_SourceLookupsThroughConfiguredResolvers`, `TestRequestLogLocalResolverIsNotRecorded`.
- B2: `TestReferences_ActiveExport`, `TestReferences_RelayRoute`, `TestReferences_BrokerRoute`, the `TestRequestLog*` egress tests, `TestMaskURL*`.
- B3: `TestEvidence_*` (ten generators), `TestReferences_MergeRequestsByID`, `TestReferences_ExportIsStable`, `TestReferences_SecondRunReplacesTheRequests`, `TestRefreshReferences_FailedLaterAttemptKeepsReferences`, `TestRefreshReferences_ExportDuringARun`.
- B4: `TestReferences_ActiveExport`, `TestReferences_PassiveRun`, `TestEvidence_*`.
- B5: `TestRefreshReferences_OldEngagementExportsUnreferenced`, `_ResumeWithoutWorkKeepsTheMarker`, `_PlainRerunGainsReferences`, `_RedoOneProcedureIsPartlyReferenced`, `_KeptWorkKeepsTheMarker`, `_UnregisteredProcedureStaysUnreferenced`; store `TestComplete_*`, `TestCompleteKeeping_*`, `TestOpen_MigratesAVersion1Database`.
- B6: `TestRefreshReferences_NonCurrentFindingHasNeither`.
- B7: `TestReferences_NoSecrets`, `TestComplete_RedactsKeysFromStoredRequests`, `TestRequestLogHoldsNoRelayCredentialsOrKeys`, `TestRequestLogMasksTargetURL`.
- B8: `TestReferences_RequestIDHeader`, `_RequestIDHeaderUnset`, `_RequestIDHeaderRefused`, `TestRequestIDHeader*` (config and egress).
- B9: `TestExport_FieldOrder`, `TestReferences_OtherLinesUnchanged`.
- B10: docs, checked by review.

Frozen test fixed: `TestRequestLogTargetHTTPOutcomes` expected no `server_name` on a TLS handshake
that failed, although B2 asks for "the server name sent for a TLS handshake" and the ClientHello
sent one. The case now expects `www.example.com`.

Added tests for code the frozen tests don't reach: `internal/recon/store/attempts_reader_test.go`
(added by the orchestrator: a worker's edit to the frozen file was refused),
`internal/egress/requestlog_more_test.go`, `requestlog_internal_test.go`,
`internal/recon/inventory/chain_test.go`, `internal/recon/origin/evidence_test.go`,
`internal/recon/analysis/findings/evidence_extra_test.go`, `internal/cli/export_references_internal_test.go`.

Mutation checks (each undone from the `simplified` save point):
- Secrets, name masking: `maskURL` returning its input failed `TestReferences_NoSecrets`,
  `TestRequestLogMasksTargetURL` and the four `TestMaskURL*` tests.
- Secrets, store redaction: storing requests unredacted failed `TestComplete_RedactsKeysFromStoredRequests`.
- Secrets, egress redaction: dropping the Redactor from recorded URLs failed nothing, so
  `TestRequestLogRedactsConfiguredKeysAnywhereInTheURL` (`requestlog_redact_test.go`) was added. It
  fails under that mutation.
- Migration: `DELETE FROM jobs`, or blanking observation attrs, in the migration failed
  `TestOpen_MigratesAVersion1Database` and `TestRefreshReferences_ResumeWithoutWorkKeepsTheMarker`.
- Header scoping: sending the header on third-party requests failed `TestRequestIDHeaderOnlyOnTargetHTTP`
  and `TestReferences_RequestIDHeader`. Sending it when unset failed `TestRequestIDHeaderUnsetSendsNothing`,
  `TestReferences_RequestIDHeaderUnset` and `TestRequestIDHeaderRefusesEveryHeaderTargetRequestsCarry`.

Fails on the base too: `go test ./internal/cli/integration/docs/ -run
'^TestDNSDocs_LocalLookupsGoToTheLocalResolver$' -count=20` failed 20/20 on the base and 20/20 with
the change (it reads `docs/nyx-changes.md`, which the base no longer has).

Frozen test files: `internal/egress/requestlog_test.go`, `requestlog_source_test.go`,
`requestlog_header_test.go`, `requestlog_mask_test.go`, `requestlog_export_test.go`, `relay_test.go`;
`internal/config/requestidheader_test.go`; `internal/recon/store/attempts_test.go`,
`attempts_migrate_test.go`, `attempts_crash_test.go` (re-executes its own test binary with
`NYX_FAULT`; kept in the store package as it takes no engagement lock, like
`internal/setup/configedit/save_test.go`); `internal/recon/analysis/findings/evidence_test.go`;
`internal/cli/integration/recon/references_test.go`, `references_secrets_test.go`,
`references_header_test.go`, `references_helpers_test.go`, `references_refresh_test.go`,
`export_test.go` (`TestExport_FieldOrder`).

## Known limitations

- B5: during a `--redo` of a procedure, before any of its jobs completes again, its migrated
  (attempt-less) observations count as an analysis's. A finding is then `"all"` if nothing else
  is referenced, but shows no `"some"` when other evidence is referenced.
- B5: a finding with no stored evidence (derived by an older nyx) is `"all"` even if its evidence
  records have attempts, until the next derive rewrites its evidence.
- B2: a response whose body then fails to read is recorded with no outcome. A transport-level
  retry's earlier attempt is marked `no-answer`. A request cut short by cancelling the run is not
  recorded.
- B2: on a direct connect that failed before a socket existed, `local` is absent.
- B8: TLS-only handshakes are not recorded (only `nyx ip` makes them, and it records nothing).
- B3: a resolution record stored under a differently written name than the inventory's normalised
  one would give an evidence ref that matches no record (resolvers store normalised names).
- `docs/output.md`'s masked-parameter list and the list in `internal/egress/requestlog.go` are
  kept in step by hand.

## Simplify

Fixed:
- egress: folded the `dialTCPNoted`, `dialFirstLogged`, `Relay.dialNoted`, `dialSourceNoted` and `mapLocalhostNoted` twins into the originals, which take the note or log (nil when unused). Removed the dead `dialSource` wrapper, and the transport's dial switch no longer repeats its own cases.
- requestlog: one `attemptOutcome` for the outcome ladder `httpLog` and `sourceCall` shared, `cmp.Or` instead of `cmpTime`/`timedOutErr` and the nested zero-time checks, a shared `replyOutcome` for the SOCKS5 reply table in `connectOutcome` and `Relay.connectError`, `connNote` fields instead of nil-safe getters, and `cmp.Or(c.Net, "udp")` in `exchange`.
- store: `Ref` carries the stored JSON names, which replaces `storedRef`/`encodeRefs`. One `store.SortRefs` replaces four copies of the sort-and-compact (including `findings.refSet`). A job with no observations no longer encodes its requests.
- export: dropped the second dedupe by ID (`Reader.References` already lists each request once), marshalled a reference only to break a tie, and removed a redundant `l.References` assignment. The internal test no longer feeds it duplicates.
- findings/origin/attribution: `portIndex` keeps each banner with its record ref instead of parallel key maps and a two-bool selector. Added a `resolutionRef` helper, wrote `candidateSet.add`'s ref loop once, merged `probes`/`probeKeys`, and derived `Public` from the object index.

Skipped:
- Embedding a shared attempt tracker in `httpLog`/`sourceCall`, and moving connect bookkeeping into the dials: larger restructures. `attemptOutcome` covers the drift risk.
- Batching `References` across findings, caching decoded attempts, and checking the schema once per export: these change the `Reader` API that the frozen store tests drive.
- Encoding requests once without the JSON redaction walk: the walk is how every field gets redacted. Sweeping attempts only in `FinishRun`: D8 asks for all three sweeps.
- The store's request order, which export then replaces: the store tests assert it. Filtering procedures by registry name in `attemptsOfSQL`: it changes the marker for removed procedures.
- A per-kind decorator for `exporter.kind`, and not keying the URL again in `newSourceCall`: little gain for the indirection they add.

# Verification

## Result

Run on 2026-12-12 against base 1046176 (21 non-spec files changed in review; see below). `make test`
and `make lint` pass apart from `TestDNSDocs_LocalLookupsGoToTheLocalResolver`, which fails on the
base too. Frozen tests: the only change since freezing is the recorded `server_name` fix to
`TestRequestLogTargetHTTPOutcomes`, which tightens the case, so every frozen test still pins its
behaviour.

The goal is largely met. Every current exported finding names the requests behind its evidence or is
marked, and the request-ID header works as asked. The gaps are failed third-party connects that go
unrecorded, and two cases where the marker is missing or the references vanish.

- **B1 met.** Recon makes no TLS-only handshakes (only `internal/lookup/iplookup` does), so the
  B8 limitation on them leaves nothing out for `nyx recon`. Lookups through the system resolver
  are left out, as D1 amended.
- **B2 mostly met.** Fields, routes, times and masking match D15/D3. Partly met, as Known
  limitations say: no outcome when a response body fails, no `local` on a direct connect that
  failed before a socket existed, and no record of a request cut short by cancelling the run.
  Discrepancy found in review and left unfixed: when the transport retries on a new connection
  whose TLS handshake fails, the first attempt gets that TLS error (`failed`) and the new
  connection is not recorded.
- **B3 partly met.** Hops, pages, chains, retries and DNS are referenced, and order is
  deterministic. Review fixed the order within one millisecond, and target dials and DNS queries
  cut short by a timeout. Discrepancy left unfixed: a third-party request that times out while
  its TCP connect is still running leaves no record. The dial outlives the request and fails
  after the job's requests are read, which breaks "requests … that failed". The Known limitation
  on differently written resolution names also stands.
- **B4 met for every generator tested.** Discrepancy: a job answered from a per-run cache (D13)
  stores an attempt with no requests. That replaces the observation's earlier attempt, so a
  finding resting only on such evidence exports `"all"`.
- **B5 mostly met.** The `--redo` Known limitation was fixed in review: `attemptsOfSQL` now counts
  a producer marked for redo. A finding with no stored evidence is still `"all"` until the next
  derive, which every run performs. Not covered: an evidence record that has no observation at all
  (for example, cut short by an interrupted run) is skipped without setting `"some"` when other
  evidence is referenced.
- **B6, B7 and B9 met.** B7 is pinned by mutation-checked tests, including the raw database scan.
- **B8 met.** The refused names are exactly the spec's. The Go source confirms (see below) that the
  transport retries only on a reused connection, and a target fetch never reuses one, so no two
  requests share a value. Review raised names the spec allows but that break fetches (see
  Follow-ups).
- **B10 met.** docs/passive-boundary.md describes the header beside the User-Agent paragraph, and
  docs/output.md describes the references, marker, outcomes, masked names and the `dns.resolvers` note.

External facts:
- *Confirmed*: Go's transport retries an idempotent request only on a reused connection
  (`shouldRetryRequest`, `net/http/transport.go:844-888`, go1.27.4, read 2026-12-12).
- *Unconfirmed*: that the platform's relay, resolver and broker log the local address and port,
  destination and a millisecond timestamp. Their source is not in this repository (see Manual steps).

## Code review

Twelve batches ran `/code-review high --fix`. Three forked reviewers edited files outside their
batch (a frozen test, docs/passive-boundary.md and `requestlog.go`), and their batch agents or the
verifier undid those edits.
- B3, failed requests: `httpLog.dialFailed` records `timeout` for a target connect cut short by
  the HTTP timeout. `fetch` cancels the dial and waits for it (`dialWait`), so the record lands
  before the job's requests are read.
- B2/B3, DNS outcomes: a query ended by its deadline is recorded as `no-answer`, including on a
  pooled TCP connection, which was previously not recorded at all.
- B2, fields: the trailing dot is trimmed from `server_name`, and a root query is named `.`.
- B1/B2: `dialPlain` no longer records a source request when the system resolver's lookup failed
  and nothing was sent. `dialSourceResolved` notes the attempt the context ended.
- B5: `attemptsOfSQL` treats a producer marked for redo as a procedure, so migrated evidence
  shows `"some"` during a `--redo`.
- B3 order: export sorts by full-precision `sent_at`, so requests in the same millisecond keep
  the order they were sent.
- B3/B4, D4: an EOL finding whose distribution build comes from the posture headers also cites
  `web_posture`.
- Nits: a shared `maxChainHops` in inventory, `ClosedAddr` made close-on-exec, the header refusal
  message, and comments.
- Verifier: made `TestDialSourceResolvedNotesTheAttemptTheContextEnded` retry when its port is
  busy on 127.0.0.1 (it failed 1 in 10 under `-race -count=10`).
- New tests: `requestlog_review_internal_test.go`, `http_dialwait_test.go`,
  `dialnote_internal_test.go`, `TestReferences_MigratedObservationOfAProcedureBeingRedone`,
  `TestExportReferences_SameMillisecond` and `TestEvidence_EOLSoftwareDistributionBuildFromPostureHeaders`.
- Left unfixed: the third-party connect timeout and TLS retry misattribution (they need a
  redesign of `sourceCall`), cached-job attempts, the missing marker for unobserved evidence, and
  further refused header names (all are spec decisions), plus local failures recorded as requests
  and export speed. See Follow-ups.

# Follow-ups

**Decisions:**
1. Refuse more header names for `http.request_id_header`. A random value in `Expect` makes the
   target answer 417. `Range`, `If-Range`, `If-Match`, `If-None-Match`, `If-Modified-Since` and
   `If-Unmodified-Since` can produce 412/416 or cached answers. `Trailer` is never sent, and
   `Keep-Alive` is hop-by-hop, so the export would record IDs the target never received. Options:
   (a) keep B8's list; (b) refuse those nine too, by amending B8/D20. Option (b) changes
   `requestIDHeaderDenied` in `internal/config/requestidheader.go`, the refused-name sentence in
   docs/passive-boundary.md, and adds cases next to `internal/config/requestidheader_test.go`.
   Recommendation: (b). Leave `X-Original-URL`-style override headers and underscore names
   (which nginx drops by default) as a docs note at most.
2. A job answered from a per-run cache (IPOwner, RDAP bootstrap, collinfo.json) replaces the
   observation's earlier attempt with an empty one. Options: (a) accept it under D13; (b) store no
   attempt when a job recorded no requests, so the observation keeps its earlier attempt, or NULL,
   which shows as unreferenced, in `Store.apply`/`insertAttempt` (`internal/recon/store/store.go`,
   `attempts.go`); (c) copy the cached fetch's requests into each attempt, which D13 rejects.
   Recommendation: (b).
3. An evidence record with no observation at all gives no marker when other evidence is
   referenced. Options: (a) leave it; (b) in `Reader.References`
   (`internal/recon/store/attempts.go`), count a ref that returns no rows as unreferenced, unless
   only an analysis observes the record. Recommendation: (b). docs/output.md promises the marker
   is left out only when every piece has a request.
4. Decide whether `nyx setup`'s Settings tab should list `http.request_id_header`
   (`SettingKeys` in `internal/setup/backend.go`, and `isText` in
   `internal/setup/configedit/store.go`). Adding it changes the frame goldens.

**Deferred work:**
1. Third-party request log (`sourceCall` and `loggedDial` in `internal/egress/requestlog.go`):
   - Record a connect still running when the request times out, as `dialWait` does for target
     fetches.
   - Reset the attempt on a transport retry's `GetConn`, so that a failed TLS handshake on the
     new connection is recorded against it.
   - Decide whether a dial that a pooled connection made redundant should be recorded at all.
   - `dialPlain` has no connect timeout (pre-existing), which makes the first gap worse.
2. Connects that fail locally before any packet leaves (`errLocalRoute`, EPERM, EADDRNOTAVAIL) are
   recorded as requests, though docs/output.md says a failure inside nyx records none. A
   `connNote.sent(err)` check in `httpLog.dialFailed`, `recordPortCheck` and `loggedDial` would
   cover it. `httpLog.finish` and `sourceCall.finish` also record during a cancelled run, which
   is harmless because those requests are never stored.
3. Export speed: `Reader.References` runs a column check and one query per evidence record for
   each finding, and decodes shared attempts again. Consider a bulk reader, a per-attempt cache,
   or an index on `observations(producer, attempt)`.
4. Evidence bounds (D4): a storage exposure with no anonymously answered object cites every
   checked `storage_object`, with no limit. A missing-storage takeover cites only the
   `storage`/`storage_account` record, not the alias or the linking page.
5. `TestDNSDocs_LocalLookupsGoToTheLocalResolver` fails on the base: it reads
   `docs/nyx-changes.md`, which was removed.

**Manual steps:**
1. Confirm that the platform's relay, resolver and broker logs carry the local address and port,
   the destination and a millisecond timestamp. Run `./nyx recon <root> --output-dir /tmp/nyx-ref`
   through them, then `./nyx recon export -e <root> --output-dir /tmp/nyx-ref --kind finding --current --json`,
   and match a few `local`/`sent_at`/`url` values to the services' log entries.
2. Against a target whose access logs you can read, run
   `./nyx recon <root> --request-id-header X-Nyx-Request-Id --output-dir /tmp/nyx-rid`.
   Check that the target's logs hold each exported `request_id`, and that a CDN in front passes
   the header through.

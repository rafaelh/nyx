# Spec: ThreatFox IOC matches on the engagement's own assets

## Goal

When ThreatFox lists one of the engagement's own addresses or hostnames as an indicator of
compromise (a botnet C2 server, a payload-delivery site and the like), nyx tells the analyst which
asset, which IOC and what ThreatFox says about it, both in `nyx recon` and in a standalone `nyx ip`
lookup, so a compromised or abused asset isn't missed.

## Behaviours

- B1. With an abuse.ch key configured under the key name `abusech`, `nyx recon` checks these
  in-scope assets against ThreatFox:
  - the public addresses the abusive-network checks already use, except an address nyx knows to be
    shared infrastructure (CDN, WAF, multi-tenant hosting), which is not matched by address;
  - every in-scope hostname nyx holds, including the input roots, whether or not it resolves, apart
    from exclusions. Wildcard patterns themselves are not queried. Hostnames on shared
    infrastructure are still matched by name. A hostname shorter than 6 characters is not queried,
    because ThreatFox refuses search terms that short.

  An asset matches when ThreatFox lists:
  - an ip:port IOC whose address equals the asset's address, on any port;
  - a domain IOC equal to the hostname;
  - a URL IOC whose host is the hostname or the address.

  Addresses are compared as parsed addresses, not as text. Hostnames, including a URL IOC's host
  once its port and any IPv6 brackets are removed, are compared ignoring case and a trailing dot.
  A ThreatFox result that only partly matches the asset, such as `1.2.3.45:80` for `1.2.3.4`, is
  not a match. (amended by D3, D4)
- B2. Each matched asset gets one **high** finding that lists every matching IOC with its value,
  IOC type, threat type, malware, confidence level, whether ThreatFox marks it as a compromised
  legitimate site, first-seen and last-seen dates, and a link to its ThreatFox page. nyx applies no
  confidence or age filter of its own. The finding appears wherever recon findings already appear.
  The finding's first-seen and last-seen columns are named `ioc_first_seen` and `ioc_last_seen`,
  and an unknown date is written `unknown`. (amended by D7, D15, D16)
- B3. With an abuse.ch key configured, `nyx ip` shows the same IOC details as B2, in text and
  `--json`, for each looked-up address, matched as B1 describes. When the input is a hostname, that
  hostname's own IOCs are shown on each address record it gave. With a key, an address with no
  IOCs shows an empty IOC list in `--json` and nothing in text. With no key, the IOC field is
  absent from `--json` and text output, and the rest of the output is unchanged. The `--fields`
  help always lists the field, marked as needing `keys.abusech`, and asking for it without a key is
  rejected. The help says the key is optional. A ThreatFox error, rate limit or rejected key is
  listed under Failures and does not fail the address; its other fields are still returned.
  (amended by D7, D12)
- B4. The abuse.ch key can be added and tested in `nyx setup`, like the other keys.

## Out of scope

- ThreatFox ASN pages and ASN-level IOC counts: the API has no ASN query and the web page is
  behind a bot check.
- Submitting IOCs to ThreatFox.
- File-hash IOCs.
- Matching URL paths: a URL IOC matches on its host only.
- Any confidence threshold.
- IOCs on hostnames nyx hasn't discovered: an IOC matches only a hostname nyx holds, not its parent
  or its subdomains.
- Skipping shared-infrastructure addresses in `nyx ip`: it shows every IOC for the address asked
  about, since the user named it.
- Hostnames shorter than 6 characters: ThreatFox refuses them, and nyx skips them without a note in
  `nyx recon` or `nyx ip`. The help states the limit (user decision, D4).
- Querying non-public addresses (private, loopback and the like) in `nyx recon` or `nyx ip`.

# Design

## External facts

Probed live on 2026-12-15 with the configured `abusech` key, unless tagged otherwise.

- F1. *Confirmed live.* The endpoint is `POST https://threatfox-api.abuse.ch/api/v1/` with the key
  in the `Auth-Key` header and a JSON body
  `{"query":"search_ioc","search_term":"<term>","exact_match":<bool>}`.
- F2. *Confirmed live.* `exact_match: true` matches the whole IOC string only, and the official
  docs' example is wrong on this point. A bare IP returns no `ip:port` IOCs: `64.89.162.103` gave
  `no_result`, while `64.89.162.103:15987` found the IOC.
- F3. *Confirmed live.* `exact_match: false` is a wildcard search:
  - It matches substrings: `riksl.skin` returns `triksl.skin` and `162.103` returns
    `43.162.103.205:8787`.
  - A full IP term returned that IP's `ip:port` IOCs and URL IOCs whose host is that IP
    (`180.93.63.2` returned `180.93.63.2:80` and `http://180.93.63.2/x86_64`).
  - A hostname term also returns URL IOCs that mention the name only in their path. `github.io`
    returned `https://raw.githubusercontent.com/.../x.github.io/...`.
  - Domain search ignores case. A trailing dot gives `no_result`.
- F4. *Confirmed live.* Responses:

  | Case | HTTP status | Body |
  | --- | --- | --- |
  | Results | 200 | `{"query_status":"ok","data":[...]}` |
  | No results | 200 | `{"query_status":"no_result","data":"Your search did not yield any results"}` |
  | Term under 6 characters, either mode | 200 | `{"query_status":"illegal_search_term",...}` |
  | Unknown query | 200 | `unknown_operation` |
  | No JSON body | 200 | `no_json` |
  | Bad key | 403 | `{"query_status":"unknown_auth_key"}` |
  | No key | 401 | `{"error":"Unauthorized"}` |

  `x-ratelimit-limit: 100000` with a daily reset. No result cap was seen: `workers.dev` returned 254
  results.
- F5. *Confirmed live.* IOC entry fields:
  - `id` is a string.
  - `ioc` and `ioc_type`. `ioc_type` is one of `ip:port`, `domain`, `url`, `md5_hash`,
    `sha1_hash` or `sha256_hash`.
  - `threat_type` (such as `botnet_cc` or `payload_delivery`) and `threat_type_desc`.
  - `malware` and `malware_printable`. `malware_printable` reads like `Mozi` or `Unknown malware`.
  - `confidence_level` is an integer.
  - `is_compromised` is a boolean.
  - `first_seen` has the form `"2026-12-15 03:49:59 UTC"`, and `last_seen` has the same form or is
    null.
  - The others are `ioc_type_desc`, `malware_alias`, `malware_malpedia`, `reference`, `reporter`
    and `tags`.
- F6. *Confirmed live (path exists; a browser check blocks curl).* An IOC's page is
  `https://threatfox.abuse.ch/ioc/<id>/`.
- F7. *From docs.* IOCs older than 6 months have expired from the API since 2025-05-01. The free
  API is offered under fair use.
- F8. *Assumed.* No IPv6 IOC appeared in a full day's export (2,494 IOCs). The format of an IPv6
  `ip:port` IOC, bracketed or not, is unknown. D5 treats it as best-effort.
- F9. *Confirmed live.* A key test made as a `search_ioc` for `example.com` with
  `exact_match: true` returns 200 for a good key and 403 for a bad one.

## Decisions

- D1. **Query mode.** For each asset, send one `search_ioc` with `exact_match: false`. The term is
  the address's canonical text, or the hostname in lower case without a trailing dot. nyx then
  filters the results itself by B1's rules and ignores hash IOCs.
  - *Why:* exact match can't find `ip:port` IOCs from a bare IP (F2). The wildcard search
    over-returns (F3), and the B1 filter removes the extras.
- D2. **Shared client in `internal/ipsource`.** Add `internal/ipsource/threatfox.go`. It holds:
  - the request builder;
  - the response parser, which turns a status into matched IOCs, no result or an error;
  - the B1 matcher;
  - an `IOC` type with the B2 fields and a `Link()` method.

  The recon procedure and `iplookup` both use it. Requests go through the egress third-party client
  with `KeySource: "abusech"` and `Method: "POST"`. In recon that is `httpsrc.Get`, which already
  sends POST bodies, as `securitytrails.go` does. Add a `keyPlacements` entry for `abusech` in
  `internal/egress/thirdparty.go`, as header `Auth-Key`.

  Status mapping:
  - HTTP 401/403 with a key source becomes `run.ErrKeyRejected` (by `httpsrc.body`) in recon.
  - A keyed 429 aborts the procedure in recon.
  - `ok` returns the matched IOCs, which may be an empty list.
  - `no_result` returns none.
  - Any other `query_status`, or a body that doesn't parse, is an error.
  - *Why:* `ipsource` exists to share source request and parsing rules between recon and `nyx ip`
    (`ipsource/ipsource.go:1-6`).
- D3. **Recon procedure `threatfox`.** A new package `internal/recon/procedures/threatfox` with:
  - `Contact` ThirdParty, `Describe().Key` "abusech" (required), and `Sources`
    `threatfox-api.abuse.ch`.
  - With no key, the existing gate reports it as not-configured with reason "no key".
  - It runs under `--passive`, and it has no budget.

  Jobs, in this order:
  - **Addresses.** The abusive-check address set, minus non-public addresses, minus
    `inv.SharedInfrastructure(a)`. Extract the core of `findings.calc.abusiveAddrs`
    (`findings/abusive.go:109`) into an exported pure function taking scope, inventory, the current
    `kinds.IP` records and the HistoryOnly predicate. `abusiveAddrs` keeps using it. Add a narrow
    `View.HistoryOnly()` built the way `run/derive.go` builds it.
  - **Hostnames.** Current `kinds.Hostname` records with `Scope.HostInScope`, plus
    `View.InScopeRoots()`, normalised and deduplicated. Wildcard-only names are included.
  - **Job keys.** `ip|<addr>` and `host|<name>`.

  Register it **last** in `cli.defaultProcedures()`, after `ports.NewBannerNames()`, and add a line
  to the ordering comment.
  - *Why:* resolving an input root writes no `Hostname` record (`dns/resolve.go:166-177`), so roots
    must be added explicitly, as `View.ResolvableHostnames` does.
  - *Why:* procedures run in sequence, and `rate.per_source` defaults to 1/s. Placed earlier,
    ThreatFox would hold up web, ports and risk on large engagements. Placed last, it still follows
    IP-owner classification and picks up names that web and crawl find in the same pass.
- D4. **Short hostnames** (under 6 characters) are skipped without comment: no job, no note.
  `nyx ip` neither queries them nor lists a failure. The `nyx ip` help and the procedure's
  description state the limit. *Why:* user decision; ThreatFox refuses them (F4).
- D5. **Matching details.**
  - An `ip:port` IOC is parsed with `netip.ParseAddrPort`. If that fails, nyx splits at the last
    colon and parses the address. IPv6 is best-effort (F8).
  - A URL IOC's host comes from `url.Parse(...).Hostname()`, which removes brackets and port. It is
    compared as an address when it parses as one, and otherwise as a name, ignoring case and a
    trailing dot.
  - A domain IOC is compared as a name.
  - IOCs are deduplicated by `id`.
- D6. **Storage kind `threatfox_ioc`.**
  - *Kind:* `defineJoined` with key `<asset>|<ioc id>`.
  - *Attrs:* `asset`, `asset_type` (`ip`|`hostname`), `id`, `ioc`, `ioc_type`, `threat_type` (the
    code, such as `botnet_cc`), `malware` (from `malware_printable`), `confidence_level` (int),
    `is_compromised` (bool), `first_seen` and `last_seen`. The dates are stored as `YYYY-MM-DD`
    UTC, and `last_seen` is empty when null.
  - *Content:* only matched IOCs are stored. A negative result completes the job with no
    observations. Existing refresh semantics make vanished IOCs non-current.
  - *Why:* this follows the existing per-item keyed kinds, such as `ReportedPort`. Findings derive
    from stored evidence without I/O.
- D7. **Finding `threatfox`.** Category `threatfox`, type `ioc`, severity high.
  - **Registration.**
    - Add a row in `findings/table.go` and a `categories` entry in `findings/records.go`, with the
      key `threatfox|ioc|<asset>`, the console found text and `fromKey`.
    - Derive it in a new `findings/threatfox.go`, called from `calc.findings()`. It groups current
      `threatfox_ioc` records by asset. It keeps only assets currently in D3's address and
      hostname sets, so a change of scope or of shared status drops the finding.
  - **Finding attrs.** `asset` and `asset_type`, then parallel lists in one IOC order (by
    first_seen, then id): `ioc`, `ioc_type`, `threat_type`, `malware`, `confidence_level`,
    `is_compromised`, `first_seen`, `last_seen` and `link`.
    - `link` is built from F6.
    - A `;` inside an `ioc` value is percent-encoded as `%3B` so the parallel lists stay aligned.
    - `is_compromised` is added to B2 and B3 by user decision.
  - **Risk file `risk-threatfox.csv`.**
    - Columns: `severity`, `as("asset", ByContent)`, `asset_type`, then `l(...)` columns for the
      lists above. The asset column is typed so `nyx recon asset` and `findings` attach the
      finding.
    - Add Findings links to `threatfox` from `ips.csv` and from the hosts files that carry
      hostnames, as `abusive-network` has.
    - Add a docs string in `schema/docs.go`.
  - **Other surfaces.**
    - Add a case for the new category in each viewer per-category switch: `viewer/notes/key.go`,
      `viewer/notes/value.go`, `viewer/results/changes.go` and `viewer/results/offers.go`.
    - The run summary's headline picks the finding up through the existing high-severity path.
  - *Why:* the parallel list layout is the user's decision and follows the existing `l()`
    convention. The asset typing and the escaping come from the architecture review.
- D8. **`nyx ip` source.**
  - **Registration.** Add `SourceThreatFox` to `iplookup.Sources()` and the source order, so that
    `Asked` and `Failures` record it.
  - **Field.** Add a field `threatfox_iocs`, after `drop_asn` and before the active-only fields.
    It is a list of `{asset, ioc, ioc_type, threat_type, malware, confidence_level, is_compromised,
    first_seen, last_seen, link}`.
  - **Queries.**
    - nyx queries each public address.
    - It queries each input hostname of 6 or more characters once per call, using a cache in the
      lookup state.
    - A hostname's matched IOCs are attached to every address record that hostname gave, with
      `asset` naming the hostname.
    - Non-public addresses get `[]` and are not asked, as `nonPublicSources` does for other list
      fields.
  - **Failures.**
    - If ThreatFox fails for a record, whether for its address or for one of its hostnames, the
      field is null and a Failure with source `threatfox` is added. The message names the hostname
      when the hostname's query failed.
  - **Rendering.** The text output has a "ThreatFox" section with one line per IOC. It shows
    nothing when the list is empty.
  - **Latch.**
    - The shared `guard` also latches the ThreatFox host on a keyed 401 or 403, not only on 429,
      with its own warning text in `latch()` ("threatfox-api.abuse.ch refused …: ThreatFox is not
      asked again in this call").
    - Later addresses get the "not asked" failure.
- D9. **`nyx ip` outcome.** `judge` ignores a failure whose source is `SourceThreatFox` and whose
  `relayErr` is nil, so it affects neither success, the exit code nor the retry hint. The exception
  is when no other selected source answered for that address: then it counts, so that
  `--fields threatfox_iocs` with a failing ThreatFox still fails.
  - The `quota` JSON field is untouched.
  - *Why:* B3 says the address doesn't fail. `Quota` means a spent allowance and is a stable field,
    so it must not be reused.
- D10. **`nyx ip` key loading.** Add `config.LoadKey(path, explicit, env, name)`, which reads one
  key through the same file and environment rules as `config` uses for keys.
  - `nyx ip` reads `abusech` with it, puts that key alone into `egress.Options.Keys` in
    `ipEgressOptions`, and adds it to the redactor that `nyx ip` uses (`relay_lookup.go`), next to
    the relay credentials.
  - `config.Network` is unchanged, because `nyx threat-data` also uses it.
  - `TestIP_SettingsAreNotRead` changes to "only `keys.abusech` is read"; for example,
    `NYX_KEYS_SHODAN` is still ignored.
  - The `--config` flag help names `keys.abusech`.
- D11. **`nyx ip` help.** `Long` stops saying "no key". It says an abuse.ch key (`keys.abusech`)
  is optional and adds ThreatFox IOCs, and that hostnames under 6 characters aren't checked.
- D12. **`--fields` without a key.** `ipFieldLines` always lists `threatfox_iocs`, marked
  "(with keys.abusech)", the way the active fields are marked. `Select` moves after config loading
  and takes a keyed input. Without a key:
  - `--fields threatfox_iocs` is rejected with a "needs keys.abusech" problem, like `activeOnly`;
  - `all` and the default selection leave the field out, so it is absent from the JSON and the
    text.
  - *Why:* user decision. Help is built before config is read, and that is cheaper to keep than
    reading config for every command.
- D13. **Setup.**
  - Add a `keycheck` row `abusech`: host `threatfox-api.abuse.ch`, POST `/api/v1/`, body
    `{"query":"search_ioc","search_term":"example.com","exact_match":true}`. Its `rejects` function
    treats 401 or 403 as rejected, because `unauthorised` checks 401 only. Body support is already
    general.
  - The Keys tab "turns on" text comes from `Describe().Key`. Add a mention of `nyx ip`, in the way
    `nvdTurnsOn` mentions `cve`.
- D14. **Passive boundary and help.**
  - `nyx help passive-boundary` gains two entries:
    - under third parties: ThreatFox receives in-scope public addresses and hostnames, from recon
      and from `nyx ip`;
    - under setup: the key-test host.
  - Update the `help-passive-boundary`, `help-findings` and `help-files` goldens, and the Keys-tab
    frame goldens.

- D15. **IOC date column names.** In `risk-threatfox.csv` and the finding's attrs, the IOC dates
  are `ioc_first_seen` and `ioc_last_seen`, not `first_seen` and `last_seen`, which every CSV
  already ends with as run columns (`schema.RunColumns`, enforced by
  `TestFiles_NameTheirOwnColumns`). The stored `threatfox_ioc` attrs and the `nyx ip` JSON
  objects keep `first_seen` and `last_seen`.
  - *Why:* user decision during development; follows `historical_first_seen` and
    `shodan_last_seen`.
- D16. **Unknown IOC dates in the finding.** An IOC date ThreatFox doesn't give is written
  `unknown` in the finding's `ioc_first_seen` and `ioc_last_seen` lists, not left blank.
  - *Why:* user decision after review: `nyx view` drops empty list entries, so a blank misaligned
    the later dates. The user chose a `-` placeholder, but the CSV writer's formula guard writes a
    leading `-` as `'-`, so `unknown` is used instead.

Settled without a question, because the codebase or the API answers them:

- The procedure doesn't filter what it stores beyond the B1 match. The scope filter lives in the
  finding.
- It doesn't keep raw ThreatFox results.
- It runs one query per asset, with no batching, because the API has none.
- There is no new rate mechanism in recon: `rate.per_source` applies, and running last keeps it
  off the critical path. `nyx ip` may add a ThreatFox entry to `iplookup.SourceRates()` at its
  per-host default.
- Dates are shown as dates (B2 says "dates").
- `threat_type` is shown as ThreatFox's code.
- `malware` is shown as its printable name.

## Files

- `internal/ipsource/threatfox.go`, with tests: the client, parser, matcher and `IOC` type.
- `internal/egress/thirdparty.go`: a `keyPlacements` entry for `abusech`.
- `internal/recon/procedures/threatfox/threatfox.go`, with tests: the new procedure.
- `internal/recon/kinds/`: the `ThreatFoxIOC` kind and its attrs, in `table.go` or a new file.
- `internal/recon/run/procedure.go`: `View.HistoryOnly()`.
- `internal/recon/analysis/findings/`:
  - `abusive.go`: extract the exported address-set function;
  - `table.go` and `records.go`: the category;
  - new `threatfox.go`: the derivation;
  - `findings.go`: the call.
- `internal/recon/output/schema/files.go` and `docs.go`: the risk file, its links and its docs.
- `internal/viewer/notes/key.go`, `notes/value.go`, `results/changes.go` and
  `results/offers.go`: the category cases.
- `internal/cli/cli.go`: register the procedure last and update the ordering comment.
- `internal/cli/ip.go`: field lines, select after config, key loading, `Long` and `--config` help.
- `internal/cli/relay_lookup.go`: redact the key.
- `internal/cli/setup_info.go`: the "turns on" text.
- `internal/cli/passive_boundary_topic.go`: the third parties and setup sections.
- `internal/config/`: `LoadKey`.
- `internal/lookup/iplookup/`:
  - `record.go`: the source and the field type;
  - `fields.go`: the field and the keyed selection;
  - `sources.go`: the query, the hostname cache and the latch;
  - `outcome.go`: `judge`;
  - `render.go`: the section;
  - `lookup.go`, if the plumbing is needed there.
- `internal/setup/keycheck/keycheck.go`: the row and its rejects.
- Goldens:
  - `internal/cli/testdata/plain/help-passive-boundary.txt`, `help-findings.txt` and
    `help-files.txt`;
  - the `nyx ip` help goldens;
  - `internal/setup/testdata/frames/*`.
- Tests with hard-coded source lists:
  - `keycheck_test.go` (`TestSources_AreTheNineInOrder` becomes ten);
  - `internal/cli/sources_internal_test.go`;
  - `internal/cli/integration/recon/threat_contact_test.go`.

## Tests

Unit tests in `internal/ipsource`, table-driven:

- **Matching (B1).**
  - An `ip:port` IOC with the same address on another port matches.
  - `1.2.3.45:80` doesn't match `1.2.3.4`.
  - A URL IOC with host `1.2.3.4:8080` matches the address.
  - A URL with a bracketed IPv6 host matches.
  - A domain IOC in upper case, or with a trailing dot, matches the hostname.
  - A URL that names the hostname only in its path doesn't match.
  - `evil-example.com` and `sub.example.com` don't match `example.com`.
  - A hash IOC is ignored.
  - An unbracketed IPv6 `ip:port` gets best-effort parsing (D5).
- **Parsing.**
  - `ok` returns the parsed IOCs, with the dates converted and a null `last_seen` left empty.
  - `no_result` returns none.
  - `illegal_search_term`, `unknown_operation` and a malformed body each return an error.
  - The request body and the `exact_match: false` term are checked for both an address and a
    hostname.

Recon integration tests (`internal/cli/integration/recon`, using `clitest.New(t)` and a loopback
ThreatFox fake):

- **B1 asset selection.**
  - An address with a matching IOC gets a finding.
  - A shared-infrastructure address is not queried, while a hostname on it is queried and matched.
  - An excluded hostname is not queried.
  - An input root that no source records as a hostname is queried.
  - A name under 6 characters is not queried, and no note is printed.
  - A non-public address is not queried.
- **B2 finding content.**
  - Every listed field appears in `risk-threatfox.csv` in parallel order, `is_compromised`
    included, with the link format from F6.
  - A `;` in a URL IOC is encoded and doesn't misalign the columns.
  - The finding appears in `nyx recon findings` and in `nyx recon asset <ip>` and
    `nyx recon asset <hostname>`.
  - It is in the run summary as high.
  - IOCs with low confidence and old dates are still listed.
- **External dependency errors.**
  - **No key:** the procedure is not-configured with reason "no key", and nothing is sent.
  - **403 `unknown_auth_key`:** the key is rejected, the procedure aborts with one warning, and the
    jobs are retried on the next run.
  - **429:** the procedure aborts and is retried on the next run.
- **Batch.** One job gets a 500 or an `unknown_operation` reply. The other assets still complete,
  and the failure is reported in the summary's failed jobs.
- **Writes state.**
  - A plain re-run the same day sends no new queries.
  - `--resume` after a partial failure retries only the failed jobs.
  - When the fake stops listing an IOC, the next refresh makes the finding non-current.
  - When the scope changes so the asset is excluded, the finding is no longer current.

`nyx ip` integration tests (`internal/cli/integration/lookup`, using the existing `newIPWorld` with
a ThreatFox fake and `h.SetKey("abusech", …)`):

- **With a key (B3).**
  - The JSON has `threatfox_iocs` with every B2 field.
  - An address with no IOCs has `[]`, and its text shows no section.
  - A hostname's IOCs appear on each address record it gave, with `asset` set to the hostname.
  - The hostname is queried once.
  - A non-public address gets `[]` and isn't asked.
  - A short hostname isn't queried and gets no failure.
- **Without a key.**
  - The field is absent from the JSON and the text, and the rest of the output equals the keyless
    golden.
  - `--fields threatfox_iocs` is rejected with "needs keys.abusech".
  - The help lists the field with its marker.
  - `NYX_KEYS_SHODAN` is still ignored.
- **Failures.**
  - A ThreatFox 500 is listed under Failures with source `threatfox`. The field is null, the other
    fields are present, and the exit code is 0 with no retry hint.
  - A 429 or a 403 latches after the first response, with one warning. Later addresses get the
    "not asked" failure.
  - `--fields threatfox_iocs` alone with a failing ThreatFox exits PARTIAL.
  - A relay failure still fails the address.
- **Secret.** The key value never appears in output, errors or the `--json` envelope, including
  after a 403 whose body echoes part of it.

Setup (`internal/setup/keycheck` unit tests and `internal/cli/integration/setup`):

- **B4.**
  - The `abusech` row sends the POST with the `Auth-Key` header.
  - A 200 is accepted, and a 403 or 401 is rejected.
  - A 429 is "could not check: rate limited".

Mutation-check targets for `/spec-develop`, where a bug does the most harm:

- the B1 matcher, which governs false findings and missed compromise;
- D9's `judge` exception, which governs exit codes;
- D12's keyless field gating;
- key redaction in `nyx ip` (D10).

## Conventions

- [CLAUDE.md](../../CLAUDE.md):
  - **Egress.** Route all network I/O through `internal/egress`. ThreatFox is a third party, so it
    is allowed under `--passive`, and the key test contacts only its source.
  - **Keys.** Read them through `internal/config` and redact them with `config.Secret`. Never put a
    key in flags or output.
  - **Errors.** Preserve exit codes and existing JSON fields.
  - **Stored data.** Stored attribute names are stable. Include in the job key every input that
    changes the work. Record a negative result as completed.
  - **Output files.** Keep the output schema and its docs (`schema/docs.go`) in step with the CSV
    files.
  - **Tests.** Put command behaviour tests in `internal/cli/integration` and use loopback fakes.
  - **Language.** Use Australian English in help and messages.
- [docs/adr/0001-approved-libraries.md](../adr/0001-approved-libraries.md): no new libraries are
  needed.

# Implementation

## Develop

Base commit: ceb83b37d321f139db0284e2fc34be627e51495f

The shared client (`ipsource/threatfox.go`) came first, then two workers built the recon procedure
and finding, and the `nyx ip` field, against frozen tests; setup, help and egress were done
directly. Deviations from the design:

- D15 (user decision): the CSV and finding attrs name the IOC dates `ioc_first_seen` and
  `ioc_last_seen`, because `first_seen` and `last_seen` are run columns.
- "Non-public" uses the egress's rule (`egress.Public` through a new exported `Egress.Public`,
  `View.Public` and `findings.Input.Public`), which in production is addrkind's and in tests also
  counts the documentation ranges, as `recon_query.go` already does.
- `findings.ThreatFoxAddrs` and `ThreatFoxHosts` are shared by the jobs and the finding, so the
  finding's current-set filter can't drift. Hostname roots are recognised in the finding as
  in-scope names that are their own root, because the finding can't see the inputs.
- Finding list cells are strings: `is_compromised` is `yes`/`no`, as other risk files write it. A
  `;` is also encoded in the malware name. Findings links come from `ips.csv`, `resolutions.csv`
  and `provider-hosts.csv`.
- `nyx ip`: `Select`, `AllFields` and `ValidFields` keep their keyless signatures, and new
  `SelectKeyed`, `AllFieldsKeyed` and `ValidFieldsKeyed` take the key flag. A refused key is
  `AUTH_FAILED`, and later addresses get "not asked: the key was refused earlier in this call". A
  429 keeps `RATE_LIMITED` and the existing not-asked text. ThreatFox is a serial host in the guard
  rather than having a `SourceRates()` entry. A null `last_seen` is JSON null. `redactErrorInputs`
  masks the key (and a relay password) in `meta.errors[].input`, which the shared writer didn't
  walk.
- The setup frame goldens didn't change: they use a fixture source list, not the real sources.
  The Keys-tab text is pinned by `TestKeyTurnsOn` instead.
- No external fact differed. Nothing was probed live during development.

Behaviours and their tests:

- B1 matching: `TestMatchThreatFoxAddr`, `TestMatchThreatFoxHost`, `TestParseThreatFox_OK`,
  `TestParseThreatFox_Statuses`, `TestThreatFoxTerms`, `TestThreatFoxRequest`,
  `TestThreatFoxSearch*` (`internal/ipsource`).
- B1 asset selection: `TestThreatFox_AddressWithAMatchingIOCGetsAFinding`,
  `_SharedAddressSkippedButItsHostnameMatched`, `_ExcludedHostnameNotQueried`,
  `_InputRootQueried`, `_ShortNameNotQueriedWithoutANote`, `_NonPublicAddressNotQueried`
  (`internal/cli/integration/recon/procedures`), plus `findings/threatfox_test.go` and
  `procedures/threatfox/threatfox_test.go`.
- B2 finding: `TestThreatFox_RiskFileListsEveryFieldInParallel`, `_SemicolonInAURLIsEncoded`,
  `_FindingAppearsWhereFindingsAppear`, `_LowConfidenceAndOldIOCsAreListed`, `TestIOCLink`. Errors
  and state: `_NoKeyIsNotConfigured`, `_RejectedKeyAndRateLimitAreRetriedNextRun`,
  `_OneFailedQueryFailsOnlyItsJob`, `_PlainRerunSameDaySendsNoQueries`,
  `_ResumeRetriesOnlyTheFailedJob`, `_DroppedIOCMakesTheFindingNotCurrent`,
  `_ScopeChangeExcludingTheAssetEndsTheFinding`.
- B3: `TestIPThreatFox_*` (14 tests), `TestIP_SettingsAreNotRead`, `TestOutcome_AThreatFox*`
  (3), `internal/lookup/iplookup/threatfox_test.go`, `internal/config/key_test.go`,
  `internal/cli/ip_internal_test.go`.
- B4: `TestSources_AreTheTenInOrder`, `TestRequest_ShapePerSource`, `TestCheck_Rejected` (abusech
  rows), `TestAbuseChSetup_TheKeyIsEnteredTestedAndSaved`,
  `TestThirdPartyAbuseChKeyIsTheAuthKeyHeaderOnly`, `TestKeyTurnsOn`,
  `TestKeycheckHosts_ListsEachKeyTestsHost`, `TestDeclaredSources_IsTheUnionOfEverySource`;
  passive boundary through the `help-passive-boundary.txt` golden.

Frozen test files (step 6): `internal/ipsource/threatfox_test.go`,
`internal/cli/integration/recon/procedures/threatfox_test.go`,
`internal/cli/integration/lookup/ip_threatfox_test.go`, `internal/cli/integration/lookup/ip_test.go`,
`internal/lookup/iplookup/outcome_test.go`, `internal/setup/keycheck/keycheck_test.go`,
`internal/cli/integration/setup/abusech_setup_test.go`, `internal/egress/discovery_test.go`,
`internal/cli/sources_internal_test.go`, `internal/cli/integration/recon/threat_contact_test.go`.

Fails on the base too: `go test -count=1 ./internal/egress/ -run TestRequestLogSourceEachAddressTried`
failed 5/5 on the base commit and 5/5 with the change (the IPv4 loopback port times out rather than
refusing on this machine).

Mutation checks (step 11), each caught and undone:

- Matcher: an `ip:port` IOC matching any address fails `TestMatchThreatFoxAddr` and
  `TestThreatFox_AddressWithAMatchingIOCGetsAFinding`; a domain matching by suffix fails
  `TestMatchThreatFoxHost`.
- `judge`: never counting a ThreatFox failure fails `TestOutcome_AThreatFoxFailureWithNoOtherAnswerCounts`
  and `TestIPThreatFox_TheFieldAloneWithAFailingThreatFoxFails`; always counting it fails
  `TestOutcome_AThreatFoxFailureBesideAnAnswerDoesNotCount` and
  `TestIPThreatFox_AnErrorIsListedAndDoesNotFailTheAddress`; dropping the relay condition fails
  `TestOutcome_AThreatFoxFailureFromTheRelayCounts` and `TestIPThreatFox_ARelayFailureStillFailsTheAddress`.
- Keyless gating: ignoring the key in `field.allowed` fails `TestFields_ThreatFoxInTheNamesAndHints`
  and others; not refusing an explicit request fails `TestFields_ThreatFoxNeedsTheKey` and
  `TestIPThreatFox_AskingForTheFieldWithoutAKeyIsRefused`.
- Redaction: leaving the key out of the `nyx ip` redactor, or not redacting error inputs, fails
  `TestIPThreatFox_TheKeyIsNeverPrinted` (and `TestRedactErrorInputs_MasksTheKeyInAnEntrysInput`).

Frozen tests changed: `TestThreatFox_RiskFileListsEveryFieldInParallel` expected a blank first
`ioc_last_seen` entry; after the user's decision on unknown dates (D16) it expects `unknown`.

Also fails on the base (flaky): `go test -count=1 ./internal/recon/store/ -run
TestComplete_InterruptedTransactionLeavesNeitherAttemptNorObservations` failed 2/3 on the base
and 3/6 with the change (outside the sandbox; 6/6 inside it). The child process exits before
reaching its fault point.

## Known limitations

- B3: a hostname's cached failure, including a latched one, is reused for every address that
  hostname gave within the call.
- B2: a hostname finding survives only while the name is in scope and is either a current hostname
  record or an in-scope input root.
- B1: a name containing `*` is treated as a wildcard pattern and not queried. Unbracketed IPv6
  `ip:port` IOCs are parsed best-effort by splitting at the last colon, since no real one has been
  seen (F8).
- B2: the `ioc_first_seen` and `ioc_last_seen` list columns are typed as text, so `nyx view`
  doesn't colour them as dates.
- B2: IOCs with the same first-seen date are ordered by id, numerically when both ids are numbers.

# Verification

## Result

The goal is met: an in-scope address or hostname that ThreatFox lists gets a high finding in
`nyx recon`, and `nyx ip` shows the same IOC details when a key is configured.

- **Frozen tests.** None of the ten frozen files changed between freezing and the review. The
  review only added tests, to `ipsource/threatfox_test.go`, `keycheck_test.go` and
  `iplookup/outcome_test.go`. No existing test was edited, loosened or removed.
- **External facts.** F8 (assumed) was probed read-only on 2026-12-15 with `get_iocs` over the
  last 7 days. Of 15,904 IOCs, 8,798 were `ip:port`; none was IPv6, and no URL IOC had a bracketed
  host. F8 is still unconfirmed but not contradicted, so IPv6 `ip:port` matching stays
  best-effort, as D5 says. The same sample matches F5's field shapes: `id` is a string,
  `confidence_level` an int, and `last_seen` is often null.
- **B1: met.** Addresses are the abusive-check set, less non-public and shared-infrastructure
  ones. Hostnames are the current in-scope records plus the in-scope roots, leaving out wildcard
  patterns and names under 6 characters, with no note. Matching compares parsed addresses, and
  names ignoring case and a trailing dot. The review made two changes. A URL IOC that `url.Parse`
  rejects no longer drops silently, since its host was read as empty. IOCs with an empty id are
  no longer merged. IPv6 `ip:port` parsing is best-effort (F8).
- **B2: met.** There is one high finding per asset, with every listed field as parallel lists,
  including `is_compromised`, `ioc_first_seen`, `ioc_last_seen` and the F6 link. It shows in
  `risk-threatfox.csv`, `findings`, `asset` and the run summary, and in the viewer's category
  switches. There is no confidence or age filter. One display gap remains: the `nyx view` detail
  pane drops a blank `ioc_last_seen` entry, so the dates that follow line up with the wrong IOC
  (see Follow-ups). The CSV is correct.
- **B3: met.** With a key, `threatfox_iocs` appears in text and `--json`. It is `[]` for no IOCs
  and for non-public addresses, and a hostname's IOCs go on each address it gave, searched once.
  Without a key the field is absent. `--fields threatfox_iocs` is rejected with
  "needs keys.abusech", and the help lists the field with its marker. A ThreatFox failure goes
  under Failures without failing the address.
  - The first `## Known limitations` bullet (ThreatFox alongside only a local list failed the
    address) was fixed in review: `judge` now counts a local-only field as an answer.
  - A refused key inside a 200 body (`unknown_auth_key`) now latches like a 403.
  - Known limitation 2, a hostname's cached failure being reused, follows from "queried once" and
    breaks no behaviour.
  - Left open: when a hostname's search fails and ThreatFox is the only field, the retry hint
    names the address, and re-running it won't search the hostname again (see Follow-ups).
- **B4: met.** The `abusech` keycheck row sends the POST with `Auth-Key`. A 401 or 403 is
  rejected, and so is a 200 `unknown_auth_key`; a 429 is rate limited. The Keys tab text mentions
  `nyx ip`.
- **Other.** `docs/todo.md` differs from the base. The removed ThreatFox ASN item matches
  `## Out of scope`; the other lines in that diff are unrelated edits, left alone.
- **Checks.** `make lint` reports 0 issues. The only test failure is
  `TestRequestLogSourceEachAddressTried`, which also fails on the base.

## Code review

Batches: ipsource/egress/config/keycheck, then recon/viewer beside iplookup, then cli. Every
changed file is in a report; no fix was undone.

- Simplified: one `Egress.Public`; `ipsource` reuses `dnsname.Normalise` and `weburl.HostOfURL`;
  one rune-counted `ipsource.ThreatFoxMinTerm`; the finding uses `IOC.Link()` and `Input.Roots`, so
  jobs and finding share `ThreatFoxHosts`; cached `abusiveAddrs`; a one-atomic guard,
  `sync.OnceValues` hostname cache, `field.allowed` and a `commandKeyUses` table.
- Fixed (B1): an unparseable URL IOC still yields its host; empty-id IOCs aren't merged. Tested.
- Fixed (B3, B4): a 200 `unknown_auth_key` is a rejected key in recon, `nyx ip` (latched) and setup.
- Fixed (B3): ThreatFox beside only a local list no longer fails the address (was known limitation 1).
- Fixed (B3): a keyed 401/403 latches by `KeySource`; no bare "first seen"; a relay test now
  reaches the relay; a malformed `keys.abusech` isn't hidden by other config problems. Tested.
- Fixed (B3): the default `nyx ip` deadline counts ThreatFox hostname searches. Kept; a decision.
- Fixed (help): passive-boundary names the hostnames `nyx ip` sends; golden updated.
- Left unfixed (decision or out of scope): blank `ioc_last_seen` alignment in `nyx view`; the
  hostname retry hint; `View.UnsharedAddrs` vs `View.Public`; config read twice in `nyx ip`;
  unused keyless `iplookup.Select`/`AllFields`/`ValidFields`; literal `%3B` vs encoded `;` (spec).

# Follow-ups

**Decisions:**

1. **The retry hint after a failed hostname search.** With `nyx ip web.example.com --fields
   threatfox_iocs`, the hint is `nyx ip <address>`, and that never searches the hostname again.
   The options:
   - leave it: it only matters when ThreatFox is the only field, since otherwise the address
     doesn't fail;
   - have `Outcome` in `internal/lookup/iplookup/outcome.go` retry the input hostname for a
     ThreatFox hostname failure.

   Recommendation: leave it for now.

**Deferred work:**

1. `go test -count=1 ./internal/egress/ -run TestRequestLogSourceEachAddressTried` fails on the
   base and with the change: the IPv4 loopback port times out instead of refusing on this machine.
   It is not in `docs/todo.md` yet.
2. `go test -count=1 ./internal/recon/store/ -run
   TestComplete_InterruptedTransactionLeavesNeitherAttemptNorObservations` is flaky on the base
   and with the change: its child process sometimes exits before reaching the fault point.
3. `View.UnsharedAddrs` (`internal/recon/run/procedure.go`) uses addrkind's public rule, while the
   new `View.Public` uses the egress rule, which also counts test ranges. Routing `UnsharedAddrs`
   through `Runner.public` would change what ipdetail and rdns query in many integration tests.
4. `iplookup.Select`, `AllFields` and `ValidFields` now have no production callers. Remove them
   with their uses in `fields_test.go` and `lookup_test.go`.
5. `nyx ip` reads the config file twice: `config.LoadNetwork`, then `config.LoadKey`, in
   `lookupKeyedNetworkConfig`. A single-read `config` API would remove the second read.
6. CLAUDE.md links `docs/output.md`, which no longer exists. The file docs live in
   `internal/recon/output/schema/docs.go`.
7. Consider crediting ThreatFox (abuse.ch) in the README's Credits section, after checking
   abuse.ch's terms of use for the wording.

**Manual steps:**

1. Rotate the API keys in `~/.config/nyx/config.yaml`. They were printed into the design
   session's transcript by a masking command that failed.
2. Do one live run of each with the real `abusech` key, to confirm that the API still matches the
   fakes (F1, F4, F5):
   - `make build && ./nyx recon <your domain> --output-dir <a directory outside the checkout>`,
     then check `risk-threatfox.csv`;
   - `./nyx ip <an address ThreatFox lists> --json`.

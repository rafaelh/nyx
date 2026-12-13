# Abusive networks

`nyx ip` and `nyx recon` flag addresses listed by Spamhaus or ipapi.is. All five lists ship with
the binary. Matching is local and provides context for triage. A match has no effect on scope,
target contact, port checks or candidate rankings.

## What is matched

| Source | Address match | Origin AS match |
|---|---|---|
| Spamhaus | A DROP (IPv4) or DROPv6 (IPv6) netblock contains the address | ASN-DROP lists its origin ASN |
| ipapi.is | A Most Abusive Networks range contains the address | Most Abusive ASNs lists its origin ASN |

Spamhaus's Don't Route Or Peer (DROP) lists identify hijacked or criminally operated networks
by address range or autonomous system number (ASN). Netblock records give the SBL listing ID
and regional internet registry (RIR). ASN records also give the AS name, country and domain.
The update output and the Threat data tab in `nyx setup` display the active list's copyright
and terms. (c) The Spamhaus Project SLU. [Spamhaus DROP terms](https://www.spamhaus.org/drop/terms/)

ipapi.is supplies the rank, score tag, abuse score (the percentage of addresses observed behaving
abusively), organisation and organisation type. [Most Abusive Networks](https://ipapi.is/most-abusive-networks.html) · [Most Abusive ASNs](https://ipapi.is/most-abusive-asn.html)

nyx treats IPv4-mapped IPv6 addresses as IPv4 and checks the first origin AS returned by Team
Cymru. It reports all matching ranges, most specific first, then the AS match. Equal-sized ranges
use ipapi.is rank or Spamhaus list order. An ipapi.is range appears as a CIDR when possible,
otherwise as `start-end`. nyx sanitises third-party text for display.

`nyx ip` returns matches in `drop_networks`, `drop_asn`, `abusive_networks` and `abusive_asn`.
Recon checks two sets of addresses after applying exclusions.

- Current addresses of in-scope hostnames, including shared CDN or SaaS addresses and
  addresses of wildcard-only names.
- Addresses inside in-scope netblocks with current PTR, resolution or Shodan evidence.
  Candidate status or DNS history alone does not qualify an address.

Outside in-scope netblocks, recon uses the AS found by `ipowner`. Inside them, `netblockowner`
queries Team Cymru through the configured DNS resolvers once per /24 (IPv4) or /48 (IPv6)
containing a known address, or once per narrower in-scope netblock. The query names the first
address of each such prefix. These third-party lookups also run under `--passive`. The AS serves
only this check. With `--skip netblockowner`, nyx can still match address ranges.

## Findings

Each matching address produces one `abusive-network` finding in `risk-abusive-network.csv`.
The first applicable row determines its type and severity. The CSV retains every match.

| Type | Severity | Strongest match |
|---|---|---|
| `drop-network` | high | Spamhaus DROP or DROPv6 netblock |
| `drop-asn` | medium | Spamhaus ASN-DROP |
| `network` | medium | ipapi.is network |
| `asn` | low | ipapi.is ASN |

The CSV records `severity`, `ip`, in-scope `hostnames` and `type`. Its four detail columns each
have a corresponding list date (`drop_networks_updated`, `drop_asn_updated`, `networks_updated`,
`asns_updated`). Multiple entries use `;` as the separator.

| Detail column | Entry format |
|---|---|
| `drop_networks` | `<cidr> <SBL ID> (<RIR>)` |
| `drop_asn` | `AS<n> <AS name> <country> <domain> (<RIR>)` |
| `networks`, `asn` | `<entry> <score tag> <abuse score>% <organisation> (<type>)` |

Findings appear in JSON and `changes.csv`. High and medium findings also appear in the summary.
Recon uses one threat-data snapshot throughout a run. On the next run, new listings create
findings, delisted addresses become historical, and continuing matches take their current
severity. A continuing finding is announced again only if its severity rises.
`nyx recon export` shows the last run's findings without reading today's lists.

## The data in use

nyx chooses the newer built-in or downloaded copy **per list**, preferring the download on a
tie. It validates the downloaded copy **per source**. If any list in that copy fails validation,
nyx uses the built-in lists for the whole source. Recon and `nyx ip` warn once per affected
source and give the repair command. The warning survives `--quiet` and appears in
`meta.warnings` under `--json`.

Spamhaus dates are RFC 3339 UTC timestamps. ipapi.is dates are calendar dates. A freshness hint
appears when **both** the source's oldest active list and its last successful check are over
30 days old. `nyx ip` checks freshness only for requested fields. The hint goes to stderr,
is suppressed by `--quiet` in text mode, and appears in JSON warnings even with `--quiet`.
Usage errors omit the hint. With neither `XDG_CONFIG_HOME` nor `HOME` set, reads silently use
built-in data.

## Updating the threat data

Run `nyx setup --update-threat-data` to update all lists without opening the editor. In the
Threat data tab, press `u` for both sources or Enter for the selected source. These are the
only runtime actions that fetch the lists.

The command takes no positional arguments and works without a terminal or a config file. It
reads only relay, DNS and source settings. `--config` selects the settings file. The update
honours the configured relay or source broker. With custom DNS resolvers or TCP-only DNS and
no relay, it resolves the destination through the configured resolvers.

| Source | Requests per update |
|---|---|
| Spamhaus | At most one GET each for `/drop/drop_v4.json`, `/drop/drop_v6.json` and `/drop/asndrop.json` on `www.spamhaus.org` |
| ipapi.is | At most one GET each for the Most Abusive Networks and Most Abusive ASNs pages |

Each request has a 30-second timeout. A redirect or other failure ends that source's update.
There are no retries or target requests.

- **Validation.** Each list must parse, have a date and contain complete entries totalling at
  least 90% of its declared count. Spamhaus requires a final metadata line. Duplicate entries
  and control characters anywhere in the data invalidate the list. Unknown fields are otherwise
  ignored. DROP entries are unique by CIDR and SBL ID together, ASN lists by ASN, and ipapi.is
  networks by range. Downloads must contain at least one entry, retain at least half the active
  count and be dated no later than the end of tomorrow (UTC).
- **Replacement.** An update installs lists with newer dates and can repair an unreadable download even
  when the fetched data is no newer than the built-in copy. Each source is stored atomically.
  A validation or storage failure leaves its previous copy usable. A concurrent reader sees a
  complete copy even if the update is interrupted.
- **Cooldown.** Any HTTP response starts a one-hour cooldown for that source, including an
  error response. A failure before a response starts no cooldown. Concurrent updates wait on
  each source's lock and recheck the time. A future contact timestamp resets to the current time.

### Output

Text output gives each list's active date and count. Updated lists show the old and new dates
and the numbers added and removed. Other lines say `already current`, give the next allowed
update time if skipped, or explain a failure. Spamhaus attribution follows. `--quiet` keeps
this stdout report and hides the relay note on stderr.

| Exit | Meaning |
|---|---|
| 0 | Both sources updated, were current or were skipped |
| 7 (`PARTIAL`) | One source failed |
| 1 | Both failed. Stdout is empty. The error includes both reasons and their common code, or `UPSTREAM_ERROR` if they differ |
| 2 (`INVALID_INPUT`) | Invalid arguments or required settings, an unreadable explicit config file, or no config directory |
| 129, 130, 143 | Interrupted by a signal |

Source failures use `NETWORK_ERROR` for connection failures, `TIMEOUT` for the deadline and
`RATE_LIMITED` for HTTP 429. These are transient. Other HTTP, redirect, body or validation
failures use `UPSTREAM_ERROR`. A storage failure uses `UNEXPECTED_ERROR` and rejected relay
credentials use `AUTH_FAILED`.

On exit 0 or 7, `--json` returns one envelope with the following stable keys.

| Field | Contents |
|---|---|
| `data.sources[]` | `source` (`spamhaus` or `ipapi.is`), `outcome` (`updated`, `current`, `skipped`, `failed`), `last_contacted`, `next_update`, `copyright`, `terms`, `error` |
| `data.lists[]` | `list` (`drop_v4`, `drop_v6`, `asndrop`, `networks`, `asns`), `source`, `old_updated`, `new_updated`, `old_entries`, `entries`, `added`, `removed` |
| `meta` | `errors` for failed sources, `warnings`, `hint` and `relay` (host and port or `null`) |

Contact times are RFC 3339 or `null`. A skip or a failure after a response sets `next_update`.
Attribution fields are `null` for ipapi.is. Successful sources have a null `error`. Old and new
list values describe the copies in use before and after the update.

### Where the downloaded copy is kept

All engagements and `nyx ip` share `$XDG_CONFIG_HOME/nyx/threat-data/`, or
`~/.config/nyx/threat-data/` by default, regardless of `--config`. Removing that directory
restores the built-in data. The owner-only directory holds `spamhaus.jsonl` and `ipapi.json`,
plus a state file and lock for each source. The next update of a source cleans up its
interrupted temporary writes.

## Refreshing the built-in copies

Maintainers run `make threat-data` to fetch all five lists and apply the same checks. The
refresh reports additions, removals and changes, omitting rank-only changes. It writes newer
lists atomically per source to `internal/threatdata/spamhaus/builtin.jsonl` and
`internal/threatdata/abusive/snapshot.json`. Review the diff before committing. After reviewing
a list that lost more than half its entries, use `make threat-data ALLOW_SHRINK=1` to bypass
only the shrink check.

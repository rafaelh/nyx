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
- it gives any reply other than success to a DNS or third-party connection.

In `nyx recon` the job is retried on the next run. A third-party call that fails this way is a
transient network failure, as a direct failure is today.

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
- `nyx ip`, `nyx cve` and `nyx setup --update-threat-data` say once in their human output that the
  relay was used, and name it in their `--json` envelope's `meta`.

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

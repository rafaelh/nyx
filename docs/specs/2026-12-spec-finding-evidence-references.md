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
  (HTTP, TLS or TCP port check), a DNS query to a resolver, or a request to a third-party source.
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

  Any key, token or other secret value in a URL is replaced by `****`.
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

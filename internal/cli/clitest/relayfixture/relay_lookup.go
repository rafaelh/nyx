// Package relayfixture checks how CLI commands use a loopback relay.
package relayfixture

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// The SOCKS5 relay as nyx ip sees it, through the harness with a fake relay in front of the ip
// world's loopback fakes. The helpers here are shared with the cve, threat-data and setup tests
// of the relay.

// Credentials the relay tests use: distinctive, so any piece of them in the output is found.
const (
	RelayUser = "relay-user-7Qx"
	RelayPass = "Pw-9f3kLq2Zx-relay"
)

// RelayRig is a fake SOCKS5 relay with a run's routes moved behind it. Every address a run is
// given (the resolver, each source's base URL, each target's dial) leads to the real fake only
// when the relay is asked for it; connected to directly, it reaches a counting canary instead.
type RelayRig struct {
	*egresstest.SOCKS5
	t *testing.T

	direct atomic.Int32 // connections and datagrams that reached a canary
	// dnsAddr is the resolver address runs are given, "" when behind was given no DNS fake.
	DnsAddr string
	// sources maps each source host to the host:port its base URL names: what the relay is asked
	// for when the source is called.
	Sources map[string]string
	// targetCanary is where every DialMap entry leads once the relay owns the route.
	targetCanary string
}

func New(t *testing.T) *RelayRig {
	t.Helper()
	r := &RelayRig{SOCKS5: egresstest.NewSOCKS5(t), t: t, Sources: map[string]string{}}
	r.targetCanary = r.tcpCanary()
	return r
}

// tcpCanary is a loopback listener that counts every connection it is sent.
func (r *RelayRig) tcpCanary() string {
	r.t.Helper()
	return egresstest.CountTCP(r.t, &r.direct)
}

func (r *RelayRig) dnsCanary() string {
	r.t.Helper()
	return egresstest.CountDNS(r.t, &r.direct, &r.direct)
}

// Behind moves h's routes behind the relay: the resolver (dns, when not nil), every source base
// URL and every DialMap entry. Call it once the world is set up, before the runs.
func (r *RelayRig) Behind(h *clitest.Harness, dns *egresstest.DNS) {
	r.t.Helper()
	if dns != nil {
		r.DnsAddr = r.dnsCanary()
		h.Egress.ResolverAddrs = []string{r.DnsAddr}
		r.Route(r.DnsAddr, dns.Addr)
	}
	for host, base := range h.Egress.SourceBaseURLs {
		u, err := url.Parse(base)
		if err != nil {
			r.t.Fatal(err)
		}
		canary := r.tcpCanary()
		r.Route(canary, u.Host)
		u.Host = canary
		h.Egress.SourceBaseURLs[host] = u.String()
		r.Sources[host] = canary
	}
	for dest, to := range h.Egress.DialMap {
		r.Route(dest, to)
		h.Egress.DialMap[dest] = r.targetCanary
	}
}

// Silent fails the test if anything reached a canary of the rig or of the harness: a
// connection that did not go through the relay.
func (r *RelayRig) Silent(h *clitest.Harness) {
	r.t.Helper()
	if n := r.direct.Load(); n != 0 {
		r.t.Errorf("%d connections bypassed the relay", n)
	}
	if h.Network() != 0 {
		r.t.Error("a network canary of the harness was hit")
	}
}

// SourceAddrs are the addresses the relay is asked for when a source is called.
func (r *RelayRig) SourceAddrs() []string {
	var out []string
	for _, a := range r.Sources {
		out = append(out, a)
	}
	return out
}

// OnlyTo fails the test unless every CONNECT the relay received was for one of allowed.
func (r *RelayRig) OnlyTo(allowed ...string) {
	r.t.Helper()
	for _, c := range r.Connects() {
		if !slices.Contains(allowed, c.Dest()) {
			r.t.Errorf("the relay was asked for %s (atyp %d), which is none of %v", c.Dest(), c.Atyp, allowed)
		}
	}
}

// relayNotes are the lines on stderr that mention the SOCKS5 relay.
func relayNotes(h *clitest.Harness) []string {
	var out []string
	for l := range strings.SplitSeq(h.Stderr.String(), "\n") {
		if strings.Contains(l, "SOCKS5 relay") {
			out = append(out, l)
		}
	}
	return out
}

// relayNote is the one line a lookup writes when it sent through the relay at addr.
func relayNote(addr string) string { return "note: sent through the SOCKS5 relay " + addr }

// CheckRelayNote fails the test unless stderr says once, and only once, that the run went
// through the relay at addr.
func CheckRelayNote(t *testing.T, h *clitest.Harness, addr string) {
	t.Helper()
	if got := relayNotes(h); !slices.Equal(got, []string{relayNote(addr)}) {
		t.Errorf("stderr's lines about the relay are %q, want the one %q\nstderr %q", got, relayNote(addr), h.Stderr.String())
	}
}

// NoRelayNote fails the test if stderr says anything about the relay.
func NoRelayNote(t *testing.T, h *clitest.Harness, why string) {
	t.Helper()
	if got := relayNotes(h); len(got) != 0 {
		t.Errorf("%s: stderr mentions the relay: %q", why, got)
	}
}

// everything is all a run wrote: stdout, stderr and every event.
func everything(h *clitest.Harness) string {
	return h.Stdout.String() + "\n" + h.Stderr.String() + "\n" + h.EventText()
}

// NoCredential fails the test if the run's output or events hold the relay's username or
// password, or the start of the password.
func NoCredential(t *testing.T, h *clitest.Harness) {
	t.Helper()
	all := everything(h)
	for _, s := range []string{RelayUser, RelayPass, RelayPass[:7]} {
		if strings.Contains(all, s) {
			t.Errorf("the output holds the relay credential %q", s)
		}
	}
}

// LooseEnvelope is a command's --json envelope read without assuming meta's keys: its data, and
// meta by key.
type LooseEnvelope struct {
	Raw  json.RawMessage // data as written: a list of records for nyx ip and nyx cve
	Meta map[string]json.RawMessage
	t    *testing.T
}

// loose parses stdout as one envelope with data and meta.
func Loose(h *clitest.Harness) LooseEnvelope {
	h.T.Helper()
	out := h.Stdout.String()
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		h.T.Fatalf("stdout is not one line of JSON: %q\nstderr %q", out, h.Stderr.String())
	}
	var top struct {
		Data json.RawMessage            `json:"data"`
		Meta map[string]json.RawMessage `json:"meta"`
	}
	if err := json.Unmarshal([]byte(out), &top); err != nil || top.Meta == nil {
		h.T.Fatalf("stdout is not an envelope with meta: %v\n%s", err, out)
	}
	return LooseEnvelope{Raw: top.Data, Meta: top.Meta, t: h.T}
}

// Data is the envelope's list of records. It fails the test when data is null or absent, which
// would otherwise read as an empty list.
func (e LooseEnvelope) Data() []json.RawMessage {
	e.t.Helper()
	var out []json.RawMessage
	if err := json.Unmarshal(e.Raw, &out); err != nil || out == nil {
		e.t.Fatalf("data is not a list: %v\n%s", err, e.Raw)
	}
	return out
}

// Relay is meta.relay as JSON: a quoted address, null, or "" when the key is absent.
func (e LooseEnvelope) Relay() string { return string(e.Meta["relay"]) }

// Quoted is s as a JSON string.
func Quoted(s string) string { return strconv.Quote(s) }

package cli_test

import (
	"io"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	mdns "github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// Helpers of the dns.* harness tests for recon, recon export, nyx cve and the threat-data update.

// dnsReconProcs are the default procedures with the given names, in registry order.
func dnsReconProcs(t *testing.T, names ...string) []run.Procedure {
	t.Helper()
	var out []run.Procedure
	for _, p := range defaultProcedureList() {
		for _, n := range names {
			if p.Name() == n {
				out = append(out, p)
			}
		}
	}
	if len(out) != len(names) {
		t.Fatalf("the default registry holds %d of the procedures %v", len(out), names)
	}
	return out
}

// dnsReconResolver is a resolver address on loopback that listens on one port for UDP and TCP
// and counts both. With an upstream, each TCP connection is carried to the upstream's TCP port,
// and UDP datagrams are counted and never answered, so only a query over TCP gets an answer.
// Without one, every TCP connection is closed at once.
type dnsReconResolver struct {
	Addr     string
	udp, tcp atomic.Int32
}

func newDNSReconResolver(t *testing.T, upstream string) *dnsReconResolver {
	t.Helper()
	pc, ln := egresstest.ListenPair(t)
	t.Cleanup(func() { pc.Close(); ln.Close() })
	r := &dnsReconResolver{Addr: pc.LocalAddr().String()}
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			r.udp.Add(1)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.tcp.Add(1)
			if upstream == "" {
				c.Close()
				continue
			}
			go dnsReconPipe(c, upstream)
		}
	}()
	return r
}

// dnsReconPipe carries c to upstream over TCP until either side closes.
func dnsReconPipe(c net.Conn, upstream string) {
	defer c.Close()
	u, err := net.Dial("tcp", upstream)
	if err != nil {
		return
	}
	defer u.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(u, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, u); done <- struct{}{} }()
	<-done
}

// hits is every datagram and connection the resolver received.
func (r *dnsReconResolver) hits() int { return int(r.udp.Load() + r.tcp.Load()) }

// dnsReconHostURL is base with its host replaced by host, keeping the port: a source base URL
// that only a resolver that answers host can reach.
func dnsReconHostURL(t *testing.T, base, host string) string {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = net.JoinHostPort(host, u.Port())
	return u.String()
}

// dnsReconOnce is a DNS server on loopback (UDP and TCP on one port) that answers the first A
// query for its host with 127.0.0.1 and every later one with SERVFAIL. An AAAA query for the
// host gets no records, and any other name is NXDOMAIN.
type dnsReconOnce struct {
	Addr string
	host string

	mu      sync.Mutex
	aserved int
}

func newDNSReconOnce(t *testing.T, host string) *dnsReconOnce {
	t.Helper()
	d := &dnsReconOnce{host: dnsname.Normalise(host)}
	pc, ln := egresstest.ListenPair(t)
	for _, srv := range []*mdns.Server{
		{PacketConn: pc, Handler: mdns.HandlerFunc(d.serve)},
		{Listener: ln, Handler: mdns.HandlerFunc(d.serve)},
	} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go func() { _ = srv.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	d.Addr = pc.LocalAddr().String()
	return d
}

func (d *dnsReconOnce) serve(w mdns.ResponseWriter, r *mdns.Msg) {
	m := new(mdns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	q := r.Question[0]
	switch {
	case dnsname.Normalise(q.Name) != d.host:
		m.Rcode = mdns.RcodeNameError
	case q.Qtype == mdns.TypeA:
		d.mu.Lock()
		d.aserved++
		first := d.aserved == 1
		d.mu.Unlock()
		if !first {
			m.Rcode = mdns.RcodeServerFailure
			break
		}
		m.Answer = append(m.Answer, &mdns.A{
			Hdr: mdns.RR_Header{Name: mdns.Fqdn(d.host), Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   net.IPv4(127, 0, 0, 1),
		})
	}
	_ = w.WriteMsg(m)
}

// aQueries is how many A queries for the host the server received.
func (d *dnsReconOnce) aQueries() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.aserved
}

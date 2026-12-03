package lookup_test

import (
	"net"
	"sync"
	"testing"

	mdns "github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
)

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

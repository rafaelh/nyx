package egress

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sync"

	"github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
)

// dialSourceResolved is the third-party transport's dial function when dns.resolvers or
// dns.tcp_only is set and there is no relay: the source's or broker's hostname is resolved
// through nyx's resolver (the DNS rate, the rotation, TCP-only and the refusal rule all apply)
// instead of this machine's. Third-party addresses get no guard: there is no non-public check
// and no DialMap.
func (e *Egress) dialSourceResolved(ctx context.Context, network, hostport string, n *connNote) (net.Conn, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		n.setTried()
		return e.dialDirect(ctx, network, hostport)
	}
	addrs, err := e.lookupSource(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, a := range addrs {
		n.setTried()
		start := e.opts.Now()
		conn, err := e.dialDirect(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
		n.failed = append(n.failed, dialFailure{start: start, err: err})
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

// dialFunc is the signature of http.Transport.DialContext.
type dialFunc func(ctx context.Context, network, hostport string) (net.Conn, error)

// mapLocalhost is dial with a host of localhost dialled as 127.0.0.1, which a broker's localhost
// stands for without a lookup.
func mapLocalhost(dial noteDial) noteDial {
	return func(ctx context.Context, network, hostport string, n *connNote) (net.Conn, error) {
		return dial(ctx, network, localhostAsIP(hostport), n)
	}
}

// localhostAsIP is hostport with a host of localhost replaced by 127.0.0.1.
func localhostAsIP(hostport string) string {
	host, port, err := net.SplitHostPort(hostport)
	if err == nil && isLocalhost(host) {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return hostport
}

// isLocalhost reports whether host is localhost, in any case and with or without a trailing dot.
func isLocalhost(host string) bool { return dnsname.Normalise(host) == "localhost" }

// hasLocalhostBroker reports whether any broker's host is localhost.
func hasLocalhostBroker(brokers map[string]*url.URL) bool {
	for _, b := range brokers {
		if isLocalhost(b.Hostname()) {
			return true
		}
	}
	return false
}

// lookupSource asks for host's A and AAAA records in parallel and returns its IPv4 addresses
// followed by its IPv6 ones, each in answer order. It fails only when neither family gave an
// address: with a lookup error if there was one, otherwise as a name that was not found.
func (e *Egress) lookupSource(ctx context.Context, host string) ([]netip.Addr, error) {
	type answer struct {
		addrs []netip.Addr
		err   error
	}
	var got [2]answer
	var wg sync.WaitGroup
	r := &resolver{e: e}
	for i, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		wg.Go(func() {
			res, err := r.Query(ctx, host, qtype)
			switch {
			case err != nil:
				got[i].err = err
			case res.RCode == RCodeNXDomain:
			case res.RCode != RCodeSuccess:
				got[i].err = fmt.Errorf("dns query %s %s: %s", host, dns.TypeToString[qtype], dns.RcodeToString[res.RCode])
			default:
				for _, a := range res.Addrs() {
					if a.Is4() == (qtype == dns.TypeA) {
						got[i].addrs = append(got[i].addrs, a)
					}
				}
			}
		})
	}
	wg.Wait()
	if addrs := slices.Concat(got[0].addrs, got[1].addrs); len(addrs) > 0 {
		return addrs, nil
	}
	for _, a := range got {
		if a.err != nil {
			return nil, a.err
		}
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

package egress

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
)

// Expose query types without leaking the DNS library into procedures.
const (
	TypeA     = dns.TypeA
	TypeAAAA  = dns.TypeAAAA
	TypeCNAME = dns.TypeCNAME
	TypePTR   = dns.TypePTR
	TypeTXT   = dns.TypeTXT
	TypeMX    = dns.TypeMX
	TypeNS    = dns.TypeNS
	TypeSOA   = dns.TypeSOA
	TypeCAA   = dns.TypeCAA
	TypeSRV   = dns.TypeSRV
	TypeDS    = dns.TypeDS
)

// DNS response codes returned in DNSResult.RCode.
const (
	RCodeSuccess  = dns.RcodeSuccess
	RCodeServFail = dns.RcodeServerFailure
	RCodeNXDomain = dns.RcodeNameError
)

// Answer is one record of a DNS answer.
type Answer struct {
	Name, Type, Value string
	TTL               uint32
}

// CNAME links an alias Name to Target.
type CNAME struct{ Name, Target string }

// DNSResult preserves NXDOMAIN/NODATA/SERVFAIL as DNS responses. Only failure to receive a
// response returns an error.
type DNSResult struct {
	RCode   int
	Answers []Answer // CNAME records are reported in CNAMEs, not here (unless CNAME was queried)
	// CNAMEs retains the answer chain even for NXDOMAIN/NODATA, exposing dangling aliases.
	CNAMEs []CNAME
}

// Addrs extracts normalised A/AAAA answers (ipaddr.Parse) and ignores invalid address values.
func (r DNSResult) Addrs() []netip.Addr {
	var out []netip.Addr
	for _, a := range r.Answers {
		if a.Type != "A" && a.Type != "AAAA" {
			continue
		}
		if addr, ok := ipaddr.Parse(a.Value); ok {
			out = append(out, addr)
		}
	}
	return out
}

// Resolver exposes fixed public DNS queries without zone transfers.
type Resolver interface {
	Query(ctx context.Context, name string, qtype uint16) (DNSResult, error)
}

type resolver struct {
	e       *Egress
	timeout time.Duration // per resolver attempt; zero uses Options.DNSTimeout
}

func (r *resolver) Query(ctx context.Context, name string, qtype uint16) (res DNSResult, err error) {
	defer func() { noteRelay(ctx, err) }()
	if qtype == dns.TypeAXFR || qtype == dns.TypeIXFR {
		return DNSResult{}, errors.New("zone transfers are not permitted")
	}
	if err := r.e.relayLatched(socksDest{}); err != nil {
		return DNSResult{}, err
	}
	if err := wait(ctx, r.e.dnsLim); err != nil {
		return DNSResult{}, err
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = true

	timeout := cmp.Or(r.timeout, r.e.opts.DNSTimeout)
	addrs := r.e.opts.ResolverAddrs
	start := int(r.e.rr.Add(1)) % len(addrs)
	var last *dns.Msg
	var lastErr, lastRelayErr error
	refused := 0    // resolvers the relay refused (0x02) a connection to
	dnsRefused := 0 // resolvers that answered REFUSED, counted only for configured resolvers
	for i := range addrs {
		addr := addrs[(start+i)%len(addrs)]
		resp, err := r.e.ask(ctx, m, addr, timeout)
		if err != nil {
			if ctx.Err() != nil {
				return DNSResult{}, ctx.Err()
			}
			if errors.Is(err, ErrRelayUnusable) {
				return DNSResult{}, err
			}
			if relayFault(err) != nil {
				lastRelayErr = err
				if relayNotAllowed(err) {
					refused++
				}
			}
			lastErr = err
			continue
		}
		if resp.Rcode == dns.RcodeRefused && r.e.opts.ConfiguredResolvers {
			dnsRefused++
			continue
		}
		if resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
			last = resp
			continue
		}
		return toResult(resp, qtype), nil
	}
	if last != nil {
		return toResult(last, qtype), nil
	}
	if refused == len(addrs) {
		return DNSResult{}, r.e.opts.Relay.setDown(&RelayError{
			Relay: r.e.opts.Relay.Addr(), Kind: ErrRelayUnusable,
			msg: fmt.Sprintf("the SOCKS5 relay %s refuses connections to the resolvers %s", r.e.opts.Relay, strings.Join(addrs, ", ")),
		})
	}
	if lastRelayErr != nil {
		lastErr = lastRelayErr
	}
	if dnsRefused > 0 {
		return DNSResult{}, allRefused(name, qtype, addrs, lastErr)
	}
	return DNSResult{}, fmt.Errorf("dns query %s %s: %w", name, dns.TypeToString[qtype], lastErr)
}

// relayNotAllowed reports whether err is the relay replying "not allowed by ruleset" (0x02).
func relayNotAllowed(err error) bool {
	f := relayFault(err)
	return f != nil && f.HasReply && f.Reply == repNotAllowed
}

// allRefused is the error of a query that no configured resolver answered, when at least one
// answered REFUSED. lastErr, when not nil, is the last failure to reach a resolver.
func allRefused(name string, qtype uint16, addrs []string, lastErr error) error {
	msg := fmt.Sprintf("dns query %s %s: every resolver refused or gave no answer (%s)", name, dns.TypeToString[qtype], strings.Join(addrs, ", "))
	if lastErr == nil {
		return errors.New(msg)
	}
	if relayNotAllowed(lastErr) {
		// The relay said "not allowed" to a resolver: that is a refusal, as it is for a target.
		lastErr = &refusedError{lastErr}
	}
	return fmt.Errorf("%s: %w", msg, lastErr)
}

// refusedError is a relay error for a resolver the relay refused (0x02), which also counts as
// ErrRelayRefused.
type refusedError struct{ error }

func (e *refusedError) Unwrap() []error { return []error{e.error, ErrRelayRefused} }

// ask sends m to the resolver at addr: directly over UDP, falling back to TCP for a truncated
// answer, or, under a relay, over TCP through it, or, under dns.tcp_only, directly over TCP.
func (e *Egress) ask(ctx context.Context, m *dns.Msg, addr string, timeout time.Duration) (*dns.Msg, error) {
	if e.opts.Relay != nil {
		return e.askViaRelay(ctx, m, addr, timeout)
	}
	if e.dnsPool != nil {
		return e.askDirectTCP(ctx, m, addr, timeout)
	}
	resp, err := e.exchange(ctx, &dns.Client{Timeout: timeout}, m, addr)
	if err == nil && resp.Truncated {
		resp, err = e.exchange(ctx, &dns.Client{Net: "tcp", Timeout: timeout}, m, addr)
	}
	return resp, err
}

// exchange closes the connection on cancellation to interrupt blocked DNS reads immediately.
// The library otherwise uses context only to shorten deadlines and would wait until its
// timeout. It records the query when ctx records DNS queries.
func (e *Egress) exchange(ctx context.Context, c *dns.Client, m *dns.Msg, addr string) (*dns.Msg, error) {
	logging := sinkOf(ctx) != nil
	tcp := c.Net == "tcp"
	var rec RequestRecord
	if logging {
		rec = e.dnsQuery(m, addr, cmp.Or(c.Net, "udp"))
	}
	start := e.opts.Now()
	conn, err := c.DialContext(ctx, addr)
	if err != nil {
		if logging && tcp {
			rec.SentAt, rec.Outcome = start, connectOutcome(err)
			recordDNS(ctx, rec, nil)
		}
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if logging {
		rec.Local = conn.LocalAddr().String()
		if tcp {
			rec.OpenedAt = e.opts.Now()
		}
		rec.SentAt = e.opts.Now()
	}
	resp, _, err := c.ExchangeWithConnContext(ctx, m, conn)
	if logging {
		recordDNS(ctx, rec, err)
	}
	return resp, err
}

// askViaRelay asks the resolver at addr over a TCP connection through the relay: an idle one
// the session holds for that resolver or a new one. See askPooled.
func (e *Egress) askViaRelay(ctx context.Context, m *dns.Msg, addr string, timeout time.Duration) (*dns.Msg, error) {
	return e.askPooled(ctx, e.opts.Relay.pool, m, addr, timeout, func(ctx context.Context, n *connNote) (net.Conn, error) {
		return e.dialSource(ctx, "", addr, n)
	})
}

// askDirectTCP asks the resolver at addr over a TCP connection dialled directly: an idle one the
// Egress holds for that resolver or a new one. See askPooled.
func (e *Egress) askDirectTCP(ctx context.Context, m *dns.Msg, addr string, timeout time.Duration) (*dns.Msg, error) {
	return e.askPooled(ctx, e.dnsPool, m, addr, timeout, func(ctx context.Context, n *connNote) (net.Conn, error) {
		n.setTried()
		return e.dialDirect(ctx, "tcp", addr)
	})
}

// askPooled asks the resolver at addr over TCP on an idle connection from pool or one dial
// opens. A connection that gave a clean answer goes back to the pool; one that failed is closed.
// When a reused connection fails, other than by running out of time, the query is retried once
// on a new one, as the resolver may simply have closed it while it was idle. Only that new
// connection's failure is the resolver's. Each attempt is a recorded query.
func (e *Egress) askPooled(ctx context.Context, pool *dnsPool, m *dns.Msg, addr string, timeout time.Duration,
	dial func(context.Context, *connNote) (net.Conn, error),
) (*dns.Msg, error) {
	c := &dns.Client{Net: "tcp", Timeout: timeout}
	idle, err := pool.checkout(addr)
	if err != nil {
		return nil, err
	}
	if idle != nil {
		resp, err := e.exchangeConn(ctx, c, m, idle, addr)
		if err == nil {
			pool.checkin(addr, idle)
			return resp, nil
		}
		_ = idle.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if timedOut(err) {
			return nil, err
		}
	}
	var note connNote
	start := e.opts.Now()
	raw, err := dial(ctx, &note)
	if err != nil {
		if note.tried && sinkOf(ctx) != nil {
			rec := e.dnsQuery(m, addr, "tcp")
			rec.Local, rec.SentAt, rec.Outcome = note.local, start, connectOutcome(err)
			recordDNS(ctx, rec, nil)
		}
		return nil, err
	}
	conn := &openedConn{Conn: raw, openedAt: e.opts.Now()}
	resp, err := e.exchangeConn(ctx, c, m, conn, addr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	pool.checkin(addr, conn)
	return resp, nil
}

// exchangeConn asks one question on conn, a TCP connection to the resolver at addr, and records
// the query. Cancelling ctx closes conn, which ends a blocked read at once and gives ctx's error.
func (e *Egress) exchangeConn(ctx context.Context, c *dns.Client, m *dns.Msg, conn net.Conn, addr string) (*dns.Msg, error) {
	logging := sinkOf(ctx) != nil
	var rec RequestRecord
	if logging {
		rec = e.dnsQuery(m, addr, "tcp")
		rec.Local, rec.OpenedAt, rec.SentAt = conn.LocalAddr().String(), openedAtOf(conn), e.opts.Now()
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	resp, _, err := c.ExchangeWithConnContext(ctx, m, &dns.Conn{Conn: conn})
	ended := !stop()
	if ended {
		resp, err = nil, ctx.Err()
	}
	if logging {
		recordDNS(ctx, rec, err) // a query its deadline ended is no answer; a cancelled one is not recorded
	}
	if ended {
		return nil, err
	}
	return resp, err
}

func toResult(m *dns.Msg, qtype uint16) DNSResult {
	res := DNSResult{RCode: m.Rcode}
	if m.Rcode == dns.RcodeRefused {
		res.RCode = dns.RcodeServerFailure
	}
	for _, rr := range m.Answer {
		h := rr.Header()
		if cn, ok := rr.(*dns.CNAME); ok {
			res.CNAMEs = append(res.CNAMEs, CNAME{Name: dnsname.Normalise(h.Name), Target: dnsname.Normalise(cn.Target)})
			if qtype != dns.TypeCNAME {
				continue
			}
		}
		res.Answers = append(res.Answers, Answer{
			Name: dnsname.Normalise(h.Name), Type: dns.TypeToString[h.Rrtype], Value: rdata(rr), TTL: h.Ttl,
		})
	}
	return res
}

func rdata(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.A:
		return v.A.String()
	case *dns.AAAA:
		return v.AAAA.String()
	case *dns.CNAME:
		return dnsname.Normalise(v.Target)
	case *dns.NS:
		return dnsname.Normalise(v.Ns)
	case *dns.PTR:
		return dnsname.Normalise(v.Ptr)
	case *dns.TXT:
		return strings.Join(v.Txt, "")
	case *dns.SOA:
		return dnsname.Normalise(v.Ns) + " " + mailbox(v.Mbox)
	case *dns.MX:
		return dnsname.MXValue(v.Preference, v.Mx)
	case *dns.SRV:
		return dnsname.SRVValue(v.Priority, v.Weight, v.Port, v.Target)
	}
	parts := strings.SplitN(rr.String(), "\t", 5)
	if len(parts) == 5 {
		return parts[4]
	}
	return rr.String()
}

// mailbox converts an SOA responsible-person name to email form. The first unescaped dot
// becomes @; escaped local-part dots stay dots, as in john.doe@example.com.
func mailbox(mbox string) string {
	mbox = strings.TrimSuffix(mbox, ".")
	i, end := dns.NextLabel(mbox, 0)
	if end {
		return strings.ReplaceAll(mbox, `\.`, ".")
	}
	return strings.ReplaceAll(mbox[:i-1], `\.`, ".") + "@" + strings.ToLower(mbox[i:])
}

package egress

import (
	"net"
	"slices"
	"sync"
	"time"
)

// dnsIdleLimit is how long a pooled DNS connection may sit idle before it is dropped, and
// dnsIdleMax how many idle connections are kept for one resolver.
const (
	dnsIdleLimit = 10 * time.Second
	dnsIdleMax   = 4
)

// dnsPool holds the idle TCP connections to DNS resolvers that gave a clean answer, by resolver
// address: the relay session's, through the relay, and an Egress's own under dns.tcp_only, direct.
type dnsPool struct {
	// now is the clock the idle limit reads; tests replace it.
	now func() time.Time

	mu   sync.Mutex
	down error                 // once set, nothing is kept and checkout returns it
	idle map[string][]idleConn // by resolver address
}

// idleConn is a connection to a resolver that gave a clean answer.
type idleConn struct {
	conn net.Conn
	at   time.Time
}

func newDNSPool() *dnsPool {
	return &dnsPool{now: time.Now, idle: map[string][]idleConn{}}
}

// checkout takes an idle connection to the resolver at key, dropping any that has been idle
// too long. It returns nil, nil when there is none, and the pool's error once it has been stopped.
func (p *dnsPool) checkout(key string) (net.Conn, error) {
	p.mu.Lock()
	if p.down != nil {
		err := p.down
		p.mu.Unlock()
		return nil, err
	}
	now := p.now()
	var stale []net.Conn
	list := slices.DeleteFunc(p.idle[key], func(ic idleConn) bool {
		old := now.Sub(ic.at) > dnsIdleLimit
		if old {
			stale = append(stale, ic.conn)
		}
		return old
	})
	var got net.Conn
	if n := len(list); n > 0 {
		got, list = list[n-1].conn, list[:n-1]
	}
	if len(list) == 0 {
		delete(p.idle, key)
	} else {
		p.idle[key] = list
	}
	p.mu.Unlock()
	closeAll(stale)
	return got, nil
}

// checkin keeps conn, which gave a clean answer, for the resolver at key. A connection beyond
// the idle limit for that resolver, or one returned once the pool is stopped, is closed.
func (p *dnsPool) checkin(key string, conn net.Conn) {
	p.mu.Lock()
	if p.down != nil || len(p.idle[key]) >= dnsIdleMax {
		p.mu.Unlock()
		_ = conn.Close()
		return
	}
	p.idle[key] = append(p.idle[key], idleConn{conn: conn, at: p.now()})
	p.mu.Unlock()
}

// drop closes every idle connection. The pool stays usable.
func (p *dnsPool) drop() {
	p.mu.Lock()
	conns := p.takeLocked()
	p.mu.Unlock()
	closeAll(conns)
}

// halt makes the pool keep no connection and checkout return err, and returns the idle
// connections it held, for the caller to close.
func (p *dnsPool) halt(err error) []net.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down == nil {
		p.down = err
	}
	return p.takeLocked()
}

func (p *dnsPool) takeLocked() []net.Conn {
	var out []net.Conn
	for _, list := range p.idle {
		for _, ic := range list {
			out = append(out, ic.conn)
		}
	}
	clear(p.idle)
	return out
}

func closeAll(conns []net.Conn) {
	for _, c := range conns {
		_ = c.Close()
	}
}

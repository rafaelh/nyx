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

	mu      sync.Mutex
	down    error                 // once set, nothing is kept and checkout returns it
	stopped bool                  // once set, nothing is kept
	idle    map[string][]idleConn // by resolver address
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
	list, stale := p.freshLocked(key)
	var got net.Conn
	if n := len(list); n > 0 {
		got, list = list[n-1].conn, list[:n-1]
	}
	p.storeLocked(key, list)
	p.mu.Unlock()
	closeAll(stale)
	return got, nil
}

// checkin keeps conn, which gave a clean answer, for the resolver at key, dropping any that has
// been idle too long. A connection beyond the idle limit for that resolver, or one returned once
// the pool is stopped or halted, is closed.
func (p *dnsPool) checkin(key string, conn net.Conn) {
	p.mu.Lock()
	if p.down != nil || p.stopped {
		p.mu.Unlock()
		_ = conn.Close()
		return
	}
	list, stale := p.freshLocked(key)
	if len(list) >= dnsIdleMax {
		stale = append(stale, conn)
	} else {
		list = append(list, idleConn{conn: conn, at: p.now()})
	}
	p.storeLocked(key, list)
	p.mu.Unlock()
	closeAll(stale)
}

// freshLocked gives the idle connections to the resolver at key that may still be used, and
// removes those idle too long, which it gives separately for the caller to close once the lock
// is released. The caller stores the list it keeps with storeLocked.
func (p *dnsPool) freshLocked(key string) (list []idleConn, stale []net.Conn) {
	now := p.now()
	list = slices.DeleteFunc(p.idle[key], func(ic idleConn) bool {
		old := now.Sub(ic.at) > dnsIdleLimit
		if old {
			stale = append(stale, ic.conn)
		}
		return old
	})
	return list, stale
}

func (p *dnsPool) storeLocked(key string, list []idleConn) {
	if len(list) == 0 {
		delete(p.idle, key)
	} else {
		p.idle[key] = list
	}
}

// stop closes every idle connection and keeps none from then on, so one returned later, such as
// by a query that was in flight, is closed. checkout still works and finds nothing idle.
func (p *dnsPool) stop() {
	p.mu.Lock()
	p.stopped = true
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

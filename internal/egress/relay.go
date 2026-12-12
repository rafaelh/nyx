package egress

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/rafaelh/nyx/internal/config"
)

// Sentinels a *RelayError wraps. ErrRelayAuth also wraps ErrRelayUnusable.
var (
	// ErrRelayUnusable means the relay can't carry any traffic: it couldn't be reached, didn't
	// accept the connection, failed the SOCKS5 handshake, demanded credentials nyx wasn't
	// given, or refused a third-party hostname's address type. The command stops sending.
	ErrRelayUnusable = errors.New("the SOCKS5 relay is unusable")
	// ErrRelayAuth means the relay rejected nyx's credentials.
	ErrRelayAuth = errors.New("the SOCKS5 relay rejected the credentials")
	// ErrRelayRefused means the relay replied "not allowed by ruleset" (0x02) to a CONNECT.
	ErrRelayRefused = errors.New("the SOCKS5 relay refused the connection")
	// ErrRelayNoIPv6 means the relay doesn't support IPv6 destinations (0x08 to an IPv6 target).
	ErrRelayNoIPv6 = errors.New("the SOCKS5 relay doesn't support IPv6")
	// ErrRelayFailed means the relay failed one connection: a general failure, an unsupported
	// command, a reply nyx doesn't otherwise handle, or a close without a reply.
	ErrRelayFailed = errors.New("the SOCKS5 relay failed the connection")
)

// RelayError is a failure nyx attributes to the SOCKS5 relay. It is never a port state or a
// negative answer. Its message names the relay and, when there is one, the destination and the
// reply; it never holds the username or password.
type RelayError struct {
	Relay netip.AddrPort
	Dest  string // the CONNECT destination, host:port; "" for a failure before CONNECT
	// Reply is the CONNECT reply code when HasReply is set.
	Reply    byte
	HasReply bool
	Kind     error // one of the sentinels above
	Err      error // the underlying error, if any

	msg string // the whole message, when the generic wording doesn't fit
}

func (e *RelayError) Error() string {
	if e.msg != "" {
		return e.msg
	}
	relay := "the SOCKS5 relay " + e.Relay.String()
	why := ""
	switch {
	case e.HasReply:
		why = replyText(e.Reply)
	case e.Err != nil:
		why = e.Err.Error()
	}
	to := ""
	if e.Dest != "" {
		to = " to " + e.Dest
	}
	switch {
	case errors.Is(e.Kind, ErrRelayUnusable):
		return relay + " is unusable: " + cmp.Or(why, "it failed")
	case errors.Is(e.Kind, ErrRelayAuth):
		return relay + " rejected the credentials"
	case errors.Is(e.Kind, ErrRelayRefused):
		return relay + " refused the connection" + to + ": " + cmp.Or(why, "not allowed")
	case errors.Is(e.Kind, ErrRelayNoIPv6):
		if why != "" {
			why = ": " + why
		}
		return relay + " doesn't support IPv6, so it can't connect" + to + why
	}
	return relay + " failed the connection" + to + ": " + cmp.Or(why, "it failed")
}

// Unwrap gives the sentinel (and, for an auth failure, ErrRelayUnusable) and the cause.
func (e *RelayError) Unwrap() []error {
	var out []error
	if e.Kind != nil {
		out = append(out, e.Kind)
	}
	if errors.Is(e.Kind, ErrRelayAuth) {
		out = append(out, ErrRelayUnusable)
	}
	if e.Err != nil {
		out = append(out, e.Err)
	}
	return out
}

// relayFault is the *RelayError in err's chain, or nil. Every error that wraps one of the
// sentinels is one.
func relayFault(err error) *RelayError {
	re, _ := errors.AsType[*RelayError](err)
	return re
}

// IsRelayError reports whether err is a failure egress attributes to the SOCKS5 relay.
func IsRelayError(err error) bool { return relayFault(err) != nil }

// connOutcome is what the relay's answer to a target connection says about the target.
type connOutcome int

const (
	outcomeRefused     connOutcome = iota + 1 // reply 0x05: the port is closed
	outcomeTimeout                            // reply 0x06, or no reply within the connect timeout
	outcomeUnreachable                        // reply 0x03 or 0x04
)

// relayVerdict is the relay's answer to a target CONNECT that describes the target, not the
// relay: a refused connection, an expired TTL, an unreachable network or host, or no reply in
// time. The clients turn it into a port state or a missing service.
type relayVerdict struct {
	relay    netip.AddrPort
	dest     string
	outcome  connOutcome
	reply    byte
	hasReply bool
}

func (v *relayVerdict) Error() string {
	what := "gave no reply within the connect timeout"
	if v.hasReply {
		what = "replied " + replyText(v.reply)
	}
	return fmt.Sprintf("the SOCKS5 relay %s %s to the connection to %s", v.relay, what, v.dest)
}

// relayOutcome turns a target connection's relay answer into the outcome every client reports:
// ok is false when err is not one (a relay fault, a direct error or nothing).
func relayOutcome(err error) (connOutcome, bool) {
	if v, ok := errors.AsType[*relayVerdict](err); ok {
		return v.outcome, true
	}
	return 0, false
}

// replyOutcome is what the CONNECT reply rep says about the target: ok is false for a reply that
// says nothing about it.
func replyOutcome(rep byte) (connOutcome, bool) {
	switch rep {
	case repRefused:
		return outcomeRefused, true
	case repTTLExpired:
		return outcomeTimeout, true
	case repNetUnreachable, repHostUnreachable:
		return outcomeUnreachable, true
	}
	return 0, false
}

// noServiceReason is the NoService reason an outcome reports for HTTP and TLS: what a direct
// refusal, timeout and remote host-unreachable report.
func (o connOutcome) noServiceReason() string {
	switch o {
	case outcomeRefused:
		return NoServiceRefused
	case outcomeTimeout:
		return NoServiceTimeout
	case outcomeUnreachable:
	}
	return NoServiceOther
}

// Relay is one command run's session with a configured SOCKS5 relay. It holds the latches
// that stop sending when the relay is unusable or doesn't support IPv6, and the idle DNS
// connections. Egresses built from the same Options share it.
type Relay struct {
	cfg    config.Relay
	onDown func(error)
	// pool holds the idle DNS connections through the relay.
	pool *dnsPool
	// dialTCP opens the connection to the relay; tests replace it.
	dialTCP relayDialer

	mu     sync.Mutex
	down   error
	noIPv6 bool
}

// NewRelay starts a session with the relay cfg names. onDown, if not nil, is called once, with
// the error, when the relay first proves unusable.
func NewRelay(cfg config.Relay, onDown func(error)) *Relay {
	return &Relay{cfg: cfg, onDown: onDown, pool: newDNSPool(), dialTCP: dialRelay}
}

// Addr is the relay's address; the zero AddrPort for no relay.
func (r *Relay) Addr() netip.AddrPort {
	if r == nil {
		return netip.AddrPort{}
	}
	return r.cfg.Addr
}

// String is the relay's normalised address, as config.Relay.String gives it; "" for no relay.
func (r *Relay) String() string {
	if r == nil {
		return ""
	}
	return r.cfg.String()
}

// Down is the error that made the relay unusable, or nil while it is usable (or there is no
// relay).
func (r *Relay) Down() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.down
}

// Close closes the idle DNS connections the session holds, and from then on it keeps none: one a
// query in flight returns, or a later query opens, is closed once it has answered. The session
// stays usable. Closing no relay does nothing.
func (r *Relay) Close() {
	if r == nil {
		return
	}
	r.pool.stop()
}

// setDown latches err as the reason the relay is unusable, unless one is already latched, and
// returns the latched error. The first call also drops the idle connections and calls onDown.
func (r *Relay) setDown(err error) error {
	r.mu.Lock()
	first := r.down == nil
	if first {
		r.down = err
	}
	cur := r.down
	var conns []net.Conn
	if first {
		// Under r.mu, so a later setDown returns only once the pool has stopped. A checkout reads
		// only the pool's own latch, so one racing this call may still take an idle connection.
		conns = r.pool.halt(cur)
	}
	r.mu.Unlock()
	if first {
		closeAll(conns)
		if r.onDown != nil {
			r.onDown(cur)
		}
	}
	return cur
}

// setNoIPv6 latches that the relay doesn't support IPv6 destinations.
func (r *Relay) setNoIPv6() {
	r.mu.Lock()
	r.noIPv6 = true
	r.mu.Unlock()
}

func (r *Relay) ipv6Refused() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.noIPv6
}

// latched is the error that says nothing can be sent to d: the relay is down, or d is an IPv6
// target and the relay has said it doesn't support IPv6. It is nil while d can be tried.
func (r *Relay) latched(d socksDest) error {
	if err := r.Down(); err != nil {
		return err
	}
	if d.target && d.ipv6() && r.ipv6Refused() {
		return &RelayError{Relay: r.cfg.Addr, Dest: d.String(), Kind: ErrRelayNoIPv6}
	}
	return nil
}

// dial opens a connection to d through the relay. Nothing is sent once the relay is down, or,
// for an IPv6 target, once the relay has said it doesn't support IPv6. A relay that proves
// unusable goes down with the error returned.
//
// It tells n, if it is not nil, whether it tried a connection and from which of nyx's addresses.
func (r *Relay) dial(ctx context.Context, timeout time.Duration, d socksDest, n *connNote) (net.Conn, error) {
	if err := r.latched(d); err != nil {
		return nil, err
	}
	n.setTried()
	conn, err := socksOpen(ctx, r.cfg, d, timeout, r.dialTCP, n)
	if err == nil {
		return conn, nil
	}
	if cf, ok := errors.AsType[*connectFailure](err); ok {
		err = r.connectError(d, cf)
	}
	if errors.Is(err, ErrRelayUnusable) {
		return nil, r.setDown(err)
	}
	return nil, err
}

// connectError says what a CONNECT the relay didn't accept means for d. A target's answers that
// describe the target become a *relayVerdict; the relay's own faults become a *RelayError. For
// anything but a target, every answer is a failure of that connection, except that a relay
// that can't take a hostname can't carry the sources' calls at all.
func (r *Relay) connectError(d socksDest, cf *connectFailure) error {
	dest := d.String()
	fail := func(kind error) *RelayError {
		re := &RelayError{Relay: r.cfg.Addr, Dest: dest, Kind: kind, Reply: cf.rep, HasReply: cf.hasRep}
		if !cf.hasRep {
			re.Err = cf
		}
		return re
	}
	verdict := func(o connOutcome) error {
		return &relayVerdict{relay: r.cfg.Addr, dest: dest, outcome: o, reply: cf.rep, hasReply: cf.hasRep}
	}
	switch {
	case !cf.hasRep && cf.timedOut && d.target:
		return verdict(outcomeTimeout)
	case !cf.hasRep:
		return fail(ErrRelayFailed)
	case cf.rep == repAddrNotSupported && d.host != "":
		return &RelayError{Relay: r.cfg.Addr, Dest: dest, Kind: ErrRelayUnusable,
			Err: fmt.Errorf("it replied %s to the connection to %s, so it can't carry connections by hostname", replyText(cf.rep), dest)}
	case !d.target:
		return fail(ErrRelayFailed)
	}
	if o, ok := replyOutcome(cf.rep); ok {
		return verdict(o)
	}
	switch cf.rep {
	case repNotAllowed:
		return fail(ErrRelayRefused)
	case repAddrNotSupported:
		if d.ipv6() {
			r.setNoIPv6()
			return fail(ErrRelayNoIPv6)
		}
	}
	return fail(ErrRelayFailed)
}

// RelayRecorder collects the relay errors egress returns while serving one job, and the requests
// it makes.
type RelayRecorder struct {
	mu    sync.Mutex
	first error // the first relay error
	other error // the first relay error that doesn't wrap ErrRelayNoIPv6

	reqs   []RequestRecord // the requests made, in order (see Requests)
	reqIDs map[string]bool
}

type recorderKey struct{}

// WithRelayRecorder returns a context whose egress calls record relay errors, and the requests
// they make, in the returned recorder.
func WithRelayRecorder(ctx context.Context) (context.Context, *RelayRecorder) {
	rec := &RelayRecorder{}
	return context.WithValue(ctx, recorderKey{}, rec), rec
}

// noteRelay records err in ctx's recorder when it is a relay error. A client method defers it
// with the error it returns.
func noteRelay(ctx context.Context, err error) {
	if !IsRelayError(err) {
		return
	}
	if rec, ok := ctx.Value(recorderKey{}).(*RelayRecorder); ok {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		if rec.first == nil {
			rec.first = err
		}
		if rec.other == nil && !errors.Is(err, ErrRelayNoIPv6) {
			rec.other = err
		}
	}
}

// Err is the first relay error recorded that doesn't wrap ErrRelayNoIPv6, or, when every one
// does, the first of those; nil when none was recorded.
func (r *RelayRecorder) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.other != nil {
		return r.other
	}
	return r.first
}

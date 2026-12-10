package cli

import (
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
)

// netSession is a command's network session: its relay session, when a relay is set, and the
// Egress built on it, which under dns.tcp_only without a relay holds the pool of idle TCP
// connections to the resolvers. The command closes it once, when it has finished sending.
type netSession struct {
	opts  egress.Options
	relay *egress.Relay
	eg    *egress.Egress
}

// openNetwork starts the session of n's relay, when one is set, and gives base n's dns and
// sources settings and that relay. onDown, which may be nil, is called once when the relay proves
// unusable.
func openNetwork(base egress.Options, n config.Network, onDown func(error)) *netSession {
	s := &netSession{opts: base.WithDNS(n.DNS).WithSources(n.Sources)}
	if n.Relay.Set() {
		s.relay = egress.NewRelay(n.Relay, onDown)
	}
	s.opts.Relay = s.relay
	return s
}

// Options are the options the session's Egress is built from, for a caller that builds another
// Egress on the same relay, such as a per-address probe.
func (s *netSession) Options() egress.Options { return s.opts }

// Relay is the session's relay, nil without one.
func (s *netSession) Relay() *egress.Relay { return s.relay }

// Egress is the session's Egress, built the first time it is asked for. The first call must not
// race another.
func (s *netSession) Egress() *egress.Egress {
	if s.eg == nil {
		s.eg = egress.New(s.opts)
	}
	return s.eg
}

// Close closes the Egress, when one was built, and then the relay session.
func (s *netSession) Close() {
	if s.eg != nil {
		s.eg.Close()
	}
	s.relay.Close()
}

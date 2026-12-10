package egress

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
)

// ErrLocalTimeout is the error of a lookup that this machine's resolver did not answer in time.
var ErrLocalTimeout = errors.New("this machine's resolver did not answer in time")

// localTimeoutError is ErrLocalTimeout for the resolver it names: this machine's, or the one
// named in the settings (dns.local_resolver).
type localTimeoutError struct {
	name string
	err  error
}

func (e *localTimeoutError) Error() string {
	return e.name + " did not answer in time: " + e.err.Error()
}

func (e *localTimeoutError) Unwrap() []error { return []error{ErrLocalTimeout, e.err} }

// ErrLocalUnderRelay is the error of a lookup through this machine's resolver while a SOCKS5
// relay is set: its traffic can't go through the relay, so it isn't sent.
var ErrLocalUnderRelay = errors.New("this machine's resolver is not used while a SOCKS5 relay is set")

// LocalResolver uses the machine's resolver for names public DNS may not know. NXDOMAIN and
// names without A/AAAA return empty results without error.
type LocalResolver interface {
	Addrs(ctx context.Context, name string) ([]netip.Addr, error)
	PTR(ctx context.Context, addr netip.Addr) ([]string, error)
}

type localResolver struct{ e *Egress }

// Local returns the client for this machine's resolver.
func (e *Egress) Local() LocalResolver { return &localResolver{e: e} }

// localNet is the resolver to ask: this machine's own, or the one LocalResolverAddr names
// (dns.local_resolver, or a test's fake).
func (e *Egress) localNet() *net.Resolver {
	addr := e.opts.LocalResolverAddr
	if addr == "" {
		return net.DefaultResolver
	}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if e.opts.DNSTCPOnly {
			// Go's resolver frames a query by the connection it gets, so a TCP one makes it TCP.
			network = "tcp"
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
}

// lookup applies DNS pacing and timeout, preserving cancellation, mapping timeouts to
// ErrLocalTimeout and treating nonexistent names as empty successful answers.
func lookup[T any](ctx context.Context, e *Egress, fn func(context.Context, *net.Resolver) (T, error)) (T, error) {
	var zero T
	if e.opts.Relay != nil {
		return zero, ErrLocalUnderRelay
	}
	if err := wait(ctx, e.dnsLim); err != nil {
		return zero, err
	}
	lctx, cancel := context.WithTimeout(ctx, e.opts.DNSTimeout)
	defer cancel()
	out, err := fn(lctx, e.localNet())
	if err == nil {
		return out, nil
	}
	var de *net.DNSError
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return zero, ctx.Err()
	case lctx.Err() != nil || errors.As(err, &de) && de.IsTimeout:
		return zero, &localTimeoutError{name: cmp.Or(e.opts.LocalResolverName, "this machine's resolver"), err: err}
	case errors.As(err, &de) && de.IsNotFound:
		return zero, nil
	}
	return zero, err
}

func (l *localResolver) Addrs(ctx context.Context, name string) ([]netip.Addr, error) {
	addrs, err := lookup(ctx, l.e, func(ctx context.Context, r *net.Resolver) ([]netip.Addr, error) {
		return r.LookupNetIP(ctx, "ip", name)
	})
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		if a = ipaddr.Of(a); !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

func (l *localResolver) PTR(ctx context.Context, addr netip.Addr) ([]string, error) {
	names, err := lookup(ctx, l.e, func(ctx context.Context, r *net.Resolver) ([]string, error) {
		names, err := r.LookupAddr(ctx, addr.Unmap().String())
		// LookupAddr keeps valid hostnames even if others are invalid, returning
		// validation errors alongside usable results.
		var de *net.DNSError
		if err != nil && len(names) > 0 && errors.As(err, &de) && !de.IsTimeout && !de.IsNotFound {
			return names, nil
		}
		return names, err
	})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range names {
		if n = dnsname.Normalise(n); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out, nil
}

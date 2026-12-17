// Package egress owns nyx's network I/O and enforces target contact policy. It returns its own
// result types so procedure packages do not depend on net, net/http or crypto/tls; the boundary
// test checks this separation.
package egress

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/knowledge/addrkind"
	"github.com/rafaelh/nyx/internal/scope"
)

// Policy contains contact rules rebuilt by the runner when scope changes. Egress does not read
// stored state itself.
type Policy struct {
	Scope          *scope.Scope
	Passive        bool
	Ports          []int
	SensitivePaths []string
	// Shared reports whether an address may be shared provider infrastructure, counting one
	// only to be safe, so it is never port-checked outside an in-scope netblock.
	Shared func(netip.Addr) bool
	// SharedInfrastructure reports whether an address is known shared provider infrastructure.
	// Only it lifts an exclusion by name (scope.Ownership.Infrastructure).
	SharedInfrastructure func(netip.Addr) bool
	// OwnerUnknown prevents port checks when ownership is missing. It cannot relax HTTP
	// rules the way known shared hosting can.
	OwnerUnknown func(netip.Addr) bool
	// CNAMEShared reports CNAME evidence that an address is a shared provider's, which tells a
	// refusal as shared infrastructure from one as a cloud address not shown to be dedicated. It
	// changes no decision; only Policy.PortDecision reads it.
	CNAMEShared func(netip.Addr) bool
	// DedicatedBy names the aliases of customer-specific endpoints that resolve to an address
	// (scope.Ownership.DedicatedBy). One in scope makes the address port-eligible.
	DedicatedBy func(netip.Addr) []string
	// Excluded receives dial-time exclusion matches for recording.
	Excluded func(value, reason string)
}

func (p *Policy) isShared(a netip.Addr) bool { return p.Shared != nil && p.Shared(a) }

func (p *Policy) ownerUnknown(a netip.Addr) bool { return p.OwnerUnknown != nil && p.OwnerUnknown(a) }

// IsSharedInfra reports whether the policy's inventory holds a as shared provider infrastructure.
// A nil Policy holds nothing, as its decision methods treat it.
func (p *Policy) IsSharedInfra(a netip.Addr) bool {
	return p != nil && p.SharedInfrastructure != nil && p.SharedInfrastructure(a)
}

// owner is the Policy's scope.Owner.
func (p *Policy) owner(a netip.Addr) scope.Ownership {
	o := scope.Ownership{Known: !p.ownerUnknown(a), Shared: p.isShared(a), Infrastructure: p.IsSharedInfra(a)}
	if p.DedicatedBy != nil {
		o.DedicatedBy = p.DedicatedBy(a)
	}
	return o
}

func (p *Policy) reportExcluded(value, reason string) {
	if p.Excluded != nil {
		p.Excluded(value, reason)
	}
}

// portIneligible applies eligibility and reports exclusion-triggered refusals.
func (p *Policy) portIneligible(a netip.Addr) (Refused, bool) {
	ok, why, excluded := p.Scope.PortEligible(a, p.owner)
	if ok {
		return Refused{}, false
	}
	if excluded {
		p.reportExcluded(a.String(), why)
	}
	return Refused{why}, true
}

func (p *Policy) portAllowed(port int, alsoWeb bool) bool {
	return (alsoWeb && (port == 80 || port == 443)) || slices.Contains(p.Ports, port)
}

// targetRefusal requires an installed policy and active mode for every target client.
func (p *Policy) targetRefusal() (Refused, bool) {
	switch {
	case p == nil || p.Scope == nil:
		return Refused{"no policy"}, true
	case p.Passive:
		return Refused{"passive-only"}, true
	}
	return Refused{}, false
}

// Options provides rates/timeouts and test routing hooks that preserve policy decisions.
type Options struct {
	ResolverAddrs []string // default: config.PublicResolvers
	// SourceBaseURLs checks exact hosts before wildcard source patterns when rebasing
	// requests.
	SourceBaseURLs map[string]string
	DialMap        map[string]string // "ip:port" -> "host:port" actually dialled
	// ControlDial, when set, gives the host:port the interception check of a port dials directly
	// instead of ControlAddr on that port, so a test never sends it to a real address.
	ControlDial func(port int) string
	// PublicRanges are non-public ranges a test treats as public, so that its in-scope names
	// can resolve to the documentation ranges (see Egress.Public). Left empty outside tests.
	PublicRanges []netip.Prefix
	// SourceRates overrides default pacing for declared source patterns.
	SourceRates map[string]float64
	// LocalResolverAddr sends machine-local lookups to this host:port (dns.local_resolver, or a
	// test's fake) instead of this machine's resolver. LocalResolverName, when set, names it in
	// the error of a lookup it did not answer in time.
	LocalResolverAddr string
	LocalResolverName string
	// ConfiguredResolvers is set when ResolverAddrs comes from dns.resolvers. DNSTCPOnly sends
	// every DNS query over TCP.
	ConfiguredResolvers, DNSTCPOnly bool

	DNSTimeout, ConnectTimeout, BannerWait, HTTPTimeout time.Duration
	// BannerGap is how long a banner read waits for more after the service's last bytes, so a
	// banner sent in several TCP segments is read whole; BannerWait still bounds the whole read.
	BannerGap time.Duration

	RateDNS, RatePerHost, RatePerSource float64

	// Now defaults to time.Now for certificate validity checks.
	Now func() time.Time

	// UserAgent identifies source and target HTTP requests, defaulting to DefaultUserAgent.
	UserAgent string
	// RequestIDHeader, when set, names a header sent with a unique value on every target HTTP
	// request. NewRequestID makes each value, defaulting to 128 random bits as hex.
	RequestIDHeader string
	NewRequestID    func() string

	Keys     map[string]config.Secret
	Redactor *config.Redactor // default: built from Keys

	// Relay, when set, carries every connection through a SOCKS5 relay (NewRelay). Copies of
	// these Options share its session.
	Relay *Relay

	// Brokers maps a normalised source hostname to the broker its requests go to
	// (sources.base_urls). Unlike SourceBaseURLs it matches exact hostnames only, and a remapped
	// request's broker host is checked against scope and named in its errors.
	Brokers map[string]*url.URL
	// SourceRoots, when set, is the pool third-party requests verify certificates against: the
	// system roots plus sources.ca_file. Target connections never use it.
	SourceRoots *x509.CertPool
}

// dialSource is the third-party transport's dial function under a relay, and dials a resolver
// through it: the relay is sent the source's hostname, or the broker's. It tells n, if it is not
// nil, about the attempt.
func (e *Egress) dialSource(ctx context.Context, _, hostport string, n *connNote) (net.Conn, error) {
	d, err := hostPortDest(hostport)
	if err != nil {
		return nil, err
	}
	return e.dialTCP(ctx, d, n)
}

// WithSettings overlays configured rates, credentials, redaction and User-Agent.
func (o Options) WithSettings(s config.Settings, r *config.Redactor) Options {
	o.RateDNS, o.RatePerHost, o.RatePerSource = s.Rate.DNS, s.Rate.PerHost, s.Rate.PerSource
	o.Keys, o.Redactor = s.Keys, r
	return o.WithHTTP(s.HTTP)
}

// WithHTTP overlays the http settings: h.UserAgent, when set, replaces the User-Agent, and
// h.UserAgentSuffix, when set, is appended after a space to it (or to DefaultUserAgent when
// neither gives one).
func (o Options) WithHTTP(h config.HTTP) Options {
	o.UserAgent = cmp.Or(h.UserAgent, o.UserAgent)
	if h.UserAgentSuffix != "" {
		o.UserAgent = cmp.Or(o.UserAgent, DefaultUserAgent) + " " + h.UserAgentSuffix
	}
	return o
}

// WithDNS overlays the dns settings.
func (o Options) WithDNS(d config.DNS) Options {
	if len(d.Resolvers) > 0 {
		o.ResolverAddrs = make([]string, len(d.Resolvers))
		for i, r := range d.Resolvers {
			o.ResolverAddrs[i] = r.String()
		}
		o.ConfiguredResolvers = true
	}
	if d.TCPOnly {
		o.DNSTCPOnly = true
	}
	if d.Local.IsValid() {
		o.LocalResolverAddr, o.LocalResolverName = d.Local.String(), d.LocalName()
	}
	return o
}

// WithSources overlays the sources settings: the brokers of sources.base_urls and, when
// sources.ca_file holds any CA, a pool of the system roots plus those CAs for third-party
// requests. With neither set it leaves o as it is.
func (o Options) WithSources(s config.Sources) Options {
	if len(s.BaseURLs) > 0 {
		o.Brokers = make(map[string]*url.URL, len(s.BaseURLs))
		for host, base := range s.BaseURLs {
			// config gives each host normalised and each base URL valid.
			if u, err := url.Parse(base); err == nil {
				o.Brokers[host] = u
			}
		}
	}
	if len(s.CAs) > 0 {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		for _, c := range s.CAs {
			pool.AddCert(c)
		}
		o.SourceRoots = pool
	}
	return o
}

// Close closes the idle DNS connections an Egress built with DNSTCPOnly and no relay keeps, and
// the third-party transport's idle connections, which otherwise outlive it in a long-lived
// process such as nyx setup. From then on the Egress keeps no DNS connection: one a query in
// flight returns, or a later query opens, is closed once it has answered. The Egress stays
// usable.
func (e *Egress) Close() {
	if e.dnsPool != nil {
		e.dnsPool.stop()
	}
	e.thirdParty.CloseIdleConnections()
}

// Clients grants HTTP/TCP target access only to target-contacting procedures.
type Clients struct {
	DNS        Resolver
	ThirdParty ThirdPartyHTTP
	HTTP       TargetHTTP
	TCP        TargetTCP
}

// Egress builds clients and enforces the current Policy.
type Egress struct {
	opts Options
	pol  atomic.Pointer[Policy]

	mu      sync.Mutex
	hostLim map[netip.Addr]*rate.Limiter
	srcLim  map[string]*rate.Limiter
	dnsLim  *rate.Limiter
	rr      atomic.Uint32

	thirdParty *http.Client // shared by every procedure's ThirdPartyHTTP

	// dnsPool holds the idle direct TCP connections to resolvers under DNSTCPOnly without a
	// relay; nil otherwise.
	dnsPool *dnsPool
}

// New creates an Egress.
func New(o Options) *Egress {
	o.DNSTimeout = cmp.Or(o.DNSTimeout, 3*time.Second)
	o.ConnectTimeout = cmp.Or(o.ConnectTimeout, 5*time.Second)
	o.BannerWait = cmp.Or(o.BannerWait, 3*time.Second)
	o.BannerGap = cmp.Or(o.BannerGap, 250*time.Millisecond)
	o.HTTPTimeout = cmp.Or(o.HTTPTimeout, 15*time.Second)
	o.UserAgent = cmp.Or(o.UserAgent, DefaultUserAgent)
	if o.Now == nil {
		o.Now = time.Now
	}
	defr := func(v *float64, d float64) {
		if *v <= 0 {
			*v = d
		}
	}
	defr(&o.RateDNS, 50)
	defr(&o.RatePerHost, 5)
	defr(&o.RatePerSource, 1)
	if len(o.ResolverAddrs) == 0 {
		for _, a := range config.PublicResolvers {
			o.ResolverAddrs = append(o.ResolverAddrs, a.String())
		}
	}
	if o.Redactor == nil {
		o.Redactor = config.NewRedactor(config.Settings{Keys: o.Keys}.KeyValues()...)
	}
	// Allow idle reuse across the CVE command's four concurrent requests.
	tr := &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 4}
	e := &Egress{
		opts: o, hostLim: map[netip.Addr]*rate.Limiter{}, srcLim: map[string]*rate.Limiter{},
		thirdParty: &http.Client{
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if o.SourceRoots != nil {
		// A transport with its own TLS config doesn't try HTTP/2 unless told to either.
		tr.TLSClientConfig, tr.ForceAttemptHTTP2 = &tls.Config{RootCAs: o.SourceRoots}, true
	}
	// Every dial is logged (see loggedDial), and one that may meet a localhost broker dials it as
	// 127.0.0.1, never looked up. The transport doesn't try HTTP/2 with a dial function of its own
	// unless told to.
	var dial noteDial
	switch {
	case o.Relay != nil:
		dial = mapLocalhost(e.dialSource)
	case o.ConfiguredResolvers || o.DNSTCPOnly:
		// The source's hostname goes to nyx's resolver, not this machine's.
		dial = mapLocalhost(e.dialSourceResolved)
	case hasLocalhostBroker(o.Brokers):
		dial = mapLocalhost(dialPlain)
	default:
		dial = dialPlain
	}
	tr.DialContext, tr.ForceAttemptHTTP2 = e.loggedDial(dial), true
	if o.Relay == nil && o.DNSTCPOnly {
		e.dnsPool = newDNSPool()
	}
	e.dnsLim = rate.NewLimiter(rate.Limit(o.RateDNS), max(1, int(o.RateDNS)))
	return e
}

// SetPolicy installs the Policy used by all subsequent requests.
func (e *Egress) SetPolicy(p *Policy) { e.pol.Store(p) }

func (e *Egress) policy() *Policy { return e.pol.Load() }

// Public reports whether the egress counts a as public, the rule that decides what it dials:
// addrkind classifies it as public, or Options.PublicRanges holds it.
func (e *Egress) Public(a netip.Addr) bool { return Public(a, e.opts.PublicRanges) }

// Public reports whether addrkind classifies a as public, or extra, a test's added public
// ranges, holds it.
func Public(a netip.Addr, extra []netip.Prefix) bool {
	a = a.Unmap()
	if addrkind.Of(a) == addrkind.Public {
		return true
	}
	return slices.ContainsFunc(extra, func(p netip.Prefix) bool { return p.Contains(a) })
}

// nonPublic is why a DNS or origin-check address is not dialled, or "" when it may be: a target
// can publish any address under its own names, so one that is not public (loopback, link-local,
// private) would aim recon at the operator's own machine, cloud metadata service or network. An
// address inside a netblock given as in scope is dialled whatever its kind.
func (p *Policy) nonPublic(a netip.Addr, public func(netip.Addr) bool) string {
	if public(a) || p.Scope.InScopeIP(a) {
		return ""
	}
	return fmt.Sprintf("%s is a non-public address (%s)", a, addrkind.Of(a))
}

func (e *Egress) hostLimiter(a netip.Addr) *rate.Limiter {
	return limiterFor(&e.mu, e.hostLim, a, e.opts.RatePerHost)
}

func (e *Egress) sourceLimiter(pattern string) *rate.Limiter {
	r, ok := e.opts.SourceRates[pattern]
	if !ok || r <= 0 {
		r = e.opts.RatePerSource
	}
	return limiterFor(&e.mu, e.srcLim, pattern, r)
}

// limiterFor lazily creates a keyed limiter at rate r.
func limiterFor[K comparable](mu *sync.Mutex, m map[K]*rate.Limiter, k K, r float64) *rate.Limiter {
	mu.Lock()
	defer mu.Unlock()
	l, ok := m[k]
	if !ok {
		l = rate.NewLimiter(rate.Limit(r), 1)
		m[k] = l
	}
	return l
}

// wait acquires a rate-limit token. A wait extending beyond ctx's deadline fails immediately
// with a wrapped context.DeadlineExceeded, distinguishable from a network error.
func wait(ctx context.Context, l *rate.Limiter) error {
	err := l.Wait(ctx)
	if err != nil && ctx.Err() == nil {
		if _, ok := ctx.Deadline(); ok {
			return fmt.Errorf("%w: %w", context.DeadlineExceeded, err)
		}
	}
	return err
}

// DNSWithTimeout is the public resolver set with its own timeout for each resolver it asks, for
// a zone that answers more slowly than Options.DNSTimeout allows. It shares the DNS pacing.
func (e *Egress) DNSWithTimeout(timeout time.Duration) Resolver {
	return &resolver{e: e, timeout: timeout}
}

// Clients selects source clients, and grants target clients only to a procedure that contacts
// the target.
func (e *Egress) Clients(target bool, sources []string) Clients {
	c := Clients{
		DNS:        &resolver{e: e},
		ThirdParty: &thirdParty{e: e, sources: sources},
	}
	if target {
		c.HTTP = &targetHTTP{e: e}
		c.TCP = &targetTCP{e: e}
	}
	return c
}

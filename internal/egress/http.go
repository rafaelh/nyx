package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/scope"
)

// DefaultUserAgent is the User-Agent of a build with no version.
const DefaultUserAgent = "nyx/devel"

// targetAccept and targetAcceptLanguage are sent with every target request. A request without
// them is one some WAFs answer with a bot challenge. targetAccept is a browser's for a page, and
// its */* keeps scripts, files and JSON endpoints answering as they would without it.
const (
	targetAccept         = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	targetAcceptLanguage = "en-US,en;q=0.9"
)

const (
	// MaxTargetBody is the cap on Response.Body; Response.Truncated says whether it cut the body.
	MaxTargetBody = 1 << 20
	// MaxScriptBody allows larger script bundles than ordinary target responses, including
	// script redirects.
	MaxScriptBody = 4 << 20
)

// Reasons carried by NoService.
const (
	NoServiceRefused   = "refused"
	NoServiceTimeout   = "timeout"
	NoServiceTLSFailed = "tls-failed"
	NoServiceOther     = "other"
)

// ErrHTTPTimeout is the error of a target request that got no complete response within
// Options.HTTPTimeout: a body read cut off by it, or a caller that treats NoServiceTimeout as a
// failure to retry.
var ErrHTTPTimeout = errors.New("no complete response within the HTTP timeout")

// HTTPResult is the outcome of a target request: a Response, NoService or Refused.
type HTTPResult interface{ httpResult() }

// Response is an HTTP response. Redirects are never followed automatically.
type Response struct {
	Status   int
	Header   map[string][]string
	Body     []byte // capped at MaxTargetBody (MaxScriptBody for a Script request); empty for HEAD
	Location string
	// Truncated is set when the body cap cut the body.
	Truncated bool
	PeerCerts []*x509.Certificate
	// TLSVersion and TLSCipher record negotiated values; plain HTTP leaves both empty.
	TLSVersion, TLSCipher string

	tlsAt  time.Time // when a TLS response arrived; zero for plain HTTP
	origin *origin
}

// NoService means nothing answered HTTP at that address and port.
type NoService struct{ Reason string }

func (Response) httpResult()  {}
func (NoService) httpResult() {}
func (Refused) httpResult()   {}

// origin preserves the response's request URI so relative body/Location references resolve from
// the actual page URL.
type origin struct {
	scheme, host string
	port         int
	uri          string
	maxBody      int // the body cap the request was made with; a redirect keeps it
}

func (o *origin) base() *url.URL {
	u := &url.URL{Scheme: o.scheme, Host: weburl.HostPort(o.scheme, o.host, strconv.Itoa(o.port)), Path: "/"}
	if ru, err := url.ParseRequestURI(o.uri); err == nil {
		u.Path, u.RawPath, u.RawQuery = ru.Path, ru.RawPath, ru.RawQuery
	}
	return u
}

// URL is the absolute URL of the request that produced the response: the
// default port is omitted and an IPv6 literal is bracketed.
func (r Response) URL() string {
	if r.origin == nil {
		return ""
	}
	return r.origin.base().String()
}

// HeaderValue is the first value of the named header, matched case-insensitively,
// or "" if there is none.
func (r Response) HeaderValue(name string) string { return http.Header(r.Header).Get(name) }

// ContentType is the media type of the response, lower case and without
// parameters ("text/html"), or "" if there is none.
func (r Response) ContentType() string {
	v := r.HeaderValue("Content-Type")
	if v == "" {
		return ""
	}
	if mt, _, err := mime.ParseMediaType(v); err == nil {
		return mt
	}
	return strings.ToLower(strings.TrimSpace(strings.SplitN(v, ";", 2)[0]))
}

// Service identifies a web service for SensitivePath requests.
type Service struct {
	Host, Scheme string
	Port         int
}

// ParseService splits a web_service key (scheme://host[:port], an http or https
// origin) into a Service, with the scheme's default port if none is given.
func ParseService(origin string) (Service, bool) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return Service{}, false
	}
	port := weburl.DefaultPort(u.Scheme)
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return Service{}, false
		}
	}
	return Service{Host: strings.ToLower(u.Hostname()), Scheme: u.Scheme, Port: port}, true
}

// Request represents a permitted target request. Constructors restrict URL and path choices;
// the policy decides whether its host, port and addresses may be contacted.
type Request interface{ target() target }

// requestKind is what a target request asks for. planHTTP's checks differ by kind.
type requestKind int

const (
	// kindPage asks for the target's own URI: Root, RootAt, URL, Script, Link and Redirect.
	kindPage requestKind = iota
	// kindOrigin is OriginCheck's: a hostname, with a pinned address that need not be one of its
	// DNS addresses but must be public (or in an in-scope netblock) and port-eligible.
	kindOrigin
	// kindSensitive is SensitivePath's: the URI is an entry of Policy.SensitivePaths.
	kindSensitive
)

type target struct {
	kind         requestKind
	scheme, host string
	port         int
	requestURI   string     // the URI to request; kindSensitive takes it from the policy
	sensitive    int        // kindSensitive: the index into Policy.SensitivePaths
	pin          netip.Addr // if valid, the only address dialled
	maxBody      int        // 0 means MaxTargetBody
	origin       string     // RootWithOrigin: the Origin header to send; "" sends none
	invalid      string     // why the request names no target the policy can judge; "" if it does
}

// bodyCap is how much of the response body is read.
func (t target) bodyCap() int {
	if t.maxBody == 0 {
		return MaxTargetBody
	}
	return t.maxBody
}

type req struct{ t target }

func (r req) target() target { return r.t }

// Root requests "/" of a service.
func Root(host, scheme string, port int) Request {
	return req{target{scheme: scheme, host: host, port: port, requestURI: "/"}}
}

// RootAt pins a named service's root request to one permitted address. Redirects and discovered
// links are not pinned.
func RootAt(host, scheme string, port int, addr netip.Addr) Request {
	return req{target{scheme: scheme, host: host, port: port, requestURI: "/", pin: addr.Unmap()}}
}

// OriginCheck sends GET / to addr on 443 or 80, using host for SNI and Host. host must be in
// scope; addr must pass exclusions and port eligibility, but need not be a current DNS address
// for host. Redirects are not followed.
func OriginCheck(host, scheme string, addr netip.Addr) Request {
	return req{target{scheme: scheme, host: host, port: weburl.DefaultPort(scheme), requestURI: "/", pin: addr.Unmap(), kind: kindOrigin}}
}

// The origins RootWithOrigin may send, and the only Origin header values nyx sends:
// CORSOriginSite is a made-up site under a reserved domain nobody can register, and
// CORSOriginNull is the opaque origin, which a sandboxed page sends.
const (
	CORSOriginSite = "https://origin-check.example"
	CORSOriginNull = "null"
)

// RootWithOrigin requests "/" of a service with an Origin header that is CORSOriginSite or
// CORSOriginNull. It is the only request that carries a header a caller chooses, and any other
// value gives a request the policy refuses, so nothing is sent.
func RootWithOrigin(svc Service, origin string) Request {
	if origin != CORSOriginSite && origin != CORSOriginNull {
		return req{target{invalid: "an Origin header other than the CORS check's two"}}
	}
	return req{target{scheme: svc.Scheme, host: svc.Host, port: svc.Port, requestURI: "/", origin: origin}}
}

// SensitivePath requests entry index of the configured sensitive-path list.
func SensitivePath(svc Service, index int) Request {
	return req{target{kind: kindSensitive, scheme: svc.Scheme, host: svc.Host, port: svc.Port, sensitive: index}}
}

// URL requests an absolute URL that an earlier response or a web archive named, such as a
// crawled link, an entry of robots.txt or a sitemap, or an archived page. Like every request, it
// is sent only if the policy allows its host and port.
func URL(rawURL string) Request { return req{urlTarget(rawURL)} }

// Script requests a script URL as URL does, reading up to MaxScriptBody of the response.
func Script(rawURL string) Request {
	t := urlTarget(rawURL)
	t.maxBody = MaxScriptBody
	return req{t}
}

// urlTarget is the target an absolute URL names. A URL that cannot be parsed or has userinfo
// gives a target the policy refuses for that reason; a relative one has an empty scheme, which
// the policy refuses.
func urlTarget(rawURL string) target {
	u, err := url.Parse(rawURL)
	if err != nil {
		return target{invalid: "unparsable URL"}
	}
	t, err := targetOf(u)
	if err != nil {
		return target{invalid: err.Error()}
	}
	return t
}

// targetOf is the target a parsed URL names. A URL with userinfo is refused.
func targetOf(u *url.URL) (target, error) {
	if u.User != nil {
		return target{}, errors.New("userinfo is not permitted")
	}
	port := weburl.DefaultPort(u.Scheme)
	if ps := u.Port(); ps != "" {
		port, _ = strconv.Atoi(ps)
	}
	return target{scheme: u.Scheme, host: u.Hostname(), port: port, requestURI: u.RequestURI()}, nil
}

func resolveFrom(resp Response, ref string) (target, error) {
	if resp.origin == nil {
		return target{}, errors.New("response was not produced by egress")
	}
	u, err := resp.origin.base().Parse(ref)
	if err != nil {
		return target{}, err
	}
	t, err := targetOf(u)
	t.maxBody = resp.origin.maxBody
	return t, err
}

// Link requests a link found in a fetched response; it must be on the same host.
func Link(resp Response, href string) (Request, error) {
	t, err := resolveFrom(resp, href)
	if err != nil {
		return nil, err
	}
	host := dnsname.Normalise(t.host)
	if lit, ok := input.IPLiteral(host); ok { // origin.host holds an address in its canonical form
		host = lit.String()
	}
	if host != resp.origin.host {
		return nil, errors.New("link is not on the same host as the page it was found on")
	}
	t.maxBody = 0 // only a redirect keeps the body cap of the request it answers
	return req{t}, nil
}

// Redirect requests the Location of a redirect response. Policy decides whether
// the destination may be contacted.
func Redirect(resp Response) (Request, error) {
	if resp.Location == "" {
		return nil, errors.New("response has no Location")
	}
	t, err := resolveFrom(resp, resp.Location)
	if err != nil {
		return nil, err
	}
	return req{t}, nil
}

// TargetHTTP issues GET and HEAD requests to in-scope services. Credentials, cookies and other
// methods do not exist in this API, and nor do caller-supplied headers, apart from the Origin
// header of RootWithOrigin, which takes one of two fixed values.
type TargetHTTP interface {
	Get(ctx context.Context, r Request) (HTTPResult, error)
	Head(ctx context.Context, r Request) (HTTPResult, error)
}

type targetHTTP struct{ e *Egress }

func (t *targetHTTP) Get(ctx context.Context, r Request) (HTTPResult, error) {
	return t.do(ctx, http.MethodGet, r)
}

func (t *targetHTTP) Head(ctx context.Context, r Request) (HTTPResult, error) {
	return t.do(ctx, http.MethodHead, r)
}

func (t *targetHTTP) do(ctx context.Context, method string, r Request) (res HTTPResult, err error) {
	defer func() { noteRelay(ctx, err) }()
	tg := r.target()
	pl, refusal, refused := t.e.policy().planHTTP(tg, t.e.Public)
	if refused {
		return refusal, nil
	}
	return t.e.fetch(ctx, method, tg, pl)
}

// httpPlan contains a policy-approved host, request URI and ordered dial addresses.
type httpPlan struct {
	host  string
	uri   string
	addrs []netip.Addr
}

// planHTTP checks target permission, what the request's kind needs, URL shape, host scope, port,
// path and dial addresses in order; public says which addresses are public. Refusals include a
// reason.
func (p *Policy) planHTTP(tg target, public func(netip.Addr) bool) (httpPlan, Refused, bool) {
	if r, ok := p.targetRefusal(); ok {
		return httpPlan{}, r, true
	}
	uri, r, refused := p.requestURI(tg)
	if refused {
		return httpPlan{}, r, true
	}
	host := dnsname.Normalise(tg.host)
	lit, isIP := input.IPLiteral(host)
	if r, refused := shapeRefusal(tg, isIP); refused {
		return httpPlan{}, r, true
	}
	if isIP {
		host = lit.String()
	}
	if r, refused := p.webScopeRefusal(host, lit, isIP); refused {
		return httpPlan{}, r, true
	}
	if !p.portAllowed(tg.port, true) {
		return httpPlan{}, Refused{"port " + strconv.Itoa(tg.port) + " not allowed"}, true
	}
	if !strings.HasPrefix(uri, "/") {
		return httpPlan{}, Refused{"request path " + strconv.Quote(uri) + " does not start with /"}, true
	}
	addrs, r, refused := p.dialAddrs(tg, host, lit, isIP, public)
	if refused {
		return httpPlan{}, r, true
	}
	return httpPlan{host: host, uri: uri, addrs: addrs}, Refused{}, false
}

// shapeRefusal refuses a URL that gives no target, a scheme other than http or https, a
// malformed host or port, and an origin check that names an address.
func shapeRefusal(tg target, isIP bool) (Refused, bool) {
	switch {
	case tg.invalid != "":
		return Refused{"invalid URL: " + tg.invalid}, true
	case tg.scheme != "http" && tg.scheme != "https":
		return Refused{"scheme " + strconv.Quote(tg.scheme) + " is not http or https"}, true
	case tg.host == "" || tg.port < 1 || tg.port > 65535 || (!isIP && strings.ContainsAny(tg.host, "@/?#: \\[]%")):
		return Refused{"malformed host or port"}, true
	case tg.kind == kindOrigin && isIP:
		return Refused{"an origin check names a hostname, not an address"}, true
	}
	return Refused{}, false
}

// webScopeRefusal enforces host/address scope and reports excluded addresses. host is already
// normalised.
func (p *Policy) webScopeRefusal(host string, lit netip.Addr, isIP bool) (Refused, bool) {
	if !isIP {
		switch c := p.Scope.ClassifyHost(host); c.Class {
		case scope.Excluded:
			return Refused{"host is excluded: " + c.Reason}, true
		case scope.Candidate:
			return Refused{"host is not in scope"}, true
		case scope.InScope:
		}
		return Refused{}, false
	}
	// IP-literal web targets require in-scope netblock membership after exclusions.
	// Hostname services are probed by name.
	if !p.Scope.InScopeIP(lit) {
		return Refused{"address is not in scope"}, true
	}
	if ex, why := p.Scope.ExcludedFor(lit, p.IsSharedInfra(lit)); ex {
		p.reportExcluded(lit.String(), why)
		return Refused{"address is excluded: " + why}, true
	}
	return Refused{}, false
}

// requestURI applies the checks particular to the request's kind and returns the URI to request:
// the target's own, or the configured sensitive path it names.
func (p *Policy) requestURI(tg target) (string, Refused, bool) {
	switch tg.kind {
	case kindPage, kindOrigin:
	case kindSensitive:
		if tg.sensitive < 0 || tg.sensitive >= len(p.SensitivePaths) {
			return "", Refused{"sensitive path index out of range"}, true
		}
		return p.SensitivePaths[tg.sensitive], Refused{}, false
	}
	return tg.requestURI, Refused{}, false
}

// dialAddrs selects the literal, candidate-origin or vetted DNS addresses, applying any address
// pin. A DNS or candidate-origin address must be public or inside an in-scope netblock
// (Policy.nonPublic); a literal is already inside one.
func (p *Policy) dialAddrs(tg target, host string, lit netip.Addr, isIP bool, public func(netip.Addr) bool) ([]netip.Addr, Refused, bool) {
	var addrs []netip.Addr
	var nonPublic string // why the first non-public DNS address was dropped
	switch {
	case tg.kind == kindOrigin:
		// Candidate origins need not match current DNS. Their addresses still need port
		// eligibility: an in-scope netblock or known dedicated hosting, after
		// exclusions.
		if !tg.pin.IsValid() {
			return nil, Refused{"no address"}, true
		}
		if why := p.nonPublic(tg.pin, public); why != "" {
			return nil, Refused{why}, true
		}
		if r, refused := p.portIneligible(tg.pin); refused {
			return nil, r, true
		}
		addrs = []netip.Addr{tg.pin}
	case isIP:
		addrs = []netip.Addr{lit}
	default:
		addrs, nonPublic = p.vetted(host, public)
	}
	if len(addrs) == 0 {
		if nonPublic != "" {
			return nil, Refused{"no permitted address for " + host + ": " + nonPublic + " from public DNS"}, true
		}
		return nil, Refused{"no permitted address for " + host}, true
	}
	if tg.pin.IsValid() {
		if !slices.Contains(addrs, tg.pin) {
			return nil, Refused{"address " + tg.pin.String() + " is not a permitted address of " + host}, true
		}
		addrs = []netip.Addr{tg.pin}
	}
	return addrs, Refused{}, false
}

// fetch sends a planned request, without following redirects, and reads the response body up to
// the target's cap.
func (e *Egress) fetch(ctx context.Context, method string, tg target, pl httpPlan) (HTTPResult, error) {
	// HTTPTimeout runs from when the rate limiter lets the first dial through,
	// so waiting for a token never makes a service look unresponsive.
	parent := ctx
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	deadline := sync.OnceValue(func() *time.Timer {
		return time.AfterFunc(e.opts.HTTPTimeout, func() { cancel(ErrHTTPTimeout) })
	})
	defer func() { deadline().Stop() }()
	reqURL := (&url.URL{Scheme: tg.scheme, Host: weburl.HostPort(tg.scheme, pl.host, strconv.Itoa(tg.port))}).String() + pl.uri
	hreq, err := http.NewRequestWithContext(ctx, method, reqURL, nil)
	if err != nil {
		return Refused{"bad request: " + err.Error()}, nil
	}
	hreq.Header.Set("User-Agent", e.opts.UserAgent)
	hreq.Header.Set("Accept", targetAccept)
	hreq.Header.Set("Accept-Language", targetAcceptLanguage)
	if tg.origin != "" {
		hreq.Header.Set("Origin", tg.origin)
	}
	var rid string
	if name := e.opts.RequestIDHeader; name != "" {
		rid = e.requestID()
		hreq.Header.Set(name, rid)
	}
	lg := e.newHTTPLog(parent, ctx, tg, pl.host, reqURL, rid)
	if tr := lg.trace(); tr != nil {
		hreq = hreq.WithContext(httptrace.WithClientTrace(hreq.Context(), tr))
	}

	tr := &http.Transport{
		Proxy:              nil,
		DisableKeepAlives:  true,
		DisableCompression: true,
		// The headers are kept with the response, so they get the body's cap rather than the
		// transport's 10 MiB default.
		MaxResponseHeaderBytes: MaxTargetBody,
		TLSClientConfig:        targetTLSConfig(pl.host),
		DialContext:            e.dialFirst(pl.addrs, tg.port, deadline, lg),
	}
	var dials *dialWait
	if lg != nil {
		dials = &dialWait{}
		tr.DialContext = dials.wrap(tr.DialContext)
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(hreq)
	if err != nil && dials != nil {
		// A request that ended during its dial leaves the dial running: cancel it and wait, so
		// that the addresses it tried are recorded before the job's requests are read.
		tr.CloseIdleConnections()
		dials.stop()
	}
	lg.finish(err, errors.Is(context.Cause(ctx), ErrHTTPTimeout))
	if err != nil {
		return requestFailure(parent, ctx, err)
	}
	defer resp.Body.Close()
	body, truncated, err := readCapped(resp.Body, tg.bodyCap())
	if err != nil { // a body that fails mid-read is not a result; retry it next run
		return nil, bodyFailure(parent, ctx, pl.host, err)
	}
	if method == http.MethodHead {
		body, truncated = nil, false
	}
	out := Response{
		Status: resp.StatusCode, Header: resp.Header, Body: body, Truncated: truncated,
		Location: resp.Header.Get("Location"),
		origin:   &origin{scheme: tg.scheme, host: pl.host, port: tg.port, uri: pl.uri, maxBody: tg.maxBody},
	}
	if resp.TLS != nil {
		out.PeerCerts, out.tlsAt = resp.TLS.PeerCertificates, e.opts.Now()
		out.TLSVersion, out.TLSCipher = tls.VersionName(resp.TLS.Version), tls.CipherSuiteName(resp.TLS.CipherSuite)
	}
	return out, nil
}

// dialFirst tries addresses in order after each host's rate limiter and returns the first
// connection. The HTTP deadline starts with the first dial. Through a relay, a refusal or
// failure by the relay, and the IPv6 latch, move on to the next address as a refused connect
// does; when no address connected, the first of those is returned in preference to what the
// last address gave. A relay that is unusable ends it at once.
//
// It tells lg, if it is not nil, about each address it tries.
func (e *Egress) dialFirst(addrs []netip.Addr, port int, deadline func() *time.Timer, lg *httpLog) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		var last, relayErr error
		for _, a := range addrs {
			d := targetDest(a, port)
			err := e.relayLatched(d)
			if err == nil {
				if err := wait(ctx, e.hostLimiter(a)); err != nil {
					return nil, err
				}
				deadline()
				var c net.Conn
				var n connNote
				start := e.opts.Now()
				if c, err = e.dialTCP(ctx, d, &n); err == nil {
					lg.connected(a, c)
					return c, nil
				}
				lg.dialFailed(a, start, err, &n)
			}
			last = err
			if f := relayFault(err); f != nil {
				if errors.Is(f, ErrRelayUnusable) {
					return nil, f
				}
				if relayErr == nil {
					relayErr = f
				}
			}
		}
		if relayErr != nil && ctx.Err() == nil {
			return nil, relayErr
		}
		return nil, last
	}
}

// dialWait lets a fetch wait for its transport's dial. The transport keeps dialling after a
// request ends, so without it a dial cut short by the HTTP timeout could record the addresses
// it tried after the job's requests had been read.
type dialWait struct {
	mu      sync.Mutex
	stopped bool // the fetch has returned: no request wants a connection
	active  sync.WaitGroup
}

// wrap is dial, refused once the fetch has stopped waiting for it and counted while it runs.
func (w *dialWait) wrap(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		w.mu.Lock()
		if w.stopped {
			w.mu.Unlock()
			return nil, context.Canceled
		}
		w.active.Add(1)
		w.mu.Unlock()
		defer w.active.Done()
		return dial(ctx, network, addr)
	}
}

// stop refuses further dials and waits for those in progress, which the caller has cancelled.
func (w *dialWait) stop() {
	w.mu.Lock()
	w.stopped = true
	w.mu.Unlock()
	w.active.Wait()
}

// requestFailure preserves cancellation/local errors; other failures mean no HTTP service
// answered (see probeFailure).
func requestFailure(parent, ctx context.Context, err error) (HTTPResult, error) {
	ns, err := probeFailure(parent, errors.Is(context.Cause(ctx), ErrHTTPTimeout), err, classify)
	if err != nil {
		return nil, err
	}
	return ns, nil
}

// probeFailure applies the rules a failed request or handshake to a target follows. A relay's
// outcome is no service and its fault an error; the run's cancellation and local failures are
// errors; the operation's deadline passing (timedOut) is no service by timeout, and anything else
// is no service for reason(err).
func probeFailure(parent context.Context, timedOut bool, err error, reason func(error) string) (NoService, error) {
	if o, ok := relayOutcome(err); ok {
		return NoService{o.noServiceReason()}, nil
	}
	if f := relayFault(err); f != nil {
		return NoService{}, f
	}
	switch perr := parent.Err(); {
	case perr != nil && !errors.Is(perr, context.DeadlineExceeded):
		return NoService{}, perr
	case timedOut:
		return NoService{NoServiceTimeout}, nil
	case localFailure(err):
		return NoService{}, err
	}
	return NoService{reason(err)}, nil
}

// bodyFailure preserves run cancellation; otherwise it reports a body-read failure for host,
// using ErrHTTPTimeout when the request deadline expired.
func bodyFailure(parent, ctx context.Context, host string, err error) error {
	if perr := parent.Err(); perr != nil {
		return perr
	}
	if errors.Is(context.Cause(ctx), ErrHTTPTimeout) {
		err = ErrHTTPTimeout
	}
	return fmt.Errorf("reading response body from %s: %w", host, err)
}

// readCapped reads r up to n bytes. It reads one byte past the cap, to tell a
// cut body from one that fits.
func readCapped(r io.Reader, n int) (body []byte, truncated bool, err error) {
	body, err = io.ReadAll(io.LimitReader(r, int64(n)+1))
	if len(body) > n {
		return body[:n], true, err
	}
	return body, false, err
}

// vetted removes excluded CIDRs, addresses of name-excluded hosts and non-public addresses
// (Policy.nonPublic), saying why it removed the first non-public one. Known shared
// infrastructure is exempt only from name-based exclusions.
func (p *Policy) vetted(host string, public func(netip.Addr) bool) (out []netip.Addr, nonPublic string) {
	for _, a := range p.Scope.DialAddrs(host) {
		if ok, why := p.Scope.ExcludedFor(a, p.IsSharedInfra(a)); ok {
			p.reportExcluded(a.String(), why)
			continue
		}
		if why := p.nonPublic(a, public); why != "" {
			if nonPublic == "" {
				nonPublic = why
			}
			continue
		}
		out = append(out, a)
	}
	return out, nonPublic
}

// classify is the NoService reason for a failed request or dial. The text it matches is the
// failure's own, never a url.Error's, whose message holds the request URL: a path such as
// "/tls:x" would otherwise make any failure look like a TLS one.
func classify(err error) string {
	var ne net.Error
	var rh tls.RecordHeaderError
	msg := err.Error()
	if ue, ok := errors.AsType[*url.Error](err); ok && ue.Err != nil {
		msg = ue.Err.Error()
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return NoServiceRefused
	case errors.As(err, &rh), strings.Contains(msg, "tls:"), strings.Contains(msg, "x509:"),
		strings.Contains(msg, "server gave HTTP response to HTTPS client"):
		return NoServiceTLSFailed
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return NoServiceTimeout
	}
	return NoServiceOther
}

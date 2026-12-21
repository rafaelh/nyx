package egress

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/scope"
)

const (
	maxThirdPartyBody = 10 << 20  // the body a request reads when it asks for no other limit
	maxBodyCap        = 256 << 20 // the most any request may ask to read
	maxThirdPartyWait = 10 * time.Minute
)

// bodyLimit is the most of a response body a request that asks for asked reads: 0 means the
// default, and nothing reads more than 256 MiB.
func bodyLimit(asked int64) int64 {
	if asked <= 0 {
		return maxThirdPartyBody
	}
	return min(asked, maxBodyCap)
}

// requestTimeout is the timeout of a request that asks for asked, at most 10 minutes, where def
// is the default.
func requestTimeout(asked, def time.Duration) time.Duration {
	if asked > 0 {
		return min(asked, maxThirdPartyWait)
	}
	return def
}

// readSized reads r as readCapped does, into a buffer sized up front for the size its response
// declared, so a large download is read once rather than grown in chunks and copied.
func readSized(r io.Reader, limit, size int64) (body []byte, truncated bool, err error) {
	body = make([]byte, 0, size+1) // the spare byte sees the end without growing the buffer
	lr := io.LimitReader(r, limit+1)
	for {
		if len(body) == cap(body) {
			body = slices.Grow(body, 512)
		}
		n, rerr := lr.Read(body[len(body):cap(body)])
		body = body[:len(body)+n]
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return body, false, rerr
		}
	}
	if int64(len(body)) > limit {
		return body[:limit], true, nil
	}
	return body, false, nil
}

// ErrQuota marks a third-party source's answer that its allowance is spent: a 429, a 402, or a
// source's own "count exceeded" reply. Recon abandons the procedure's remaining jobs until the
// next run; nyx ip stops asking that host. Wrapping preserves errors.Is matching.
var ErrQuota = errors.New("quota spent")

// ThirdPartyRequest is a request to a third-party source.
type ThirdPartyRequest struct {
	Method      string // GET, HEAD or POST
	URL         string // https URL whose host matches the calling procedure's Sources()
	Body        []byte
	ContentType string
	// Accept sets the Accept header when it is not empty.
	Accept string
	// KeySource names the source whose configured key to attach, where keyPlacements says that
	// source takes it. The client attaches it; procedures never handle it.
	KeySource string
	// Timeout overrides the default HTTP timeout for this request (at most 10 minutes).
	Timeout time.Duration
	// MaxBody caps the response body: 0 means 10 MiB, and it is at most 256 MiB.
	MaxBody int64
}

// ThirdPartyResponse is a response from a third-party source, its body capped at the request's
// MaxBody (10 MiB by default).
type ThirdPartyResponse struct {
	Status int
	Header map[string][]string
	Body   []byte
	// Truncated marks a body cut at the cap. Consumers needing a complete document must
	// reject it.
	Truncated bool
}

// HeaderValue is the first value of the named header, matched case-insensitively,
// or "" if there is none.
func (r ThirdPartyResponse) HeaderValue(name string) string { return http.Header(r.Header).Get(name) }

// ThirdPartyHTTP talks to the hosts a procedure declared in Sources().
type ThirdPartyHTTP interface {
	Do(ctx context.Context, r ThirdPartyRequest) (ThirdPartyResponse, error)
}

type thirdParty struct {
	e       *Egress
	sources []string
}

// MatchSource reports whether host matches a declared source pattern. It supports exact hosts,
// "*.x" subdomains and a single internal wildcard label such as "s3.*.amazonaws.com". Internal
// wildcards match one [a-z0-9-]+ label.
func MatchSource(pattern, host string) bool {
	if rest, ok := strings.CutPrefix(pattern, "*."); ok && !strings.Contains(rest, "*") {
		return strings.HasSuffix(host, "."+rest)
	}
	if !strings.Contains(pattern, "*") {
		return host == pattern
	}
	pl, hl := strings.Split(pattern, "."), strings.Split(host, ".")
	if len(pl) != len(hl) {
		return false
	}
	for i, p := range pl {
		if p == "*" {
			if hl[i] == "" || strings.Trim(hl[i], "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
				return false
			}
		} else if p != hl[i] {
			return false
		}
	}
	return true
}

func (t *thirdParty) Do(ctx context.Context, r ThirdPartyRequest) (res ThirdPartyResponse, err error) {
	defer func() { noteRelay(ctx, err) }()
	e := t.e
	u, pattern, via, err := t.sourceURL(r)
	if via != nil {
		defer func() {
			if err != nil {
				err = via.wrap(err, e.opts.Redactor)
			}
		}()
	}
	if err != nil {
		return ThirdPartyResponse{}, err
	}
	key, pl, err := e.attachKey(&r, u)
	if err != nil {
		return ThirdPartyResponse{}, err
	}
	if err := e.relayLatched(socksDest{}); err != nil {
		return ThirdPartyResponse{}, t.scrub(err)
	}
	if err := wait(ctx, e.sourceLimiter(pattern)); err != nil {
		return ThirdPartyResponse{}, err
	}
	timeout := requestTimeout(r.Timeout, e.opts.HTTPTimeout)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	call := t.newSourceCall(ctx, r, u, via != nil)
	if call != nil {
		ctx = context.WithValue(ctx, sourceCallKey{}, call)
	}
	hreq, err := t.newRequest(ctx, r, u, key, pl)
	if err != nil {
		return ThirdPartyResponse{}, t.scrub(err)
	}
	if call != nil {
		hreq = hreq.WithContext(httptrace.WithClientTrace(hreq.Context(), call.trace()))
	}
	resp, err := e.thirdParty.Do(hreq)
	call.finish(err)
	if err != nil {
		return ThirdPartyResponse{}, t.scrub(err)
	}
	defer resp.Body.Close()
	limit := bodyLimit(r.MaxBody)
	var data []byte
	var truncated bool
	if r.MaxBody > 0 && resp.ContentLength >= 0 && resp.ContentLength <= limit {
		data, truncated, err = readSized(resp.Body, limit, resp.ContentLength)
	} else {
		data, truncated, err = readCapped(resp.Body, int(limit))
	}
	if err != nil {
		return ThirdPartyResponse{}, t.scrub(err)
	}
	return ThirdPartyResponse{Status: resp.StatusCode, Header: resp.Header, Body: data, Truncated: truncated}, nil
}

// sourceURL validates method, declared source and policy, returning the matched source pattern
// and the URL, rebased to the host's broker or by the test hook. A request to a host with a
// broker returns its brokerRoute even with an error, so that the error names the broker.
func (t *thirdParty) sourceURL(r ThirdPartyRequest) (*url.URL, string, *brokerRoute, error) {
	e := t.e
	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		return nil, "", nil, fmt.Errorf("method %q is not permitted for third-party requests", r.Method)
	}
	u, err := url.Parse(r.URL)
	if err != nil || u.Host == "" {
		return nil, "", nil, fmt.Errorf("invalid third-party URL %q", e.opts.Redactor.Redact(r.URL))
	}
	if u.Scheme != "https" || u.User != nil {
		return nil, "", nil, errors.New("third-party requests must be https without userinfo")
	}
	host := dnsname.Normalise(u.Hostname())
	i := slices.IndexFunc(t.sources, func(s string) bool { return MatchSource(s, host) })
	if i < 0 {
		return nil, "", nil, fmt.Errorf("host %s is not one of this procedure's sources", host)
	}
	pattern := t.sources[i]
	broker, ok := e.opts.Brokers[host]
	var via *brokerRoute
	if ok {
		via = &brokerRoute{source: host, broker: brokerHostPort(broker)}
		if err := t.brokerRefusal(broker); err != nil {
			return nil, "", via, err
		}
	}
	if err := t.policyRefusal(host); err != nil {
		return nil, "", via, err
	}
	if !ok {
		if err := e.rebase(u, host, pattern); err != nil {
			return nil, "", nil, err
		}
		return u, pattern, nil, nil
	}
	u.Scheme, u.Host = broker.Scheme, broker.Host
	return u, pattern, via, nil
}

// brokerRefusal rejects a broker whose host the scope classifies as in scope or excluded: a
// hostname by its classification, and an address (localhost as 127.0.0.1) inside an in-scope
// netblock or an excluded range. The addresses a broker hostname resolves to are not checked, as
// for a source hostname.
func (t *thirdParty) brokerRefusal(broker *url.URL) error {
	host, ip := broker.Hostname(), broker.Hostname()
	if isLocalhost(host) {
		ip = "127.0.0.1"
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return t.policyRefusal(host)
	}
	p := t.e.policy()
	if p == nil || p.Scope == nil {
		return nil
	}
	a, class := a.Unmap(), scope.Candidate
	if p.Scope.InScopeIP(a) {
		class = scope.InScope
	} else if excluded, _ := p.Scope.ExcludedFor(a, true); excluded {
		class = scope.Excluded
	}
	if class == scope.InScope || class == scope.Excluded {
		return fmt.Errorf("host %s is %s; third-party clients never contact it", host, class)
	}
	return nil
}

// brokerHostPort is the broker's host and port, the port given by its scheme when the base URL
// has none.
func brokerHostPort(broker *url.URL) string {
	return net.JoinHostPort(broker.Hostname(), cmp.Or(broker.Port(), strconv.Itoa(weburl.DefaultPort(broker.Scheme))))
}

// brokerRoute is a request sent to a broker in place of its source.
type brokerRoute struct {
	source, broker string // the source's hostname and the broker's host:port
}

// wrap names the source and the broker in err, which stays err to errors.Is and errors.As, and
// adds a hint at sources.ca_file to a certificate failure. The whole message is redacted.
func (b *brokerRoute) wrap(err error, red *config.Redactor) error {
	msg := fmt.Sprintf("host %s via broker %s: %s", b.source, b.broker, err)
	if se, ok := errors.AsType[*scrubbedError](err); ok && se.cert != nil {
		if untrustedIssuer(se.cert.Err) {
			msg += "; if the broker's certificate is from a private CA, add the CA to sources.ca_file"
		} else {
			msg += "; check the broker's certificate and sources.ca_file"
		}
	}
	return &brokerError{msg: red.Redact(msg), err: err}
}

// untrustedIssuer reports whether a certificate verification failure is about who issued the
// certificate rather than the certificate itself. Go's macOS verifier reports some untrusted
// chains, such as a leaf from a CA the system doesn't know, as an untyped error rather than
// x509.UnknownAuthorityError, so any failure that isn't a hostname or validity problem counts.
func untrustedIssuer(err error) bool {
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return true
	}
	_, host := errors.AsType[x509.HostnameError](err)
	_, invalid := errors.AsType[x509.CertificateInvalidError](err)
	return !host && !invalid
}

// brokerError is an error of a request sent to a broker, naming the source and the broker.
type brokerError struct {
	msg string
	err error
}

func (e *brokerError) Error() string { return e.msg }
func (e *brokerError) Unwrap() error { return e.err }

// policyRefusal rejects source hosts classified in scope or excluded. Candidate status alone
// does not reject a declared source: an in-scope redirect may have recorded an external storage
// endpoint or API host as a candidate.
func (t *thirdParty) policyRefusal(host string) error {
	p := t.e.policy()
	if p == nil || p.Scope == nil {
		return nil
	}
	if c := p.Scope.ClassifyHost(host); c.Class == scope.InScope || c.Class == scope.Excluded {
		return fmt.Errorf("host %s is %s; third-party clients never contact it", host, c.Class)
	}
	return nil
}

// rebase points u at the base URL Options.SourceBaseURLs gives for host or, failing that, for
// pattern. Without either it leaves u alone.
func (e *Egress) rebase(u *url.URL, host, pattern string) error {
	base, ok := e.opts.SourceBaseURLs[host]
	if !ok {
		base, ok = e.opts.SourceBaseURLs[pattern]
	}
	if !ok {
		return nil
	}
	b, err := url.Parse(base)
	if err != nil {
		return err
	}
	u.Scheme, u.Host = b.Scheme, b.Host
	return nil
}

// keyPlacement is where a source takes its API key.
type keyPlacement struct {
	header, prefix string // the header, and what goes before the key in its value ("Bearer ")
	param          string // the query parameter
	// bodyField is the JSON body field that takes the key in place of param, for a request with
	// a body.
	bodyField string
}

// keyPlacements says where each source that takes a key wants it: the one place a source's key
// placement is written.
var keyPlacements = map[string]keyPlacement{
	"abusech":        {header: "Auth-Key"},
	"censys":         {header: "Authorization", prefix: "Bearer "},
	"certspotter":    {header: "Authorization", prefix: "Bearer "},
	"chaos":          {header: "Authorization"},
	"github":         {header: "Authorization", prefix: "Bearer "},
	"nvd":            {header: "apiKey"},
	"securitytrails": {header: "APIKEY"},
	"shodan":         {param: "key"},
	"virustotal":     {header: "x-apikey"},
	"whoisxml":       {param: "apiKey", bodyField: "apiKey"},
}

// attachKey puts the source's configured key in the query or the JSON body, where keyPlacements
// says, and returns the key and placement. newRequest puts it in the header.
func (e *Egress) attachKey(r *ThirdPartyRequest, u *url.URL) (config.Secret, keyPlacement, error) {
	if r.KeySource == "" {
		return "", keyPlacement{}, nil
	}
	source := strings.ToLower(r.KeySource)
	pl, ok := keyPlacements[source]
	if !ok {
		return "", pl, fmt.Errorf("no key placement for %s", r.KeySource)
	}
	key, ok := e.opts.Keys[source]
	if !ok {
		return key, pl, fmt.Errorf("no key configured for %s", r.KeySource)
	}
	switch {
	case pl.bodyField != "" && len(r.Body) > 0:
		var obj map[string]any
		dec := json.NewDecoder(bytes.NewReader(r.Body))
		dec.UseNumber() // keep numbers as written: a float64 round trip would change large ones
		if err := dec.Decode(&obj); err != nil || obj == nil || !atEOF(dec) {
			return key, pl, errors.New("a key body field needs a JSON object body")
		}
		obj[pl.bodyField] = key.Reveal()
		r.Body, _ = json.Marshal(obj)
	case pl.param != "":
		q := u.Query()
		q.Set(pl.param, key.Reveal())
		u.RawQuery = q.Encode()
	}
	return key, pl, nil
}

// atEOF reports whether dec has nothing left but white space, as json.Unmarshal requires.
func atEOF(dec *json.Decoder) bool {
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}

// newRequest builds the HTTP request, adding User-Agent, content type, Accept and the key
// header pl names, if any.
func (t *thirdParty) newRequest(ctx context.Context, r ThirdPartyRequest, u *url.URL, key config.Secret, pl keyPlacement) (*http.Request, error) {
	var body io.Reader
	if len(r.Body) > 0 {
		body = bytes.NewReader(r.Body)
	}
	hreq, err := http.NewRequestWithContext(ctx, r.Method, u.String(), body)
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("User-Agent", t.e.opts.UserAgent)
	if r.ContentType != "" {
		hreq.Header.Set("Content-Type", r.ContentType)
	}
	if r.Accept != "" {
		hreq.Header.Set("Accept", r.Accept)
	}
	if pl.header != "" {
		hreq.Header.Set(pl.header, pl.prefix+key.Reveal())
	}
	return hreq, nil
}

// scrub removes key values from an error, including the URL net/http embeds. It keeps whether
// the request timed out or was cancelled, and the relay's failure (a *RelayError) when it was
// one, which callers classify, but not the original chain, whose messages could still hold a key.
func (t *thirdParty) scrub(err error) error {
	s := &scrubbedError{msg: t.e.opts.Redactor.Redact(err.Error())}
	var to interface{ Timeout() bool }
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		s.causes, s.timeout = append(s.causes, context.DeadlineExceeded), true
	case errors.Is(err, context.Canceled):
		s.causes = append(s.causes, context.Canceled)
	}
	if re := relayFault(err); re != nil {
		// A copy that says the same words, redacted: the relay's own error needs no scrubbing
		// but shares the redactor with every other message.
		cp := *re
		cp.msg = t.e.opts.Redactor.Redact(re.Error())
		s.causes = append(s.causes, &cp)
	}
	s.timeout = s.timeout || errors.As(err, &to) && to.Timeout()
	s.cert, _ = errors.AsType[*tls.CertificateVerificationError](err)
	return s
}

// scrubbedError is a third-party request's error with key values removed from its message.
type scrubbedError struct {
	msg     string
	causes  []error // context.DeadlineExceeded, context.Canceled and the relay's *RelayError
	timeout bool
	// cert is the certificate failure, if any, for a broker's error to explain. It is not a
	// cause: only its words, in msg, are passed on.
	cert *tls.CertificateVerificationError
}

func (e *scrubbedError) Error() string   { return e.msg }
func (e *scrubbedError) Unwrap() []error { return e.causes }
func (e *scrubbedError) Timeout() bool   { return e.timeout }

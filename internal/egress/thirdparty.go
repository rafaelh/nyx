package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/scope"
)

const (
	maxThirdPartyBody = 10 << 20
	maxThirdPartyWait = 120 * time.Second
)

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
	// Timeout overrides the default HTTP timeout for this request (at most 120 s).
	Timeout time.Duration
}

// ThirdPartyResponse is a response from a third-party source (body capped at 10 MiB).
type ThirdPartyResponse struct {
	Status int
	Header map[string][]string
	Body   []byte
	// Truncated marks the 10 MiB body cap. Consumers needing a complete document must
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

// matchSource supports exact hosts, "*.x" subdomains and a single internal wildcard label such
// as "s3.*.amazonaws.com". Internal wildcards match one [a-z0-9-]+ label.
func matchSource(pattern, host string) bool {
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
	u, pattern, err := t.sourceURL(r)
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
	timeout := e.opts.HTTPTimeout
	if r.Timeout > 0 {
		timeout = min(r.Timeout, maxThirdPartyWait)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	hreq, err := t.newRequest(ctx, r, u, key, pl)
	if err != nil {
		return ThirdPartyResponse{}, t.scrub(err)
	}
	resp, err := e.thirdParty.Do(hreq)
	if err != nil {
		return ThirdPartyResponse{}, t.scrub(err)
	}
	defer resp.Body.Close()
	data, truncated, err := readCapped(resp.Body, maxThirdPartyBody)
	if err != nil {
		return ThirdPartyResponse{}, t.scrub(err)
	}
	return ThirdPartyResponse{Status: resp.StatusCode, Header: resp.Header, Body: data, Truncated: truncated}, nil
}

// sourceURL validates method, declared source and policy, returning the matched source pattern
// and any test-rebased URL.
func (t *thirdParty) sourceURL(r ThirdPartyRequest) (*url.URL, string, error) {
	e := t.e
	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		return nil, "", fmt.Errorf("method %q is not permitted for third-party requests", r.Method)
	}
	u, err := url.Parse(r.URL)
	if err != nil || u.Host == "" {
		return nil, "", fmt.Errorf("invalid third-party URL %q", e.opts.Redactor.Redact(r.URL))
	}
	if u.Scheme != "https" || u.User != nil {
		return nil, "", errors.New("third-party requests must be https without userinfo")
	}
	host := dnsname.Normalise(u.Hostname())
	i := slices.IndexFunc(t.sources, func(s string) bool { return matchSource(s, host) })
	if i < 0 {
		return nil, "", fmt.Errorf("host %s is not one of this procedure's sources", host)
	}
	pattern := t.sources[i]
	if err := t.policyRefusal(host); err != nil {
		return nil, "", err
	}
	if err := e.rebase(u, host, pattern); err != nil {
		return nil, "", err
	}
	return u, pattern, nil
}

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
	return s
}

// scrubbedError is a third-party request's error with key values removed from its message.
type scrubbedError struct {
	msg     string
	causes  []error // context.DeadlineExceeded, context.Canceled and the relay's *RelayError
	timeout bool
}

func (e *scrubbedError) Error() string   { return e.msg }
func (e *scrubbedError) Unwrap() []error { return e.causes }
func (e *scrubbedError) Timeout() bool   { return e.timeout }

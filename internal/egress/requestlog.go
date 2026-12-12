package egress

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
)

// RequestRecord is one request nyx made through egress, identified as the platform's relay, resolver
// and source broker would log it. A field with no value for the request is left empty.
type RequestRecord struct {
	// ID tells one recorded request from another. It is stored but never exported.
	ID string `json:"id"`
	// Type is http (a target HTTP or HTTPS request), tcp (a port check), dns or source (a
	// third-party request).
	Type string `json:"type"`
	// Address and Port are the target's, or the DNS resolver's. Host and Port are a source's
	// hostname and port as nyx asked for them.
	Address string `json:"address,omitempty"`
	Host    string `json:"host,omitempty"`
	Port    int    `json:"port,omitempty"`
	// URL is the requested URL of an http or source request, with secrets masked.
	URL string `json:"url,omitempty"`
	// ServerName is the TLS server name of an HTTPS target request.
	ServerName string `json:"server_name,omitempty"`
	// Transport (udp or tcp), Name and RecordType describe a DNS query.
	Transport  string `json:"transport,omitempty"`
	Name       string `json:"name,omitempty"`
	RecordType string `json:"record_type,omitempty"`
	// Route is direct, relay, broker or relay-broker. BrokerURL is the URL the broker received.
	Route     string `json:"route,omitempty"`
	BrokerURL string `json:"broker_url,omitempty"`
	// Local is the ip:port of nyx's socket: to the relay or broker when routed through one.
	Local string `json:"local,omitempty"`
	// OpenedAt is when the TCP connection was established; SentAt is when the request left nyx.
	OpenedAt time.Time `json:"opened_at,omitzero"`
	SentAt   time.Time `json:"sent_at,omitzero"`
	// Outcome is refused, timeout, unreachable, no-answer or failed; empty on success.
	Outcome string `json:"outcome,omitempty"`
	// RequestID is the value of the request-ID header sent with a target HTTP request.
	RequestID string `json:"request_id,omitempty"`
}

// The Type of a RequestRecord.
const (
	requestHTTP   = "http"
	requestTCP    = "tcp"
	requestDNS    = "dns"
	requestSource = "source"
)

// The Outcome of a RequestRecord that did not get an answer.
const (
	reqRefused     = "refused"
	reqTimeout     = "timeout"
	reqUnreachable = "unreachable"
	reqNoAnswer    = "no-answer"
	reqFailed      = "failed"
)

// The Route of a RequestRecord.
const (
	routeDirect      = "direct"
	routeRelay       = "relay"
	routeBroker      = "broker"
	routeRelayBroker = "relay-broker"
)

// Requests returns the requests recorded on the recorder's context, in the order they were
// recorded. That is mostly the order they were made, but a pooled connection's DNS queries are
// recorded when a job first uses the connection, which may be long after they were made.
func (r *RelayRecorder) Requests() []RequestRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.reqs)
}

// add records rec, unless a request with its ID is already recorded: a pooled connection's DNS
// queries reach every job that uses the connection, and a job that opened it too gets them once.
func (r *RelayRecorder) add(rec RequestRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.reqIDs == nil {
		r.reqIDs = map[string]bool{}
	}
	if r.reqIDs[rec.ID] {
		return
	}
	r.reqIDs[rec.ID] = true
	r.reqs = append(r.reqs, rec)
}

// cancelled reports whether ctx was cancelled, which ends a run's work: what it was doing is no
// request worth recording. A deadline that passed is not.
func cancelled(ctx context.Context) bool { return errors.Is(ctx.Err(), context.Canceled) }

// recorderOf is the recorder ctx carries, or nil.
func recorderOf(ctx context.Context) *RelayRecorder {
	rec, _ := ctx.Value(recorderKey{}).(*RelayRecorder)
	return rec
}

// newRecordID is a random identifier of 128 bits, as 32 hexadecimal digits.
func newRecordID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails: crypto/rand.Read crashes the program rather than return an error
	return hex.EncodeToString(b[:])
}

// requestID is the value of the request-ID header of the next target request.
func (e *Egress) requestID() string {
	if e.opts.NewRequestID != nil {
		return e.opts.NewRequestID()
	}
	return newRecordID()
}

// route is how nyx's own connections leave this machine, without a broker.
func (e *Egress) route() string {
	if e.opts.Relay != nil {
		return routeRelay
	}
	return routeDirect
}

// maskedURL is raw as a recorded URL: with every secret in it masked.
func (e *Egress) maskedURL(raw string) string {
	return e.opts.Redactor.Redact(maskURL(raw))
}

// maskedQueryNames are the names, in lower case, of the query parameters whose values a recorded
// URL masks.
var maskedQueryNames = map[string]bool{
	"key": true, "apikey": true, "api_key": true, "api-key": true, "token": true, "access_token": true,
	"refresh_token": true, "id_token": true, "auth": true, "authorization": true, "password": true,
	"passwd": true, "pwd": true, "secret": true, "client_secret": true, "sig": true, "signature": true,
	"session": true, "sessionid": true, "session_id": true, "sid": true, "jsessionid": true,
	"phpsessid": true, "x-amz-signature": true, "x-amz-credential": true, "x-amz-security-token": true,
	"x-goog-signature": true, "x-goog-credential": true,
}

// secretMask replaces a secret in a recorded URL.
const secretMask = "****"

// maskURL is raw with the value of every query parameter whose name, ignoring case, is on the list
// of names for keys, tokens, signatures, passwords and sessions replaced by ****, as is any
// password in its user information. The rest of the URL, including the parameters' order, is
// kept as it is.
func maskURL(raw string) string {
	rest, fragment := raw, ""
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest, fragment = rest[:i], rest[i:]
	}
	rest, query, hasQuery := strings.Cut(rest, "?")
	rest = maskPassword(rest)
	if hasQuery {
		pairs := strings.Split(query, "&")
		for i, p := range pairs {
			name, _, hasValue := strings.Cut(p, "=")
			if !hasValue {
				continue
			}
			if n, err := url.QueryUnescape(name); err == nil {
				name = n
			}
			if maskedQueryNames[strings.ToLower(name)] {
				pairs[i] = p[:strings.IndexByte(p, '=')+1] + secretMask
			}
		}
		rest += "?" + strings.Join(pairs, "&")
	}
	return rest + fragment
}

// maskPassword is the URL up to its query, with the password of its user information masked.
func maskPassword(s string) string {
	_, after, ok := strings.Cut(s, "://")
	if !ok {
		return s
	}
	start := len(s) - len(after)
	authority := after
	if i := strings.IndexByte(authority, '/'); i >= 0 {
		authority = authority[:i]
	}
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return s
	}
	user, _, hasPassword := strings.Cut(authority[:at], ":")
	if !hasPassword {
		return s
	}
	return s[:start] + user + ":" + secretMask + s[start+at:]
}

// recordSink is where a request's record goes: the job's recorder or, for the lookups that open
// a pooled connection, that connection's own log.
type recordSink interface{ add(RequestRecord) }

// dialScope is the log of the DNS queries a transport's dial makes to open one connection. It is
// the connection's, not the dialling job's, because the transport may give the connection to
// another job's request, which then records the same queries.
type dialScope struct {
	mu   sync.Mutex
	recs []RequestRecord
}

type dialScopeKey struct{}

func (s *dialScope) add(rec RequestRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs = append(s.recs, rec)
}

func (s *dialScope) records() []RequestRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.recs)
}

// sinkOf is where a DNS query made with ctx is recorded: its dial's connection log, else its
// job's recorder; nil when it is recorded nowhere.
func sinkOf(ctx context.Context) recordSink {
	if s, ok := ctx.Value(dialScopeKey{}).(*dialScope); ok {
		return s
	}
	if rec := recorderOf(ctx); rec != nil {
		return rec
	}
	return nil
}

// connNote is what a dial learns about the connection it made or tried, for the request log.
type connNote struct {
	// tried is set once nyx has made a connection attempt, as opposed to refusing to by itself.
	tried bool
	// local is the address of nyx's socket to the relay, once there is one.
	local string
	// failed are the connection attempts that failed, when the dial made several.
	failed []dialFailure
}

// dialFailure is one failed connection attempt.
type dialFailure struct {
	start time.Time
	err   error
	local string
}

func (n *connNote) setTried() {
	if n != nil {
		n.tried = true
	}
}

func (n *connNote) setLocal(a net.Addr) {
	if n != nil && a != nil {
		n.local = a.String()
	}
}

// connectOutcome is the outcome of a connection to a destination that failed with err.
func connectOutcome(err error) string {
	if o, ok := relayOutcome(err); ok {
		return o.requestOutcome()
	}
	if re := relayFault(err); re != nil {
		if !re.HasReply {
			if cf, ok := errors.AsType[*connectFailure](err); ok && cf.timedOut {
				return reqTimeout
			}
			return reqFailed
		}
		o, _ := replyOutcome(re.Reply) // 0 for a reply that says nothing of the target
		return o.requestOutcome()
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return reqRefused
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return reqUnreachable
	case timedOut(err):
		return reqTimeout
	}
	return reqFailed
}

// requestOutcome is the recorded outcome of a connection the relay answered with o.
func (o connOutcome) requestOutcome() string {
	switch o {
	case outcomeRefused:
		return reqRefused
	case outcomeTimeout:
		return reqTimeout
	case outcomeUnreachable:
		return reqUnreachable
	}
	return reqFailed
}

// sentOutcome is the outcome of a request that failed with err after nyx had sent it: no answer
// when none came in time or the connection closed without one.
func sentOutcome(err error) string {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return reqRefused
	case timedOut(err), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		errors.Is(err, context.Canceled), errors.Is(err, ErrHTTPTimeout):
		return reqNoAnswer
	}
	return reqFailed
}

// --- Target HTTP ---

// httpLog records the requests of one target fetch, each address it tries being one.
type httpLog struct {
	ctx context.Context // the job's, to tell cancellation from failure
	// fetch is the fetch's own, which the HTTP timeout cancels: a dial it cuts short timed out.
	fetch context.Context
	e     *Egress
	rec   *RelayRecorder
	base  RequestRecord
	rid   string // the request-ID header's value, "" without one
	// serverName is the name an HTTPS request sends in its TLS handshake, "" when it sends none.
	// A request records it once the handshake has begun, whether or not the handshake completes.
	serverName string

	mu    sync.Mutex
	cur   *RequestRecord // the request on the open connection, not yet recorded
	wrote bool
	tlsAt time.Time // when the TLS handshake began
}

// newHTTPLog is the log of a fetch of reqURL from host, or nil when ctx records nothing. fetch is
// the fetch's own context, which the HTTP timeout cancels.
func (e *Egress) newHTTPLog(ctx, fetch context.Context, tg target, host, reqURL, rid string) *httpLog {
	rec := recorderOf(ctx)
	if rec == nil {
		return nil
	}
	base := RequestRecord{Type: requestHTTP, Port: tg.port, URL: e.maskedURL(reqURL), Route: e.route()}
	l := &httpLog{ctx: ctx, fetch: fetch, e: e, rec: rec, base: base, rid: rid}
	if _, err := netip.ParseAddr(host); err != nil && tg.scheme == "https" {
		// crypto/tls sends the name without a trailing dot.
		l.serverName = strings.TrimSuffix(host, ".")
	}
	return l
}

func (l *httpLog) record(a netip.Addr) RequestRecord {
	r := l.base
	r.ID, r.Address = newRecordID(), a.String()
	return r
}

// dialFailed records an address whose connection failed with err, started at start.
func (l *httpLog) dialFailed(a netip.Addr, start time.Time, err error, n *connNote) {
	if l == nil || !n.tried || cancelled(l.ctx) {
		return
	}
	r := l.record(a)
	r.Local, r.SentAt, r.Outcome = n.local, start, connectOutcome(err)
	if errors.Is(err, context.Canceled) && errors.Is(context.Cause(l.fetch), ErrHTTPTimeout) {
		// The transport's dial outlives the fetch's context: the HTTP timeout ends it by
		// cancelling it once the fetch returns.
		r.Outcome = reqTimeout
	}
	if l.rid != "" {
		// Each address tried has an ID of its own; the header carries only the one that connects.
		r.RequestID = l.e.requestID()
	}
	l.rec.add(r)
}

// connected notes the connection to a, which the request will be sent on.
func (l *httpLog) connected(a netip.Addr, c net.Conn) {
	if l == nil {
		return
	}
	r := l.record(a)
	r.Local, r.OpenedAt = c.LocalAddr().String(), l.e.opts.Now()
	l.mu.Lock()
	l.cur, l.wrote, l.tlsAt = &r, false, time.Time{}
	l.mu.Unlock()
}

// trace stamps the request on the open connection; nil when there is no log.
func (l *httpLog) trace() *httptrace.ClientTrace {
	if l == nil {
		return nil
	}
	return &httptrace.ClientTrace{
		TLSHandshakeStart: func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.tlsAt.IsZero() {
				l.tlsAt = l.e.opts.Now()
			}
			if l.cur != nil {
				l.cur.ServerName = l.serverName
			}
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.cur != nil {
				l.cur.SentAt, l.cur.RequestID, l.wrote = l.e.opts.Now(), l.rid, true
			}
		},
	}
}

// finish records the request on the open connection, if any, once the client has returned err
// (nil for a response). timedOut says the HTTP timeout ended the request.
func (l *httpLog) finish(err error, timedOut bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	r := l.cur
	l.cur = nil
	wrote, tlsAt := l.wrote, l.tlsAt
	l.mu.Unlock()
	if r == nil {
		return
	}
	r.RequestID = cmp.Or(r.RequestID, l.rid) // the value the request carries, or would have once its handshake ended
	// Without a request written, the TLS handshake was, or nothing at all.
	r.SentAt = cmp.Or(r.SentAt, tlsAt, r.OpenedAt)
	r.Outcome = attemptOutcome(err, wrote)
	if err != nil && timedOut {
		r.Outcome = reqNoAnswer
	}
	l.rec.add(*r)
}

// attemptOutcome is the outcome of a request on an open connection that ended with err (nil for
// a response): wrote says the request was sent.
func attemptOutcome(err error, wrote bool) string {
	switch {
	case err == nil:
		return ""
	case wrote:
		return sentOutcome(err)
	case timedOut(err):
		return reqNoAnswer
	}
	return reqFailed
}

// --- Port checks ---

// recordPortCheck records a connect to addr:port that began at start and gave err, or, when err is
// nil, the connection conn.
func (e *Egress) recordPortCheck(ctx context.Context, addr netip.Addr, port int, start time.Time, conn net.Conn, err error, n *connNote) {
	rec := recorderOf(ctx)
	if rec == nil || cancelled(ctx) {
		return
	}
	r := RequestRecord{ID: newRecordID(), Type: requestTCP, Address: addr.String(), Port: port, Route: e.route(), SentAt: start}
	switch {
	case err != nil:
		if !n.tried {
			return
		}
		r.Local, r.Outcome = n.local, connectOutcome(err)
	default:
		r.Local, r.OpenedAt = conn.LocalAddr().String(), e.opts.Now()
	}
	rec.add(r)
}

// --- DNS ---

// openedConn is a connection to a resolver that remembers when it opened, so that a query on it
// from a later job records that time.
type openedConn struct {
	net.Conn
	openedAt time.Time
}

// openedAtOf is when c, which may be an openedConn, was opened.
func openedAtOf(c net.Conn) time.Time {
	if oc, ok := c.(*openedConn); ok {
		return oc.openedAt
	}
	return time.Time{}
}

// dnsQuery is the record of a query for m to the resolver at addr over transport, before it is sent.
func (e *Egress) dnsQuery(m *dns.Msg, addr, transport string) RequestRecord {
	r := RequestRecord{ID: newRecordID(), Type: requestDNS, Transport: transport, Route: e.route()}
	if host, ps, err := net.SplitHostPort(addr); err == nil {
		r.Address = host
		r.Port, _ = strconv.Atoi(ps)
	} else {
		r.Address = addr
	}
	if len(m.Question) > 0 {
		q := m.Question[0]
		r.Name, r.RecordType = cmp.Or(strings.TrimSuffix(q.Name, "."), "."), dns.TypeToString[q.Qtype]
	}
	return r
}

// recordDNS records r, a query that was sent, to where ctx's DNS queries go. err is how the
// exchange ended: nil for any answer.
func recordDNS(ctx context.Context, r RequestRecord, err error) {
	sink := sinkOf(ctx)
	if sink == nil || cancelled(ctx) {
		return
	}
	switch {
	case err != nil && ctx.Err() != nil:
		// The deadline passed, which closes the connection: the read fails as closed, not as
		// timed out.
		r.Outcome = reqNoAnswer
	case err != nil:
		r.Outcome = sentOutcome(err)
	}
	sink.add(r)
}

// --- Third-party requests ---

// sourceConn is a connection the third-party transport dialled. It carries what a request on it
// records: when and where it opened, and the DNS queries made to open it.
type sourceConn struct {
	net.Conn
	openedAt time.Time
	local    string
	lookups  []RequestRecord
}

// sourceConnOf is the sourceConn under c, which the transport may have wrapped in TLS.
func sourceConnOf(c net.Conn) *sourceConn {
	for c != nil {
		switch v := c.(type) {
		case *sourceConn:
			return v
		case interface{ NetConn() net.Conn }:
			c = v.NetConn()
		default:
			return nil
		}
	}
	return nil
}

// sourceCall is the log of one third-party request, which may be sent more than once.
type sourceCall struct {
	e    *Egress
	ctx  context.Context // the job's, to tell cancellation from failure
	rec  *RelayRecorder
	base RequestRecord

	mu       sync.Mutex
	cur      *RequestRecord // the attempt on the connection it has, not yet recorded
	wrote    bool
	tlsAt    time.Time
	dialConn *sourceConn // the connection this request's dial opened
	used     bool        // whether the request was sent on dialConn
}

type sourceCallKey struct{}

// callOf is the third-party request log ctx belongs to, or nil.
func callOf(ctx context.Context) *sourceCall {
	c, _ := ctx.Value(sourceCallKey{}).(*sourceCall)
	return c
}

// newSourceCall is the log of the request r, which went to u (a broker's URL when brokered), or
// nil when ctx records nothing. It records the URL r names, with the key attached the way the
// source takes it, so that the parameters are in the order the source or its broker logs them.
func (t *thirdParty) newSourceCall(ctx context.Context, r ThirdPartyRequest, u *url.URL, brokered bool) *sourceCall {
	rec := recorderOf(ctx)
	if rec == nil {
		return nil
	}
	e := t.e
	ou, err := url.Parse(r.URL)
	if err != nil {
		return nil
	}
	_, _, _ = e.attachKey(&r, ou) // r is a copy, and the first call had no error
	base := RequestRecord{Type: requestSource, Host: dnsname.Normalise(ou.Hostname()), Port: weburl.DefaultPort(ou.Scheme),
		URL: e.maskedURL(ou.String()), Route: e.route()}
	if p, err := strconv.Atoi(ou.Port()); err == nil {
		base.Port = p
	}
	if brokered {
		base.BrokerURL = e.maskedURL(u.String())
		base.Route = routeBroker
		if e.opts.Relay != nil {
			base.Route = routeRelayBroker
		}
	}
	return &sourceCall{e: e, ctx: ctx, rec: rec, base: base}
}

func (c *sourceCall) record() RequestRecord {
	r := c.base
	r.ID = newRecordID()
	return r
}

// opened notes the connection this request's dial made.
func (c *sourceCall) opened(sc *sourceConn) {
	c.mu.Lock()
	c.dialConn = sc
	c.mu.Unlock()
}

// trace follows the request on the connections the transport gives it.
func (c *sourceCall) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		TLSHandshakeStart: func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.tlsAt.IsZero() {
				c.tlsAt = c.e.opts.Now()
			}
		},
		GotConn: func(info httptrace.GotConnInfo) {
			r := c.record()
			sc := sourceConnOf(info.Conn)
			if sc != nil {
				r.Local, r.OpenedAt = sc.local, sc.openedAt
			} else {
				r.Local = info.Conn.LocalAddr().String()
			}
			c.mu.Lock()
			// The transport sends the request again on a new connection only when the one it
			// had closed without a reply.
			c.closeLocked(reqNoAnswer)
			c.cur, c.wrote = &r, false
			if sc != nil && sc == c.dialConn {
				c.used = true
			}
			c.mu.Unlock()
			if sc != nil {
				for _, l := range sc.lookups {
					c.rec.add(l)
				}
			}
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.cur != nil {
				c.cur.SentAt, c.wrote = c.e.opts.Now(), true
			}
		},
	}
}

// closeLocked records the attempt on the connection it has, if any, as ended with outcome.
func (c *sourceCall) closeLocked(outcome string) {
	r := c.cur
	if r == nil {
		return
	}
	c.cur = nil
	if r.SentAt.IsZero() {
		r.SentAt = c.e.opts.Now()
	}
	r.Outcome = outcome
	c.rec.add(*r)
}

// finish records the attempt that ended with err (nil for a response).
func (c *sourceCall) finish(err error) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur == nil && err != nil && c.dialConn != nil && !c.used {
		// The connection opened and nothing was sent on it: its TLS handshake failed.
		sc := c.dialConn
		r := c.record()
		r.Local, r.OpenedAt, r.SentAt = sc.local, sc.openedAt, cmp.Or(c.tlsAt, sc.openedAt)
		r.Outcome = attemptOutcome(err, false)
		for _, l := range sc.lookups {
			c.rec.add(l)
		}
		c.rec.add(r)
		return
	}
	c.closeLocked(attemptOutcome(err, c.wrote))
}

// noteDial is a dial function that tells the request log about its attempts.
type noteDial func(ctx context.Context, network, hostport string, n *connNote) (net.Conn, error)

// loggedDial is the transport's dial function dial, made to log: it opens the connection as dial
// does and wraps it in a sourceConn, and records the attempts that failed against the request
// that dialled, along with the DNS queries it made.
func (e *Egress) loggedDial(dial noteDial) dialFunc {
	return func(ctx context.Context, network, hostport string) (net.Conn, error) {
		call := callOf(ctx)
		scope := &dialScope{}
		var n connNote
		start := e.opts.Now()
		conn, err := dial(context.WithValue(ctx, dialScopeKey{}, scope), network, hostport, &n)
		if call != nil && !cancelled(call.ctx) {
			for _, rec := range scope.records() {
				call.rec.add(rec)
			}
			if err != nil && len(n.failed) == 0 && n.tried {
				n.failed = append(n.failed, dialFailure{start: start, err: err, local: n.local})
			}
			for _, f := range n.failed {
				r := call.record()
				r.Local, r.SentAt, r.Outcome = f.local, f.start, connectOutcome(f.err)
				call.rec.add(r)
			}
		}
		if err != nil {
			return nil, err
		}
		sc := &sourceConn{Conn: conn, openedAt: e.opts.Now(), local: conn.LocalAddr().String(), lookups: scope.records()}
		if call != nil {
			call.opened(sc)
		}
		return sc, nil
	}
}

package egresstest

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// SOCKS5 reply codes (RFC 1928 §6) that a test scripts for a CONNECT.
const (
	RepSuccess          byte = 0x00
	RepGeneralFailure   byte = 0x01
	RepNotAllowed       byte = 0x02
	RepNetUnreachable   byte = 0x03
	RepHostUnreachable  byte = 0x04
	RepRefused          byte = 0x05
	RepTTLExpired       byte = 0x06
	RepCmdNotSupported  byte = 0x07
	RepAddrNotSupported byte = 0x08
)

// SOCKS5 address types (RFC 1928 §5).
const (
	AtypIPv4   byte = 0x01
	AtypDomain byte = 0x03
	AtypIPv6   byte = 0x04
)

// Handshake is how the fake relay answers a client's greeting.
type Handshake int

const (
	// HandshakeOK selects no authentication, or username/password when RequireAuth was called.
	HandshakeOK Handshake = iota
	// HandshakeClose closes the connection as soon as it is accepted.
	HandshakeClose
	// HandshakeStall reads the greeting and never answers it.
	HandshakeStall
	// HandshakeBadVersion answers the greeting with version 4.
	HandshakeBadVersion
	// HandshakeNoAcceptable answers that no offered method is acceptable (0xFF).
	HandshakeNoAcceptable
	// HandshakeCloseAfterGreeting reads the greeting and closes without answering.
	HandshakeCloseAfterGreeting
)

// Action is how the fake relay answers one CONNECT request.
type Action struct {
	// Rep is the reply code. RepSuccess (the zero value) connects to the destination first:
	// when that connection fails, the fake replies RepRefused instead, as a real relay would.
	Rep byte
	// Close closes the connection without replying.
	Close bool
	// Stall never replies (the client's timeout ends it).
	Stall bool
	// Delay is waited before replying.
	Delay time.Duration
}

// Connect is one CONNECT request the fake relay received.
type Connect struct {
	Atyp byte
	Host string // the address in text form (IPv6 unbracketed), or the domain name as sent
	Port int
	// User and Pass are the credentials the session authenticated with ("" when none).
	User, Pass string
}

// Dest is the destination as host:port (IPv6 bracketed).
func (c Connect) Dest() string { return net.JoinHostPort(c.Host, strconv.Itoa(c.Port)) }

// Session is one connection to the fake relay, whatever happened on it.
type Session struct {
	Methods    []byte // the authentication methods the greeting offered
	User, Pass string // the credentials sent in the RFC 1929 sub-negotiation, if any
	Connect    *Connect
}

// SOCKS5 is a fake SOCKS5 relay on loopback (RFC 1928 CONNECT and RFC 1929 username/password).
// Every connection and CONNECT is logged. A successful CONNECT is forwarded to the address Route
// names for its destination, or to the destination itself when that is a loopback address.
type SOCKS5 struct {
	Addr string // the listener's 127.0.0.1:port

	ln   net.Listener
	live liveConns // client and upstream connections, closed when the test ends

	mu         sync.Mutex
	handshake  Handshake
	hsDelay    time.Duration
	user, pass string // required credentials; "" means no authentication
	scripts    map[string]Action
	decide     func(Connect) (Action, bool)
	routes     map[string]string
	sessions   []Session
	accepts    int
}

// NewSOCKS5 starts a fake relay and registers its cleanup with the test.
func NewSOCKS5(tb testing.TB) *SOCKS5 {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	s := &SOCKS5{Addr: ln.Addr().String(), ln: ln, scripts: map[string]Action{}, routes: map[string]string{}}
	go s.serve()
	// The listener closes first, then the sessions still open: Close alone leaves them running.
	tb.Cleanup(s.live.closeAll)
	tb.Cleanup(s.Close)
	return s
}

// AddrPort is the relay's address.
func (s *SOCKS5) AddrPort() netip.AddrPort { return netip.MustParseAddrPort(s.Addr) }

// Port is the relay's port.
func (s *SOCKS5) Port() int { return int(s.AddrPort().Port()) }

// Close stops the relay: later connections to its address are refused, while sessions already
// open carry on until the test ends.
func (s *SOCKS5) Close() { _ = s.ln.Close() }

// SetHandshake sets how the greeting is answered.
func (s *SOCKS5) SetHandshake(h Handshake) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handshake = h
}

// HandshakeDelay delays the answer to the greeting and to the credentials.
func (s *SOCKS5) HandshakeDelay(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hsDelay = d
}

// RequireAuth makes the relay demand username/password authentication with these credentials.
// A client that doesn't offer the method gets 0xFF; wrong credentials get status 0x01.
func (s *SOCKS5) RequireAuth(user, pass string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.user, s.pass = user, pass
}

// Script sets the answer to CONNECTs for dest ("ip:port" with IPv6 bracketed, or "host:port").
func (s *SOCKS5) Script(dest string, a Action) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scripts[dest] = a
}

// Decide answers CONNECTs that no Script names: when fn reports true, its Action is used;
// otherwise the CONNECT succeeds. fn is called without the relay's lock held, so it may call
// back into s.
func (s *SOCKS5) Decide(fn func(Connect) (Action, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.decide = fn
}

// Route forwards successful CONNECTs for dest to the loopback address to.
func (s *SOCKS5) Route(dest, to string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routes[dest] = to
}

// Sessions is every connection the relay has handled, in order.
func (s *SOCKS5) Sessions() []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Session(nil), s.sessions...)
}

// Accepts is how many connections the relay has accepted.
func (s *SOCKS5) Accepts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepts
}

// Connects is every CONNECT request received, in order.
func (s *SOCKS5) Connects() []Connect {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Connect
	for _, ss := range s.sessions {
		if ss.Connect != nil {
			out = append(out, *ss.Connect)
		}
	}
	return out
}

// Dests is the destination of every CONNECT received, in order.
func (s *SOCKS5) Dests() []string {
	var out []string
	for _, c := range s.Connects() {
		out = append(out, c.Dest())
	}
	return out
}

func (s *SOCKS5) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		if !s.live.add(c) {
			return
		}
		s.mu.Lock()
		s.accepts++
		s.sessions = append(s.sessions, Session{})
		i := len(s.sessions) - 1
		s.mu.Unlock()
		go s.handle(c, i)
	}
}

func (s *SOCKS5) update(i int, fn func(*Session)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.sessions[i])
}

func (s *SOCKS5) settings() (Handshake, time.Duration, string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handshake, s.hsDelay, s.user, s.pass
}

// handle runs one session. Any malformed input closes the connection.
func (s *SOCKS5) handle(c net.Conn, i int) {
	defer c.Close()
	hs, delay, user, pass := s.settings()
	if hs == HandshakeClose {
		return
	}
	methods, ok := readGreeting(c)
	if !ok {
		return
	}
	s.update(i, func(ss *Session) { ss.Methods = methods })
	if hs == HandshakeStall {
		_, _ = io.Copy(io.Discard, c)
		return
	}
	if hs == HandshakeCloseAfterGreeting {
		return
	}
	time.Sleep(delay)
	if hs == HandshakeBadVersion {
		_, _ = c.Write([]byte{0x04, 0x00})
		return
	}
	if hs == HandshakeNoAcceptable {
		_, _ = c.Write([]byte{0x05, 0xFF})
		return
	}
	u, p, ok := s.authenticate(c, i, methods, user, pass, delay)
	if !ok {
		return
	}
	conn, ok := readConnect(c)
	if !ok {
		return
	}
	conn.User, conn.Pass = u, p
	s.update(i, func(ss *Session) { ss.Connect = &conn })
	s.answer(c, conn)
}

// authenticate selects a method and, when credentials are required, checks them.
func (s *SOCKS5) authenticate(c net.Conn, i int, methods []byte, user, pass string, delay time.Duration) (string, string, bool) {
	want := byte(0x00)
	if user != "" || pass != "" {
		want = 0x02
	}
	if !slices.Contains(methods, want) {
		_, _ = c.Write([]byte{0x05, 0xFF})
		return "", "", false
	}
	if _, err := c.Write([]byte{0x05, want}); err != nil || want == 0x00 {
		return "", "", err == nil
	}
	u, p, ok := readUserPass(c)
	if !ok {
		return "", "", false
	}
	s.update(i, func(ss *Session) { ss.User, ss.Pass = u, p })
	time.Sleep(delay)
	if u != user || p != pass {
		_, _ = c.Write([]byte{0x01, 0x01})
		return "", "", false
	}
	_, err := c.Write([]byte{0x01, 0x00})
	return u, p, err == nil
}

func (s *SOCKS5) action(conn Connect) (Action, string) {
	dest := conn.Dest()
	s.mu.Lock()
	a, ok := s.scripts[dest]
	decide := s.decide
	s.mu.Unlock()
	if !ok && decide != nil {
		a, ok = decide(conn)
	}
	if !ok {
		a = Action{}
	}
	s.mu.Lock()
	to, routed := s.routes[dest]
	s.mu.Unlock()
	if !routed {
		if ap, err := netip.ParseAddrPort(dest); err == nil && ap.Addr().IsLoopback() {
			to = dest
		}
	}
	return a, to
}

// answer replies to a CONNECT and, on success, relays bytes both ways until either side closes.
func (s *SOCKS5) answer(c net.Conn, conn Connect) {
	a, to := s.action(conn)
	if a.Stall {
		_, _ = io.Copy(io.Discard, c)
		return
	}
	time.Sleep(a.Delay)
	if a.Close {
		return
	}
	if a.Rep != RepSuccess {
		_, _ = c.Write(reply(a.Rep))
		return
	}
	var up net.Conn
	if to != "" {
		up, _ = net.DialTimeout("tcp", to, 5*time.Second)
	}
	if up == nil {
		_, _ = c.Write(reply(RepRefused))
		return
	}
	if !s.live.add(up) {
		return
	}
	defer up.Close()
	if _, err := c.Write(reply(RepSuccess)); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); closeWrite(up); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); closeWrite(c); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
		return
	}
	_ = c.Close()
}

// reply is a CONNECT reply with BND.ADDR 0.0.0.0:0.
func reply(rep byte) []byte { return []byte{0x05, rep, 0x00, AtypIPv4, 0, 0, 0, 0, 0, 0} }

func readGreeting(r io.Reader) ([]byte, bool) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil || h[0] != 0x05 {
		return nil, false
	}
	m := make([]byte, h[1])
	if _, err := io.ReadFull(r, m); err != nil {
		return nil, false
	}
	return m, true
}

func readUserPass(r io.Reader) (string, string, bool) {
	var v [1]byte
	if _, err := io.ReadFull(r, v[:]); err != nil || v[0] != 0x01 {
		return "", "", false
	}
	u, ok := readLenString(r)
	if !ok {
		return "", "", false
	}
	p, ok := readLenString(r)
	return u, p, ok
}

func readLenString(r io.Reader) (string, bool) {
	var n [1]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return "", false
	}
	b := make([]byte, n[0])
	if _, err := io.ReadFull(r, b); err != nil {
		return "", false
	}
	return string(b), true
}

var errBadRequest = errors.New("bad request")

func readConnect(r io.Reader) (Connect, bool) {
	c, err := parseConnect(r)
	return c, err == nil
}

func parseConnect(r io.Reader) (Connect, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Connect{}, err
	}
	if h[0] != 0x05 || h[1] != 0x01 || h[2] != 0x00 {
		return Connect{}, errBadRequest
	}
	c := Connect{Atyp: h[3]}
	switch h[3] {
	case AtypIPv4, AtypIPv6:
		n := 4
		if h[3] == AtypIPv6 {
			n = 16
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return Connect{}, err
		}
		a, _ := netip.AddrFromSlice(b)
		c.Host = a.String()
	case AtypDomain:
		name, ok := readLenString(r)
		if !ok {
			return Connect{}, errBadRequest
		}
		c.Host = name
	default:
		return Connect{}, errBadRequest
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return Connect{}, err
	}
	c.Port = int(binary.BigEndian.Uint16(p[:]))
	return c, nil
}

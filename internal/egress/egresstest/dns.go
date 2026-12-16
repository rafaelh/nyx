// Package egresstest supplies fake DNS servers and a fake SOCKS5 relay inside egress's network-import boundary for
// tests.
package egresstest

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
)

// DNS scripts loopback answers for all fixture names.
type DNS struct {
	Addr string

	mu       sync.Mutex
	addrs    map[string][]netip.Addr
	cnames   map[string]string
	rcodes   map[string]int
	sufRcode map[string]int
	drop     map[string]bool
	dropType map[string]bool // "name|TYPE" -> received and counted, never answered
	wild     map[string]wildcard
	ptr      map[string][]string
	txt      map[string][]string
	mx       map[string][]mxRecord
	ns       map[string][]string
	soa      map[string]soaRecord
	caa      map[string][]caaRecord
	ds       map[string][]string // the parent's DS records of a zone, as digests
	srv      map[string][]srvRecord
	typeRC   map[string]int // "name|TYPE" -> rcode
	queries  map[string]int
	slow     map[string]time.Duration
	truncUDP map[string]bool      // names whose UDP answers are empty and truncated
	noData   map[string]bool      // suffix -> otherwise unknown names beneath answer NOERROR, no records
	anySuf   map[string]anyAnswer // suffix -> otherwise unknown names beneath answer an address
	// inFlight and maxInFlight count the slow queries being answered at once.
	inFlight, maxInFlight int
	// udpQueries counts the queries received over UDP.
	udpQueries int
	// onQuery, when set, sees each query before it is counted or answered.
	onQuery func(name, qtype string)
	tcp     *countingListener
}

type soaRecord struct{ mname, rname string }

type caaRecord struct {
	flags      uint8
	tag, value string
}

type srvRecord struct {
	priority, weight, port uint16
	target                 string
}

type mxRecord struct {
	pref uint16
	host string
}

// anyAnswer answers every otherwise unknown name beneath a suffix with addrs, unless except
// reports true for the name.
type anyAnswer struct {
	addrs  []netip.Addr
	except func(name string) bool
}

type wildcard struct {
	addrs []netip.Addr
	cname string
	txt   []string
	mx    []mxRecord
}

// NewDNS registers server cleanup with the test.
func NewDNS(tb testing.TB) *DNS {
	tb.Helper()
	d := &DNS{
		addrs: map[string][]netip.Addr{}, cnames: map[string]string{}, rcodes: map[string]int{},
		sufRcode: map[string]int{}, drop: map[string]bool{}, dropType: map[string]bool{}, wild: map[string]wildcard{},
		ptr: map[string][]string{}, txt: map[string][]string{}, mx: map[string][]mxRecord{}, queries: map[string]int{},
		ns: map[string][]string{}, soa: map[string]soaRecord{}, caa: map[string][]caaRecord{}, ds: map[string][]string{}, srv: map[string][]srvRecord{}, typeRC: map[string]int{},
		slow: map[string]time.Duration{}, noData: map[string]bool{}, anySuf: map[string]anyAnswer{},
		truncUDP: map[string]bool{},
	}
	pc, ln := ListenPair(tb)
	// Shutdown closes nothing on a server that never started, so close the sockets here too.
	tb.Cleanup(func() { _ = pc.Close(); _ = ln.Close() })
	d.tcp = &countingListener{Listener: ln}
	for _, srv := range []*mdns.Server{
		{PacketConn: pc, Handler: mdns.HandlerFunc(d.serve)},
		{Listener: d.tcp, Handler: mdns.HandlerFunc(d.serve)},
	} {
		started := make(chan struct{})
		failed := make(chan error, 1)
		srv.NotifyStartedFunc = func() { close(started) }
		go func() { failed <- srv.ActivateAndServe() }()
		select {
		case <-started:
		case err := <-failed:
			tb.Fatalf("fake DNS server did not start: %v", err)
		}
		tb.Cleanup(func() { _ = srv.Shutdown() })
	}
	d.Addr = pc.LocalAddr().String()
	return d
}

// ListenPair opens a UDP socket and a TCP listener on the same loopback port, so a resolver
// address reaches the fake over either transport (DNS through a SOCKS5 relay is TCP only).
func ListenPair(tb testing.TB) (net.PacketConn, net.Listener) {
	tb.Helper()
	var lastErr error
	for range 20 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			tb.Fatal(err)
		}
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err == nil {
			return pc, ln
		}
		lastErr = err
		_ = pc.Close()
	}
	tb.Fatalf("no loopback port free for both UDP and TCP: %v", lastErr)
	return nil, nil
}

// countingListener counts the TCP connections it accepts and keeps them, so a test can close
// them all from the server side.
type countingListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}
	return c, err
}

// TCPConns is how many TCP connections the fake has accepted.
func (d *DNS) TCPConns() int {
	d.tcp.mu.Lock()
	defer d.tcp.mu.Unlock()
	return len(d.tcp.conns)
}

// UDPQueries is how many queries the fake has received over UDP.
func (d *DNS) UDPQueries() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.udpQueries
}

// TruncateUDP makes the fake answer name over UDP with no records and the truncated bit set, as
// a resolver does when the answer is too large for a datagram. Over TCP, name answers in full.
func (d *DNS) TruncateUDP(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.truncUDP[dnsname.Normalise(name)] = true
}

// CloseTCP closes every TCP connection the fake has accepted, as a resolver does to idle
// connections.
func (d *DNS) CloseTCP() {
	d.tcp.mu.Lock()
	defer d.tcp.mu.Unlock()
	for _, c := range d.tcp.conns {
		_ = c.Close()
	}
}

// A supplies family-appropriate address answers for A/AAAA queries.
func (d *DNS) A(name string, addrs ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, a := range addrs {
		d.addrs[dnsname.Normalise(name)] = append(d.addrs[dnsname.Normalise(name)], netip.MustParseAddr(a))
	}
}

// CNAME makes name an alias of target.
func (d *DNS) CNAME(name, target string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cnames[dnsname.Normalise(name)] = dnsname.Normalise(target)
}

// Rcode overrides all query types for name.
func (d *DNS) Rcode(name string, rcode int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rcodes[dnsname.Normalise(name)] = rcode
}

// ClearRcode restores normal answer handling for name.
func (d *DNS) ClearRcode(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.rcodes, dnsname.Normalise(name))
}

// RcodeSuffix overrides all names beneath a suffix.
func (d *DNS) RcodeSuffix(suffix string, rcode int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sufRcode[dnsname.Normalise(suffix)] = rcode
}

// Drop simulates unanswered queries.
func (d *DNS) Drop(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.drop[dnsname.Normalise(name)] = true
}

// Undrop restores replies after a timeout simulation.
func (d *DNS) Undrop(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.drop, dnsname.Normalise(name))
}

// DropType simulates unanswered queries of one type for name: such a query is received and
// counted but never answered, while the name's other types answer normally.
func (d *DNS) DropType(name, qtype string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dropType[typeKey(name, qtype)] = true
}

// UndropType restores replies to the name/type pair that DropType dropped.
func (d *DNS) UndropType(name, qtype string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.dropType, typeKey(name, qtype))
}

// Slow delays the answers for names by delay, so a test can see how many are asked at once.
func (d *DNS) Slow(delay time.Duration, names ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, n := range names {
		d.slow[dnsname.Normalise(n)] = delay
	}
}

// OnQuery calls fn with each query's name and type before the query is counted or answered, on
// the server's goroutine and without the server's lock held, so fn may script the answer (Drop the
// name, say) and a test can act at the moment a lookup is asked rather than poll for it.
func (d *DNS) OnQuery(fn func(name, qtype string)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.onQuery = fn
}

// MaxSlowInFlight is the most queries for Slow names that were being answered at once.
func (d *DNS) MaxSlowInFlight() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.maxInFlight
}

// Wildcard resolves otherwise unknown direct children of zone.
func (d *DNS) Wildcard(zone string, addrs ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	w := wildcard{}
	for _, a := range addrs {
		w.addrs = append(w.addrs, netip.MustParseAddr(a))
	}
	d.wild[dnsname.Normalise(zone)] = w
}

// WildcardTXT gives zone's address wildcard (Wildcard) a TXT record, which every otherwise unknown
// direct child of zone answers.
func (d *DNS) WildcardTXT(zone, text string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	w := d.wild[dnsname.Normalise(zone)]
	w.txt = append(w.txt, text)
	d.wild[dnsname.Normalise(zone)] = w
}

// WildcardMX gives zone's address wildcard (Wildcard) an MX record, which every otherwise unknown
// direct child of zone answers.
func (d *DNS) WildcardMX(zone string, pref int, host string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	w := d.wild[dnsname.Normalise(zone)]
	w.mx = append(w.mx, mxRecord{uint16(pref), host})
	d.wild[dnsname.Normalise(zone)] = w
}

// WildcardCNAME aliases otherwise unknown direct children of zone.
func (d *DNS) WildcardCNAME(zone, target string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.wild[dnsname.Normalise(zone)] = wildcard{cname: dnsname.Normalise(target)}
}

// NoDataSuffix makes every otherwise unknown name beneath suffix (not suffix itself) answer
// NOERROR with no records, as a Cloudflare-hosted zone answers a name that does not exist.
func (d *DNS) NoDataSuffix(suffix string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.noData[dnsname.Normalise(suffix)] = true
}

// AnySuffix makes every otherwise unknown name beneath suffix (not suffix itself), at any depth,
// answer with addrs, unless except reports true for the name, which then answers as though no
// AnySuffix covered it (NXDOMAIN, or no records beneath a NoDataSuffix). A nil except excepts
// nothing. except is called with the server's lock held, so it must not call back into d.
func (d *DNS) AnySuffix(suffix string, except func(name string) bool, addrs ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a := anyAnswer{except: except}
	for _, s := range addrs {
		a.addrs = append(a.addrs, netip.MustParseAddr(s))
	}
	d.anySuf[dnsname.Normalise(suffix)] = a
}

// PTR configures reverse lookup for addr.
func (d *DNS) PTR(addr, hostname string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rev, err := mdns.ReverseAddr(addr)
	if err != nil {
		panic(err)
	}
	d.ptr[dnsname.Normalise(rev)] = append(d.ptr[dnsname.Normalise(rev)], dnsname.Normalise(hostname))
}

// TXT makes name answer TXT queries with text.
func (d *DNS) TXT(name, text string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.txt[dnsname.Normalise(name)] = append(d.txt[dnsname.Normalise(name)], text)
}

// MX accepts ordinary mail hosts or "." for null MX.
func (d *DNS) MX(name string, pref int, host string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.mx[dnsname.Normalise(name)] = append(d.mx[dnsname.Normalise(name)], mxRecord{uint16(pref), host})
}

// NS configures authoritative-server fixtures.
func (d *DNS) NS(name, host string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ns[dnsname.Normalise(name)] = append(d.ns[dnsname.Normalise(name)], dnsname.Normalise(host))
}

// SOA accepts DNS-form responsible mailboxes, including escaped local-part dots.
func (d *DNS) SOA(name, mname, rname string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.soa[dnsname.Normalise(name)] = soaRecord{dnsname.Normalise(mname), rname}
}

// CAA configures certificate-authority fixtures.
func (d *DNS) CAA(name string, flags int, tag, value string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.caa[dnsname.Normalise(name)] = append(d.caa[dnsname.Normalise(name)], caaRecord{uint8(flags), tag, value})
}

// DS gives name a DS record with digest, as its parent zone would for a signed zone.
func (d *DNS) DS(name, digest string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ds[dnsname.Normalise(name)] = append(d.ds[dnsname.Normalise(name)], digest)
}

// SRV accepts "." as the unavailable-service target.
func (d *DNS) SRV(name string, priority, weight, port int, target string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.srv[dnsname.Normalise(name)] = append(d.srv[dnsname.Normalise(name)], srvRecord{uint16(priority), uint16(weight), uint16(port), target})
}

// RcodeType overrides one name/type pair without changing other answers.
func (d *DNS) RcodeType(name, qtype string, rcode int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.typeRC[typeKey(name, qtype)] = rcode
}

// ClearRcodeType removes the response code forced by RcodeType.
func (d *DNS) ClearRcodeType(name, qtype string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.typeRC, typeKey(name, qtype))
}

// ClearRoot removes root metadata while preserving host-resolution fixtures.
func (d *DNS) ClearRoot(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := dnsname.Normalise(name)
	delete(d.ns, n)
	delete(d.soa, n)
	delete(d.txt, n)
	delete(d.caa, n)
	delete(d.ds, n)
}

// Count tracks requests by name and DNS type.
func (d *DNS) Count(name, qtype string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.queries[typeKey(name, qtype)]
}

// Queried returns sorted names queried for one type.
func (d *DNS) Queried(qtype string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for k := range d.queries {
		if n, ty, _ := strings.Cut(k, "|"); strings.EqualFold(ty, qtype) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// Names returns the sorted names queried for any type, each once.
func (d *DNS) Names() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for k := range d.queries {
		n, _, _ := strings.Cut(k, "|")
		out = append(out, n)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// typeKey is the "name|TYPE" key for a name and a query type given in either case.
func typeKey(name, qtype string) string {
	return dnsname.Normalise(name) + "|" + strings.ToUpper(qtype)
}

// Total is the number of queries received.
func (d *DNS) Total() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, c := range d.queries {
		n += c
	}
	return n
}

func (d *DNS) known(name string) bool {
	_, a := d.addrs[name]
	_, c := d.cnames[name]
	_, p := d.ptr[name]
	_, x := d.txt[name]
	_, m := d.mx[name]
	_, n := d.ns[name]
	_, s := d.soa[name]
	_, k := d.caa[name]
	_, v := d.srv[name]
	_, ds := d.ds[name]
	return a || c || p || x || m || n || s || k || v || ds
}

func (d *DNS) serve(w mdns.ResponseWriter, r *mdns.Msg) {
	q := r.Question[0]
	name := dnsname.Normalise(q.Name)
	ty := mdns.TypeToString[q.Qtype]

	_, overUDP := w.RemoteAddr().(*net.UDPAddr)

	d.mu.Lock()
	hook := d.onQuery
	d.mu.Unlock()
	if hook != nil {
		hook(name, ty)
	}

	d.mu.Lock()
	d.queries[name+"|"+ty]++
	if overUDP {
		d.udpQueries++
	}
	dropped := d.drop[name] || d.dropType[name+"|"+ty]
	m := new(mdns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true // Mark recursion availability so Go accepts empty answers rather than treating them as lame
	// referrals.
	switch {
	case dropped:
	case overUDP && d.truncUDP[name]:
		m.Truncated = true
	default:
		d.answer(m, name, q.Qtype)
	}
	delay := d.slow[name]
	if delay > 0 {
		d.inFlight++
		d.maxInFlight = max(d.maxInFlight, d.inFlight)
	}
	d.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
		d.mu.Lock()
		d.inFlight--
		d.mu.Unlock()
	}
	if dropped {
		return
	}
	_ = w.WriteMsg(m)
}

func rrHeader(name string, t uint16) mdns.RR_Header {
	return mdns.RR_Header{Name: mdns.Fqdn(name), Rrtype: t, Class: mdns.ClassINET, Ttl: 60}
}

// answer fills m. The caller holds d.mu.
func (d *DNS) answer(m *mdns.Msg, name string, qtype uint16) {
	if rc, ok := d.forcedRcode(name, qtype); ok {
		m.Rcode = rc
		return
	}
	cur := d.followCNAMEs(m, name)
	known := d.known(cur)
	var wild *wildcard
	if !known {
		if w, ok := d.wildTarget(cur); ok && w.cname == "" {
			wild, known = &w, true
		}
	}
	if !known {
		if addrs, ok := d.anyAddrs(cur); ok {
			m.Answer = append(m.Answer, addrRecords(rrHeader(cur, qtype), qtype, addrs)...)
			return
		}
		if d.noDataFor(cur) {
			return // NOERROR, no records
		}
		m.Rcode = mdns.RcodeNameError // no such name, or a dangling chain
		return
	}
	m.Answer = append(m.Answer, d.records(cur, qtype, wild)...)
}

// anyAddrs reports the AnySuffix answer for an otherwise unknown name, from the longest
// suffix that covers it. The caller holds d.mu.
func (d *DNS) anyAddrs(name string) ([]netip.Addr, bool) {
	best := ""
	for suf := range d.anySuf {
		if name != suf && dnsname.Under(name, suf) && len(suf) > len(best) {
			best = suf
		}
	}
	if best == "" {
		return nil, false
	}
	if a := d.anySuf[best]; a.except == nil || !a.except(name) {
		return a.addrs, true
	}
	return nil, false
}

// noDataFor reports whether an otherwise unknown name sits beneath a NoDataSuffix. The caller
// holds d.mu.
func (d *DNS) noDataFor(name string) bool {
	for suf := range d.noData {
		if name != suf && dnsname.Under(name, suf) {
			return true
		}
	}
	return false
}

// forcedRcode prefers name overrides, then name/type, then the longest suffix match.
func (d *DNS) forcedRcode(name string, qtype uint16) (int, bool) {
	if rc, ok := d.rcodes[name]; ok {
		return rc, true
	}
	if rc, ok := d.typeRC[name+"|"+mdns.TypeToString[qtype]]; ok {
		return rc, true
	}
	best, found := "", false
	for suf := range d.sufRcode {
		if dnsname.Under(name, suf) && (!found || len(suf) > len(best)) {
			best, found = suf, true
		}
	}
	if found {
		return d.sufRcode[best], true
	}
	return 0, false
}

// followCNAMEs appends up to eight explicit/wildcard CNAME hops and returns the final name.
func (d *DNS) followCNAMEs(m *mdns.Msg, name string) string {
	cur := name
	for range 8 {
		target, ok := d.cnames[cur]
		if !ok {
			if w, wok := d.wildTarget(cur); wok && w.cname != "" {
				target, ok = w.cname, true
			}
		}
		if !ok {
			break
		}
		m.Answer = append(m.Answer, &mdns.CNAME{Hdr: rrHeader(cur, mdns.TypeCNAME), Target: mdns.Fqdn(target)})
		cur = target
	}
	return cur
}

// records selects answers for the current name/type, using wild addresses for wildcard replies.
func (d *DNS) records(cur string, qtype uint16, wild *wildcard) []mdns.RR {
	h := rrHeader(cur, qtype)
	var rrs []mdns.RR
	switch qtype {
	case mdns.TypeA, mdns.TypeAAAA:
		addrs := d.addrs[cur]
		if wild != nil {
			addrs = wild.addrs
		}
		rrs = addrRecords(h, qtype, addrs)
	case mdns.TypePTR:
		for _, p := range d.ptr[cur] {
			rrs = append(rrs, &mdns.PTR{Hdr: h, Ptr: mdns.Fqdn(p)})
		}
	case mdns.TypeTXT:
		txt := d.txt[cur]
		if wild != nil {
			txt = wild.txt
		}
		for _, t := range txt {
			rrs = append(rrs, &mdns.TXT{Hdr: h, Txt: []string{t}})
		}
	case mdns.TypeMX:
		mx := d.mx[cur]
		if wild != nil {
			mx = wild.mx
		}
		for _, x := range mx {
			rrs = append(rrs, &mdns.MX{Hdr: h, Preference: x.pref, Mx: rootOrFqdn(x.host)})
		}
	case mdns.TypeNS:
		for _, n := range d.ns[cur] {
			rrs = append(rrs, &mdns.NS{Hdr: h, Ns: mdns.Fqdn(n)})
		}
	case mdns.TypeSOA:
		if s, ok := d.soa[cur]; ok {
			rrs = append(rrs, &mdns.SOA{Hdr: h, Ns: mdns.Fqdn(s.mname), Mbox: mdns.Fqdn(s.rname),
				Serial: 1, Refresh: 7200, Retry: 3600, Expire: 1209600, Minttl: 300})
		}
	case mdns.TypeCAA:
		for _, c := range d.caa[cur] {
			rrs = append(rrs, &mdns.CAA{Hdr: h, Flag: c.flags, Tag: c.tag, Value: c.value})
		}
	case mdns.TypeDS:
		for _, digest := range d.ds[cur] {
			rrs = append(rrs, &mdns.DS{Hdr: h, KeyTag: 12345, Algorithm: mdns.ECDSAP256SHA256, DigestType: mdns.SHA256, Digest: digest})
		}
	case mdns.TypeSRV:
		for _, v := range d.srv[cur] {
			rrs = append(rrs, &mdns.SRV{Hdr: h, Priority: v.priority, Weight: v.weight, Port: v.port, Target: rootOrFqdn(v.target)})
		}
	}
	return rrs
}

// addrRecords filters addresses to the requested A/AAAA family.
func addrRecords(h mdns.RR_Header, qtype uint16, addrs []netip.Addr) []mdns.RR {
	var rrs []mdns.RR
	for _, a := range addrs {
		if a.Is4() && qtype == mdns.TypeA {
			rrs = append(rrs, &mdns.A{Hdr: h, A: net.IP(a.AsSlice())})
		} else if a.Is6() && qtype == mdns.TypeAAAA {
			rrs = append(rrs, &mdns.AAAA{Hdr: h, AAAA: net.IP(a.AsSlice())})
		}
	}
	return rrs
}

// rootOrFqdn qualifies hostnames while preserving "." for null MX/SRV targets.
func rootOrFqdn(host string) string {
	if host == "." {
		return host
	}
	return mdns.Fqdn(host)
}

func (d *DNS) wildTarget(name string) (wildcard, bool) {
	if d.known(name) {
		return wildcard{}, false
	}
	_, parent, ok := strings.Cut(name, ".")
	if !ok {
		return wildcard{}, false
	}
	w, ok := d.wild[parent]
	return w, ok
}

// DocumentationRanges are the documentation ranges (RFC 5737, RFC 3849) that test names resolve
// to. A test passes them as egress.Options.PublicRanges so that egress dials them as if public.
var DocumentationRanges = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

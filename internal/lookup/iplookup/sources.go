package iplookup

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/ipsource"
	"github.com/rafaelh/nyx/internal/knowledge/addrkind"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/lookup/batch"
	"github.com/rafaelh/nyx/internal/threatdata/abusive"
	"github.com/rafaelh/nyx/internal/threatdata/spamhaus"
)

// The hosts of the sources that have one request per address.
const (
	hostInternetDB = ipsource.InternetDBHost
	hostRIPEstat   = ipsource.RIPEstatHost
	hostThreatFox  = ipsource.ThreatFoxHost
)

// SourceHosts defines the source allowlist required by Config.ThirdParty.
func SourceHosts() []string {
	return append([]string{hostInternetDB, hostRIPEstat, hostThreatFox, ipsource.HackerTargetHost}, ipsource.RDAPHosts()...)
}

// SourceRates overrides default egress pacing for selected hosts.
func SourceRates() map[string]float64 {
	return map[string]float64{hostInternetDB: 1, ipsource.HackerTargetHost: 1, hostRIPEstat: 4}
}

// maxReverseIP is how many reverse-IP names a record holds.
const maxReverseIP = 100

// latchedMessage explains why later addresses were not sent to a refusing source.
const latchedMessage = "not asked: rate-limited earlier in this call"

// keyRefusedMessage explains why later addresses were not sent to a source that refused the key.
const keyRefusedMessage = "not asked: the key was refused earlier in this call"

// latchedError marks requests suppressed after an earlier host refusal.
type latchedError struct {
	// keyRefused is set when the refusal was of the key (HTTP 401 or 403) and not of the pace.
	keyRefused bool
}

func (e *latchedError) Error() string {
	if e.keyRefused {
		return keyRefusedMessage
	}
	return latchedMessage
}

// transportError identifies a request with no response, distinct from an error response.
type transportError struct{ err error }

func (e *transportError) Error() string { return e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }

// hostState tracks pending requests and refusal state for one source host.
type hostState struct {
	gate   chan struct{} // single-request permit for serialised source hosts
	proven atomic.Bool   // whether the first response released the initial source gate
	// refused is the HTTP status that latched the host: 429, or 401 or 403 from a keyed request,
	// or keyRefusedBody; zero while the host is not latched.
	refused atomic.Int32
}

// keyRefusedBody latches a host whose answer refused the key in its body rather than its status.
const keyRefusedBody = -1

// keyRefusal reports whether a status that latched a host refused the key rather than the pace.
func keyRefusal(status int32) bool { return status == 401 || status == 403 || status == keyRefusedBody }

// guard stops later requests to a host after a 429, or after a 401 or 403 to a request that
// carries a key. It also serialises selected sources until the previous response arrives or one
// second passes. This preserves pacing without letting a slow address block the batch. Refusal
// is checked after waiting so queued requests are also stopped.
type guard struct {
	inner egress.ThirdPartyHTTP
	warn  func(string)
	mu    sync.Mutex
	hosts map[string]*hostState
}

func newGuard(inner egress.ThirdPartyHTTP, warn func(string)) *guard {
	return &guard{inner: inner, warn: warn, hosts: map[string]*hostState{}}
}

func (g *guard) state(host string) *hostState {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.hosts[host]
	if st == nil {
		st = &hostState{gate: make(chan struct{}, 1)}
		g.hosts[host] = st
	}
	return st
}

// latch suppresses the host for this call, recording the status that refused it, and warns once.
// A spent HackerTarget quota is silent: reverse IP falls back to PTR records.
func (g *guard) latch(host string, status int) {
	refused := int32(status) //nolint:gosec // an HTTP status fits
	if !g.state(host).refused.CompareAndSwap(0, refused) {
		return
	}
	switch host {
	case hostThreatFox:
		switch {
		case refused == keyRefusedBody:
			g.warn(hostThreatFox + " refused the key: ThreatFox is not asked again in this call")
		case keyRefusal(refused):
			g.warn(fmt.Sprintf("%s refused the key with HTTP %d: ThreatFox is not asked again in this call", hostThreatFox, status))
		default:
			g.warn(hostThreatFox + " refused with HTTP 429: ThreatFox is not asked again in this call")
		}
	case ipsource.HackerTargetHost:
	case hostInternetDB:
		g.warn(hostInternetDB + " refused with HTTP 429: InternetDB is not asked again in this call")
	case hostRIPEstat:
		g.warn(hostRIPEstat + " (RIPEstat) refused with HTTP 429: geolocation is not asked again in this call")
	default:
		g.warn("rdap: " + host + " refused with HTTP 429: it is not asked again in this call")
	}
}

// gateHold prevents one stalled request from indefinitely blocking later addresses.
const gateHold = time.Second

// serialHost reports whether requests to the host go one at a time.
func serialHost(host string) bool {
	_, registry := ipsource.RegistryByHost(host)
	return registry || host == hostInternetDB || host == hostThreatFox || host == ipsource.BootstrapHost
}

// Do sends the request unless its host is latched. A 429 latches the host, and so does a 401 or
// 403 to a request that carries a key (ThreatFox's).
func (g *guard) Do(ctx context.Context, r egress.ThirdPartyRequest) (egress.ThirdPartyResponse, error) {
	host := weburl.HostOfURL(r.URL)
	st := g.state(host)
	if st.refused.Load() != 0 {
		return egress.ThirdPartyResponse{}, st.latchedError()
	}
	if serialHost(host) || host == hostRIPEstat && !st.proven.Load() {
		var once sync.Once
		release := func() { once.Do(func() { <-st.gate }) }
		select {
		case st.gate <- struct{}{}:
		case <-ctx.Done():
			return egress.ThirdPartyResponse{}, &transportError{ctx.Err()}
		}
		defer release()
		// Release the queue after one second so one stalled response cannot exhaust
		// every later address's deadline.
		defer time.AfterFunc(gateHold, release).Stop()
		if st.refused.Load() != 0 {
			return egress.ThirdPartyResponse{}, st.latchedError()
		}
	}
	if err := ctx.Err(); err != nil {
		return egress.ThirdPartyResponse{}, &transportError{err}
	}
	resp, err := g.inner.Do(ctx, r)
	if err != nil {
		return egress.ThirdPartyResponse{}, &transportError{err}
	}
	switch resp.Status {
	case 429:
		g.latch(host, resp.Status)
	case 401, 403:
		if r.KeySource != "" {
			g.latch(host, resp.Status)
		}
	case 200, 404: // a 404 is an answer of no data
		st.proven.Store(true)
	}
	return resp, nil
}

// latchedError is the error of a request that a refusal earlier in the call suppressed.
func (st *hostState) latchedError() *latchedError {
	return &latchedError{keyRefused: keyRefusal(st.refused.Load())}
}

// asnEntry is the cached holder name of one AS.
type asnEntry struct {
	mu   sync.Mutex
	done bool
	name string
}

// state shares per-call source guards, RDAP bootstrap, AS-name cache and warning deduplication.
type state struct {
	cfg   Config
	guard *guard
	boot  ipsource.Bootstrap
	// bootRefused records, per address family (0 IPv6, 1 IPv4), that the bootstrap file of
	// that family was refused with a 429. The two files are fetched separately, so a refusal of
	// one does not stop lookups of the other family, whose file may already be cached.
	bootRefused [2]atomic.Bool
	htMu        sync.Mutex // Serialise HackerTarget so quota exhaustion is seen before the next request.
	asnMu       sync.Mutex
	asns        map[int]*asnEntry
	tfMu        sync.Mutex
	tfHosts     map[string]func() ([]ipsource.IOC, error) // each hostname's search, run once
	warnMu      sync.Mutex
	warned      map[string]bool
}

func newState(cfg Config) *state {
	s := &state{cfg: cfg, asns: map[int]*asnEntry{}, tfHosts: map[string]func() ([]ipsource.IOC, error){}, warned: map[string]bool{}}
	s.guard = newGuard(cfg.ThirdParty, s.warnOnce)
	return s
}

// warnOnce gives a warning once however many addresses raise it.
func (s *state) warnOnce(msg string) {
	s.warnMu.Lock()
	defer s.warnMu.Unlock()
	if s.warned[msg] || s.cfg.Warn == nil {
		return
	}
	s.warned[msg] = true
	s.cfg.Warn(msg)
}

func (s *state) debugf(format string, args ...any) {
	if s.cfg.Debug != nil {
		s.cfg.Debug(fmt.Sprintf(format, args...))
	}
}

// timedOut recognises call, DNS and HTTP timeouts.
func timedOut(ctx context.Context, err error) bool {
	// Rate-limit waits beyond the deadline also match context.DeadlineExceeded.
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, egress.ErrLocalTimeout) {
		return true
	}
	var t interface{ Timeout() bool }
	return errors.As(err, &t) && t.Timeout()
}

// transientFailure maps context deadline to TIMEOUT, otherwise the supplied retryable code.
func transientFailure(ctx context.Context, src Source, err error, code clierr.Code) Failure {
	rf, relay := batch.RelayFailure(err)
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return Failure{Source: src, Code: clierr.Timeout, Message: "no answer before the deadline", Transient: true}
	case relay:
		return relayFailure(src, rf)
	case timedOut(ctx, err):
		return Failure{Source: src, Code: clierr.Timeout, Message: "timed out: " + err.Error(), Transient: true}
	}
	return Failure{Source: src, Code: code, Message: err.Error(), Transient: true}
}

// dnsFailure classifies DNS transport and response failures.
func dnsFailure(ctx context.Context, src Source, err error) Failure {
	return transientFailure(ctx, src, err, clierr.NetworkError)
}

// httpFailure converts a failed source request to record failure metadata.
func (s *state) httpFailure(ctx context.Context, src Source, err error) Failure {
	var latched *latchedError
	var limited *ipsource.RateLimitedError
	var transport *transportError
	rf, relay := batch.RelayFailure(err)
	switch {
	case relay && ctx.Err() == nil:
		return relayFailure(src, rf)
	case errors.As(err, &latched) && latched.keyRefused:
		return Failure{Source: src, Code: clierr.AuthFailed, Message: latched.Error()}
	case errors.As(err, &latched):
		return Failure{Source: src, Code: clierr.RateLimited, Message: latchedMessage, Transient: true}
	case errors.As(err, &limited):
		return Failure{Source: src, Code: clierr.RateLimited, Message: "HTTP 429 from " + limited.Host, Transient: true}
	case errors.Is(err, ipsource.ErrKeyRejected):
		return Failure{Source: src, Code: clierr.AuthFailed, Message: "ThreatFox refused the key (keys." + KeyName + "): " + err.Error()}
	case timedOut(ctx, err):
		return transientFailure(ctx, src, err, clierr.NetworkError)
	case errors.As(err, &transport):
		return Failure{Source: src, Code: clierr.NetworkError, Message: err.Error(), Transient: true}
	}
	return Failure{Source: src, Code: clierr.UpstreamError, Message: err.Error(), Transient: true}
}

// get expects a complete JSON 200 response. A 404 means no known data and returns nil without
// failure. Other statuses, truncated bodies and request failures produce failures.
func (s *state) get(ctx context.Context, src Source, u string) (body []byte, f *Failure) {
	resp, err := s.guard.Do(ctx, egress.ThirdPartyRequest{Method: "GET", URL: u, Accept: "application/json"})
	var fail Failure
	switch {
	case err != nil:
		fail = s.httpFailure(ctx, src, err)
	case resp.Status == 404:
		return nil, nil
	case resp.Status == 429:
		fail = Failure{Source: src, Code: clierr.RateLimited, Message: "HTTP 429", Transient: true}
	case resp.Status != 200:
		fail = Failure{Source: src, Code: clierr.UpstreamError, Message: fmt.Sprintf("HTTP %d", resp.Status), Transient: true}
	case resp.Truncated:
		fail = Failure{Source: src, Code: clierr.UpstreamError, Message: "the response was cut short", Transient: true}
	default:
		return resp.Body, nil
	}
	return nil, &fail
}

// cymru is the resolver for Cymru's zones.
func (s *state) cymru() egress.Resolver {
	if s.cfg.Cymru != nil {
		return s.cfg.Cymru
	}
	return s.cfg.DNS
}

// origin looks up the announcing AS with Cymru. Failed lookups leave ownership unknown;
// successful no-owner replies leave it unknown without a failure.
func (s *state) origin(ctx context.Context, rec *Record, addr netip.Addr) (provider.Owner, *Failure) {
	o, found, err := ipsource.Origin(ctx, s.cymru(), addr)
	if err != nil {
		f := dnsFailure(ctx, SourceCymru, err)
		return provider.Owner{}, &f
	}
	if !found {
		return provider.Owner{}, nil
	}
	asn := uint32(o.ASN) //nolint:gosec // an AS number is 32 bits
	rec.ASN, rec.ASPrefix = &asn, &o.Prefix
	return provider.Owner{ASN: o.ASN, Known: true}, nil
}

// holder resolves the AS name independently. Provider decisions need only the AS number and do
// not wait for it.
func (s *state) holder(ctx context.Context, rec *Record, owner provider.Owner) *Failure {
	if !owner.Known {
		return nil
	}
	name, err := s.asName(ctx, owner.ASN)
	if err != nil {
		f := dnsFailure(ctx, SourceCymru, err)
		return &f
	}
	if name != "" {
		rec.ASName = &name
	}
	return nil
}

// asName caches holder lookups per ASN for this call.
func (s *state) asName(ctx context.Context, asn int) (string, error) {
	s.asnMu.Lock()
	e := s.asns[asn]
	if e == nil {
		e = &asnEntry{}
		s.asns[asn] = e
	}
	s.asnMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done {
		return e.name, nil
	}
	name, err := ipsource.ASName(ctx, s.cymru(), asn)
	if err == nil {
		e.name, e.done = name, true
	}
	return name, err
}

// rdap asks for the registered netblock and its registrant.
func (s *state) rdap(ctx context.Context, rec *Record, addr netip.Addr) *Failure {
	refused := &s.bootRefused[0]
	if addr.Is4() {
		refused = &s.bootRefused[1]
	}
	if refused.Load() { // the bootstrap remembers the refusal, with a longer message
		f := Failure{Source: SourceRDAP, Code: clierr.RateLimited, Message: latchedMessage, Transient: true}
		return &f
	}
	reg, found, err := ipsource.Lookup(ctx, s.guard, &s.boot, addr, s.warnOnce)
	if err != nil {
		var limited *ipsource.RateLimitedError
		if errors.As(err, &limited) && limited.Host == ipsource.BootstrapHost {
			refused.Store(true)
		}
		f := s.httpFailure(ctx, SourceRDAP, err)
		return &f
	}
	if !found {
		return nil
	}
	block, registry := input.RangeText(reg.Start, reg.End), reg.Registry
	rec.RDAPNetblock, rec.RDAPRegistry = &block, &registry
	if reg.Registrant != "" {
		rec.RDAPOrg = &reg.Registrant
	}
	return nil
}

// ptr asks the public resolvers for the address's reverse names.
func (s *state) ptr(ctx context.Context, rec *Record, addr netip.Addr) *Failure {
	names, err := s.ptrNames(ctx, addr)
	if err != nil {
		f := dnsFailure(ctx, SourcePTR, err)
		return &f
	}
	rec.PTR = names
	return nil
}

// ptrNames asks the public resolvers for the address's PTR records, as dig -x does, and returns
// them cleaned, deduplicated and sorted. NXDOMAIN is an answer of no names.
func (s *state) ptrNames(ctx context.Context, addr netip.Addr) ([]string, error) {
	res, err := s.cfg.DNS.Query(ctx, dnsname.ReverseName(addr), egress.TypePTR)
	if err != nil {
		return nil, err
	}
	switch res.RCode {
	case egress.RCodeSuccess, egress.RCodeNXDomain:
	default:
		return nil, fmt.Errorf("resolver answered rcode %d", res.RCode)
	}
	names := []string{}
	for _, a := range res.Answers {
		if a.Type != "PTR" {
			continue
		}
		if n, ok := cleanPTRName(dnsname.Normalise(a.Value)); ok && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names, nil
}

// cleanPTRName decodes DNS escapes and rejects resulting control characters, which cannot be
// useful hostnames and could affect terminals. ASCII letters are lowercased after decoding, so an
// escaped capital matches its plain form.
func cleanPTRName(n string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(n); i++ {
		c := n[i]
		if c == '\\' && i+1 < len(n) {
			if i+3 < len(n) && n[i+1] >= '0' && n[i+1] <= '9' && n[i+2] >= '0' && n[i+2] <= '9' && n[i+3] >= '0' && n[i+3] <= '9' {
				v := int(n[i+1]-'0')*100 + int(n[i+2]-'0')*10 + int(n[i+3]-'0')
				if v > 255 {
					return "", false
				}
				c = byte(v)
				i += 3
			} else {
				c = n[i+1]
				i++
			}
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	out := b.String()
	// A decoded byte above 127 can leave invalid UTF-8, which IsControl never sees as a control.
	if !utf8.ValidString(out) || strings.ContainsFunc(out, unicode.IsControl) {
		return "", false
	}
	return out, out != ""
}

// localPTR asks this machine's resolver, for a non-public address.
func (s *state) localPTR(ctx context.Context, rec *Record, addr netip.Addr) *Failure {
	if s.cfg.Local == nil {
		return nil
	}
	names, err := s.cfg.Local.PTR(ctx, addr)
	if err != nil {
		f := dnsFailure(ctx, SourcePTR, err)
		rec.PTR = nil
		return &f
	}
	out := []string{}
	for _, n := range names {
		if n, ok := cleanPTRName(n); ok {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	rec.PTR = slices.Compact(out)
	return nil
}

// ripestat asks for the address's location.
func (s *state) ripestat(ctx context.Context, rec *Record, addr netip.Addr) *Failure {
	body, f := s.get(ctx, SourceRIPEstat, ipsource.GeolocationURL(addr))
	if f != nil {
		return f
	}
	loc, err := ipsource.ParseGeolocation(body)
	if err != nil {
		return &Failure{Source: SourceRIPEstat, Code: clierr.UpstreamError, Message: err.Error(), Transient: true}
	}
	rec.GeoCountry, rec.GeoCity = known(loc.Country), known(loc.City)
	return nil
}

// known is s, or nil when s is "" (unknown).
func known(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// internetdb asks for what InternetDB has seen exposed on the address.
func (s *state) internetdb(ctx context.Context, rec *Record, addr netip.Addr) *Failure {
	body, f := s.get(ctx, SourceInternetDB, ipsource.InternetDBURL(addr))
	if f != nil {
		return f
	}
	ans, err := ipsource.ParseInternetDB(body) // a 404 has no body: it is an answer of nothing
	if err != nil {
		return &Failure{Source: SourceInternetDB, Code: clierr.UpstreamError, Message: err.Error(), Transient: true}
	}
	rec.InternetDBPorts, rec.InternetDBHostnames, rec.InternetDBTags = ans.Ports, ans.Hostnames, ans.Tags
	rec.InternetDBCPEs, rec.InternetDBVulns = ans.CPEs, ans.Vulns
	return nil
}

// threatFoxHostnames is the search terms of the hostnames to search ThreatFox for: each one of
// enough characters, once.
func threatFoxHostnames(hostnames []string) []string {
	var out []string
	for _, h := range hostnames {
		if t := ipsource.ThreatFoxHostTerm(h); utf8.RuneCountInString(t) >= ipsource.ThreatFoxMinTerm && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// threatFoxSearch runs the search for term. A key refused in the body of an answer latches the
// host as a 401 or 403 does in the guard, so later searches do not send the refused key again.
func (s *state) threatFoxSearch(ctx context.Context, term string) ([]ipsource.IOC, error) {
	found, err := ipsource.ThreatFoxSearch(ctx, s.guard, term)
	if errors.Is(err, ipsource.ErrKeyRejected) {
		s.guard.latch(hostThreatFox, keyRefusedBody) // a no-op when the guard latched on the status
	}
	return found, err
}

// threatFoxHost is the IOCs that name the hostname, given as its search term, or the failure:
// searched for once per call however many addresses it gave.
func (s *state) threatFoxHost(ctx context.Context, name string) ([]ipsource.IOC, error) {
	s.tfMu.Lock()
	search := s.tfHosts[name]
	if search == nil {
		search = sync.OnceValues(func() ([]ipsource.IOC, error) {
			found, err := s.threatFoxSearch(ctx, name)
			if err != nil {
				return nil, err
			}
			return ipsource.MatchThreatFoxHost(found, name), nil
		})
		s.tfHosts[name] = search
	}
	s.tfMu.Unlock()
	return search()
}

// threatfox lists the IOCs ThreatFox has for the address and for each hostname that gave it. If it
// fails for the address or for a hostname the list is unknown: it is null, and the failure, which
// names each hostname that failed, is returned.
func (s *state) threatfox(ctx context.Context, rec *Record, addr netip.Addr, hostnames []string) *Failure {
	iocs := []ThreatFoxIOC{}
	var failed *Failure
	add := func(asset string, found []ipsource.IOC) {
		for _, i := range found {
			iocs = append(iocs, threatFoxIOC(asset, i))
		}
	}
	// fail adds a failure, prefixed with what failed, to the first one's code.
	fail := func(err error, what string) {
		f := s.httpFailure(ctx, SourceThreatFox, err)
		f.Message = what + f.Message
		if failed == nil {
			failed = &f
			return
		}
		failed.Message += "; " + f.Message
		failed.Transient = failed.Transient || f.Transient
		if failed.relayErr == nil {
			failed.relayErr = f.relayErr
		}
	}
	if found, err := s.threatFoxSearch(ctx, ipsource.ThreatFoxAddrTerm(addr)); err != nil {
		fail(err, "")
	} else {
		add(rec.Address, ipsource.MatchThreatFoxAddr(found, addr))
	}
	for _, name := range threatFoxHostnames(hostnames) {
		if found, err := s.threatFoxHost(ctx, name); err != nil {
			fail(err, name+": ")
		} else {
			add(name, found)
		}
	}
	if failed == nil {
		rec.ThreatFoxIOCs = iocs
	}
	return failed
}

// threatFoxIOC is the record's form of an IOC found for asset.
func threatFoxIOC(asset string, i ipsource.IOC) ThreatFoxIOC {
	return ThreatFoxIOC{Asset: asset, IOC: i.Value, IOCType: i.Type, ThreatType: i.ThreatType, Malware: i.Malware,
		Confidence: i.Confidence, Compromised: i.Compromised, FirstSeen: i.FirstSeen, LastSeen: known(i.LastSeen), Link: i.Link()}
}

// hackerTargetApplies limits a small IPv4-only quota to dedicated addresses, where reverse
// names provide useful evidence.
func hackerTargetApplies(addr netip.Addr, shared bool) bool { return addr.Is4() && !shared }

// hackerTarget asks for the names that point at the address. Once the quota is spent (this
// request's reply, or an earlier one's latch) it asks the public resolvers for the address's PTR
// names instead, with no warning and no failure: only a failed PTR query leaves the reverse IP
// unknown.
func (s *state) hackerTarget(ctx context.Context, rec *Record, addr netip.Addr) *Failure {
	s.htMu.Lock()
	names, err := ipsource.HackerTargetReverse(ctx, s.guard, addr) // a latched host is the guard's error
	var latched *latchedError
	spent := err != nil && (errors.Is(err, egress.ErrQuota) || errors.As(err, &latched))
	if spent {
		// Latch before the next address can take the lock, or it would spend another request.
		s.guard.latch(ipsource.HackerTargetHost, 429) // silent, and not a refused key
	}
	s.htMu.Unlock()
	if spent {
		if names, err = s.ptrNames(ctx, addr); err != nil {
			f := dnsFailure(ctx, SourceHackerTarget, err)
			f.Message = "HackerTarget quota is spent and the PTR lookup failed: " + f.Message
			return &f
		}
	}
	if err != nil {
		f := s.httpFailure(ctx, SourceHackerTarget, err)
		return &f
	}
	count := len(names)
	rec.ReverseIP = append([]string{}, names[:min(count, maxReverseIP)]...)
	rec.ReverseIPCount = &count
	return nil
}

// sourceRuns maps each source asked for one address to its failure, nil when it answered.
type sourceRuns map[Source]*Failure

func (sr sourceRuns) set(src Source, f *Failure) { sr[src] = f }

// lookupAddress fills selected source data and any eligible active-probe results.
func (s *state) lookupAddress(ctx context.Context, a Address) AddressResult {
	rec := NewRecord(a)
	addr := a.Addr
	runs := sourceRuns{}
	var prov provider.Result
	var ownerFailed *Failure
	if rec.Kind == addrkind.Public {
		prov, ownerFailed = s.publicSources(ctx, &rec, addr, a.Hostnames, &runs)
		if s.cfg.Fields.Has("abusive_networks") || s.cfg.Fields.Has("abusive_asn") {
			s.abusive(&rec, addr, ownerFailed)
		}
		if s.cfg.Fields.Has("drop_networks") || s.cfg.Fields.Has("drop_asn") {
			s.drop(&rec, addr, ownerFailed)
		}
	} else {
		s.nonPublicSources(ctx, &rec, addr, &runs)
	}
	if s.cfg.Fields.Active() {
		s.contact(ctx, a, &rec, contactInput{Addr: addr, Kind: rec.Kind, Found: a.Found, ConfiguredResolvers: s.cfg.ConfiguredResolvers, OwnerFailed: ownerFailed, Provider: prov}, &runs)
	}
	var asked []Source
	for _, src := range s.cfg.Fields.Sources() {
		f, ok := runs[src]
		if ok {
			asked = append(asked, src)
		}
		if f != nil {
			rec.AddFailure(*f)
		}
	}
	return AddressResult{Record: rec, Asked: asked, Answered: rec.Kind == addrkind.Public && s.cfg.Fields.Sourceless()}
}

// abusive fills selected public-address matches from local lists. Network matches always
// answer. ASN matches use the known AS number, return [] for no owner/match and null for failed
// origin lookup. An AS-name-only failure does not prevent matching.
func (s *state) abusive(rec *Record, addr netip.Addr, ownerFailed *Failure) {
	snap := s.cfg.Abusive
	if snap == nil {
		snap = abusive.Default()
	}
	if s.cfg.Fields.Has("abusive_networks") {
		rec.AbusiveNetworks = snap.Networks(addr)
	}
	if !s.cfg.Fields.Has("abusive_asn") || ownerFailed != nil {
		return
	}
	if rec.ASN == nil {
		rec.AbusiveASN = []abusive.ASNMatch{}
		return
	}
	rec.AbusiveASN = snap.ASN(int(*rec.ASN))
}

// drop fills public-address DROP matches without requests. Network results always answer;
// ASN-DROP follows the known AS number, with [] for no match/owner and null for a failed origin
// lookup.
func (s *state) drop(rec *Record, addr netip.Addr, ownerFailed *Failure) {
	lists := s.cfg.Drop
	if lists == nil {
		lists = spamhaus.Default()
	}
	if s.cfg.Fields.Has("drop_networks") {
		rec.DropNetworks = lists.Networks(addr)
	}
	if !s.cfg.Fields.Has("drop_asn") || ownerFailed != nil {
		return
	}
	if rec.ASN == nil {
		rec.DropASN = []spamhaus.ASNMatch{}
		return
	}
	rec.DropASN = lists.ASN(int(*rec.ASN))
}

// publicSources runs independent public-address lookups concurrently. Provider classification
// and HackerTarget wait for ownership. It returns provider data and any failure preventing
// ownership classification.
func (s *state) publicSources(ctx context.Context, rec *Record, addr netip.Addr, hostnames []string, runs *sourceRuns) (prov provider.Result, ownerFailed *Failure) {
	f := s.cfg.Fields
	var wg sync.WaitGroup
	var mu sync.Mutex
	record := func(src Source, fail *Failure) {
		mu.Lock()
		defer mu.Unlock()
		runs.set(src, fail)
	}
	independent := map[Source]func(context.Context, *Record, netip.Addr) *Failure{
		SourceRDAP: s.rdap, SourcePTR: s.ptr, SourceRIPEstat: s.ripestat, SourceInternetDB: s.internetdb,
	}
	for src, fn := range independent {
		if f.Needs(src) {
			wg.Go(func() { record(src, fn(ctx, rec, addr)) })
		}
	}
	if f.Needs(SourceThreatFox) {
		wg.Go(func() { record(SourceThreatFox, s.threatfox(ctx, rec, addr, hostnames)) })
	}
	if f.Needs(SourceCymru) {
		wg.Go(func() {
			owner, failed := s.origin(ctx, rec, addr)
			if failed != nil {
				record(SourceCymru, failed)
				ownerFailed = failed
				return // unknown ownership prevents dependent lookups
			}
			prov = provider.Default().Classify(addr, owner, nil)
			if prov.Provider != "" {
				rec.Provider = &prov.Provider
			}
			if prov.Class != "" {
				rec.ProviderClass = &prov.Class
			}
			// HackerTarget can proceed once hosting is classified; the holder's
			// name is irrelevant.
			var after sync.WaitGroup
			if f.Needs(SourceHackerTarget) && hackerTargetApplies(addr, prov.SharedInfrastructure()) {
				after.Go(func() { record(SourceHackerTarget, s.hackerTarget(ctx, rec, addr)) })
			}
			record(SourceCymru, s.holder(ctx, rec, owner))
			after.Wait()
		})
	}
	wg.Wait()
	return prov, ownerFailed
}

// nonPublicSources avoids third parties and public DNS. Lists start empty and scalars unknown;
// Active mode may ask the local resolver for PTR data.
func (s *state) nonPublicSources(ctx context.Context, rec *Record, addr netip.Addr, runs *sourceRuns) {
	rec.PTR, rec.InternetDBPorts, rec.InternetDBHostnames = []string{}, []int{}, []string{}
	rec.InternetDBTags, rec.InternetDBCPEs, rec.InternetDBVulns, rec.ReverseIP = []string{}, []string{}, []string{}, []string{}
	rec.ThreatFoxIOCs = []ThreatFoxIOC{}                                              // never sent to ThreatFox
	if s.cfg.Fields.Active() && s.cfg.Fields.Needs(SourcePTR) && s.cfg.Local != nil { // none under a relay
		runs.set(SourcePTR, s.localPTR(ctx, rec, addr))
	}
}

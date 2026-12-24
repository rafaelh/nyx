// Package web implements service probing, crawling and script/endpoint discovery. All network
// requests go through egress.
package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"iter"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/challenge"
	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/technology"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/scope"
)

// maxHops is how many redirects a probe, the crawl or jsparse follows.
const maxHops = 10

// Probe finds HTTP/HTTPS services on probe hostnames and in-scope addresses with open ports,
// recording their responses.
type Probe struct{}

// NewProbe returns the httpprobe procedure.
func NewProbe() *Probe { return &Probe{} }

func (*Probe) Name() string { return "httpprobe" }

func (*Probe) Describe() run.Description {
	return run.Description{Does: "HTTP and HTTPS services on each hostname and open port, as a browser sees them, and the hostnames their answers name"}
}

// CandidateSources: the probe is a family of its own.
func (*Probe) CandidateSources() map[string]string {
	return map[string]string{"httpprobe": "httpprobe"}
}
func (*Probe) Contact() run.Contact              { return run.Target }
func (*Probe) Sources() []string                 { return nil }
func (*Probe) Configured(run.Env) (bool, string) { return true, "" }

// probeInput is the Job.Input of httpprobe.
type probeInput struct {
	host   string // hostname, or an IP literal
	port   int
	scheme string // "" tries https, then http
	detect bool   // a port-detection job, not a hostname job
	addr   netip.AddrPort
	sc     *scope.Scope
	// taken gives the names already taken from each service's text. A port-detection job
	// learns its scheme, and so its service, only when it runs.
	taken map[string][]string
	// shared says the host is on shared provider infrastructure, where a certificate that does
	// not name the host is the provider's own: see certAttrs.
	shared bool
	job    string // the job's key, set by Run, which keys its text_names record
}

// Jobs starts with hostname ports 80/443, detects protocols on other bannerless open ports,
// then adds other hostnames sharing HTTP addresses. Duplicate keys are harmless because the
// runner deduplicates them.
func (*Probe) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return func(yield func(run.Job, error) bool) {
		if err := technology.Ready(); err != nil {
			v.Warn("httpprobe: technology detection is off: %v", err)
		}
		sc, taken := v.Scope(), v.TextHostnames()
		served := map[string]bool{} // provider-served by host: a host has several jobs
		emit := func(key string, in probeInput) bool {
			shared, ok := served[in.host]
			if !ok {
				shared = v.Inventory().ProviderServed(in.host)
				served[in.host] = shared
			}
			in.sc, in.taken, in.shared = sc, taken, shared
			return yield(run.Job{Key: key, Input: in}, nil)
		}
		for _, h := range v.ProbeHostnames() {
			if !emit(fmt.Sprintf("%s:80", h), probeInput{host: h, port: 80, scheme: "http"}) ||
				!emit(fmt.Sprintf("%s:443", h), probeInput{host: h, port: 443, scheme: "https"}) {
				return
			}
		}
		if !detectionJobs(v, emit) {
			return
		}
		sharedAddressJobs(v, emit)
	}
}

// openPort holds an open address/port pair and any banner received without sending application
// data.
type openPort struct {
	Addr   netip.AddrPort
	Banner string
}

// openPorts returns current open ports sorted numerically by address then port (so 10.0.0.2
// comes before 10.0.0.10, and IPv4 before IPv6), skipping invalid keys.
func openPorts(v run.View) []openPort {
	var out []openPort
	for _, rec := range v.Records(kinds.OpenPort) {
		if ap, ok := kinds.ParsePortKey(rec.Key); ok {
			out = append(out, openPort{Addr: ap, Banner: kinds.OpenPort.Attrs(rec).Banner})
		}
	}
	slices.SortFunc(out, func(a, b openPort) int { return a.Addr.Compare(b.Addr) })
	return out
}

// probeEmit yields one job, reporting whether to go on.
type probeEmit func(key string, in probeInput) bool

// detectionJobs yields unrepresented bannerless open ports for protocol detection, returning
// whether enumeration should continue.
func detectionJobs(v run.View, emit probeEmit) bool {
	sc := v.Scope()
	detecting := map[string]bool{} // "rep:port" of the detection jobs yielded
	for _, op := range openPorts(v) {
		if op.Banner != "" { // HTTP servers never speak first
			continue
		}
		addr, port := op.Addr.Addr(), int(op.Addr.Port())
		rep, isName := "", false
		if hosts := v.HostsFor(addr); len(hosts) > 0 {
			rep, isName = hosts[0], true
		} else if sc.WebHostInScope(addr.String()) {
			rep = addr.String()
		}
		if rep == "" || (isName && (port == 80 || port == 443)) {
			continue
		}
		// A name on several addresses is tested on one of them.
		rp := fmt.Sprintf("%s:%d", rep, port)
		if detecting[rp] {
			continue
		}
		detecting[rp] = true
		in := probeInput{host: rep, port: port, detect: true, addr: op.Addr}
		switch port {
		case 80:
			in.scheme = "http"
		case 443:
			in.scheme = "https"
		}
		// The representative is the request's Host and SNI, so a name is in the key: a resumed
		// run whose first name has changed detects again. An IP literal is the address's own.
		key := "port|" + op.Addr.String()
		if isName {
			key += "|" + rep
		}
		if !emit(key, in) {
			return false
		}
	}
	return true
}

// sharedAddressJobs adds other names on HTTP-speaking addresses unless a representative
// already answered on that port.
func sharedAddressJobs(v run.View, emit probeEmit) {
	reps := map[string]bool{}
	ports := v.Records(kinds.HTTPPort)
	for _, rec := range ports {
		if ap, ok := kinds.ParsePortKey(rec.Key); ok {
			reps[fmt.Sprintf("%s:%d", kinds.HTTPPort.Attrs(rec).Host, ap.Port())] = true
		}
	}
	for _, rec := range ports {
		ap, ok := kinds.ParsePortKey(rec.Key)
		if !ok {
			continue
		}
		for _, h := range v.HostsFor(ap.Addr()) {
			if !reps[fmt.Sprintf("%s:%d", h, ap.Port())] && !emit(fmt.Sprintf("%s:%d", h, ap.Port()), probeInput{host: h, port: int(ap.Port()), scheme: kinds.HTTPPort.Attrs(rec).Scheme}) {
				return
			}
		}
	}
}

// Run records any live HTTP response. NoService records no_web_service for the origin, except on a
// port-detection job, and Refused completes empty. Undecided protocols try HTTPS then HTTP unless
// the connection itself was refused.
func (p *Probe) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	in := c.Input.(probeInput)
	in.job = c.Key
	schemes := []string{in.scheme}
	if in.scheme == "" {
		schemes = []string{"https", "http"}
	}
	for i, scheme := range schemes {
		req := egress.Root(in.host, scheme, in.port)
		if in.detect { // the http_port record is about this address, not the name's others
			req = egress.RootAt(in.host, scheme, in.port, in.addr.Addr())
		}
		res, err := e.HTTP.Get(ctx, req)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Key, err)
		}
		switch r := res.(type) {
		case egress.Response:
			obs, challenged, err := p.service(ctx, in, scheme, r, e)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", c.Key, err)
			}
			if in.detect { // a challenge, too, shows the port speaks HTTP
				obs = append(obs, kinds.HTTPPort.Obs(in.addr.String(), kinds.HTTPPortAttrs{Scheme: scheme, Host: in.host}))
			}
			if challenged != "" {
				run.NoteChallenge(ctx, weburl.Origin(scheme, in.host, in.port), challenged)
				return obs, &run.Challenged{Provider: challenged}
			}
			return obs, nil
		case egress.NoService:
			if i+1 < len(schemes) && r.Reason != egress.NoServiceRefused {
				continue
			}
			if in.detect { // a detection job's port is open: something answered, if not HTTP
				return nil, nil
			}
			return []run.Observation{kinds.NoWebService.Obs(weburl.Origin(scheme, in.host, in.port),
				kinds.NoWebServiceAttrs{Host: in.host, Reason: r.Reason})}, nil
		}
		return nil, nil
	}
	return nil, nil
}

// obsSet collects observations without duplicates.
type obsSet struct {
	seen map[string]bool
	list []run.Observation
}

func newObsSet() *obsSet { return &obsSet{seen: map[string]bool{}} }

// add deduplicates observations by record identity, returning the appended index or -1.
func (s *obsSet) add(o run.Observation) int {
	if k := obsID(o.Kind, o.Key); !s.seen[k] {
		s.seen[k] = true
		s.list = append(s.list, o)
		return len(s.list) - 1
	}
	return -1
}

// has reports whether the set holds the record of kind k with key.
func (s *obsSet) has(k kinds.Named, key string) bool { return s.seen[obsID(k.Name(), key)] }

func obsID(kind, key string) string { return kind + "\x00" + key }

func isRedirect(status int) bool {
	switch status {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

// redirectTarget is the normalised absolute URL a redirect response points to.
func redirectTarget(r egress.Response) (string, bool) { return resolve(r.URL(), r.Location) }

// otherHost records only a different domain name. Recording self would incorrectly promote
// permutation-only names to generator seeds; IP literals are not hostname candidates, and
// input.ParseDomain rejects them.
func otherHost(host, self string) (string, bool) {
	d, err := input.ParseDomain(host)
	if err != nil || d == dnsname.Normalise(self) {
		return "", false
	}
	return d, true
}

// service combines first-response metadata with the final page after in-scope redirects. When
// that page is a bot challenge, challenged names its provider, and the observations, which show
// the challenge rather than the service, are provisional: they leave out the service's posture
// and favicon.
func (p *Probe) service(ctx context.Context, in probeInput, scheme string, first egress.Response, e egress.Clients) (_ []run.Observation, challenged string, _ error) {
	obs := newObsSet()
	chain, err := followRedirects(ctx, in, first, e, obs)
	if err != nil {
		return nil, "", err
	}
	for _, h := range chain {
		noteDebugPage(obs, h.resp)
		firebaseRefs(ctx, obs, h.resp)
	}
	last := chain[len(chain)-1].resp
	challenged = challenge.Detect(last.Header, last.Body)

	attrs := kinds.WebServiceAttrs{
		URL: weburl.Origin(scheme, in.host, in.port), Host: in.host, Port: in.port, Scheme: scheme,
		Status: first.Status, Server: last.HeaderValue("Server"),
		Technologies: strings.Join(chainTechnologies(chain), technology.Sep),
		Redirect:     first.Location,
		Challenge:    challenged,
	}
	if u, ok := weburl.NormaliseURL(last.URL()); ok {
		attrs.FinalURL = u
	}
	if pg, ok := chain[len(chain)-1].page(); ok {
		attrs.Title = pg.title()
	}
	attrs.BodyLen = len(first.Body)
	if len(last.Body) > 0 {
		sum := sha256.Sum256(last.Body)
		attrs.BodyHash = hex.EncodeToString(sum[:])
	}
	attrs.TLSVersion, attrs.TLSCipher = first.TLSVersion, first.TLSCipher
	if len(first.PeerCerts) > 0 {
		certAttrs(&attrs, first, in, obs)
	}
	ids := newIdentifierSet(attrs.URL, in.host, obs)
	ids.chain(chain)
	out := []run.Observation{kinds.WebService.Obs(attrs.URL, attrs)}
	if challenged == "" {
		hash, err := fetchFavicon(ctx, chain, e, func(r egress.Response) { noteDebugPage(obs, r) })
		if err != nil {
			return nil, "", err
		}
		ids.add(kinds.IdentifierFavicon, hash)
		out = append(out, kinds.WebPosture.Obs(attrs.URL, posture(in.host, chain)))
	}
	out = append(out, obs.list...)
	unit := serviceUnit(attrs.URL, in.taken)
	unit.later = laterKey(p.Name(), in.job)
	out = append(out, commitText(ctx, chainNames(in, chain, obs), unit)...)
	if challenged != "" {
		provisional(out)
	}
	return out, challenged, nil
}

// provisional marks observations made from a bot challenge, which never replace a job's
// earlier ones: see run.Challenged.
func provisional(obs []run.Observation) {
	for i := range obs {
		obs[i].Provisional = true
	}
}

// chainTechnologies are the technologies every response of the chain shows, with the versions
// the last response read preferred.
func chainTechnologies(chain []*hop) []string {
	lists := make([][]string, 0, len(chain))
	for _, h := range slices.Backward(chain) {
		lists = append(lists, h.technologies())
	}
	return technology.Merge(lists...)
}

// chainNames reads the names in every response of the chain, the favicon's left out. A redirect
// target or certificate name the job already observed is taken outside the cap, so it does not
// use a place, and is not kept for a root added later either.
func chainNames(in probeInput, chain []*hop, obs *obsSet) *textNames {
	base, later := takeable(in.sc, in.host), laterRule(in.sc, in.host)
	keep := func(n string) bool { return base(n) && !obs.has(kinds.Hostname, n) }
	c := &textNames{later: func(n string) bool { return later(n) && !obs.has(kinds.Hostname, n) }}
	for _, h := range chain {
		c.read(h.resp, keep)
	}
	return c
}

// followRedirects follows up to maxHops in-scope redirects, recording URLs, other hosts and
// storage references. The returned response chain includes first.
func followRedirects(ctx context.Context, in probeInput, first egress.Response, e egress.Clients, obs *obsSet) ([]*hop, error) {
	last := first
	chain := []*hop{newHop(first)}
	visited := map[string]bool{}
	if u, ok := weburl.NormaliseURL(first.URL()); ok {
		visited[u] = true
	}
	for n := 0; n < maxHops && isRedirect(last.Status) && last.Location != ""; n++ {
		target, ok := redirectTarget(last)
		if !ok {
			break
		}
		hopURL := kinds.URLAttrs{URL: target, Host: weburl.HostOfURL(target)}
		hopIdx := recordHop(obs, in.host, last, hopURL)
		if visited[target] {
			break
		}
		visited[target] = true
		req, err := egress.Redirect(last)
		if err != nil {
			break
		}
		res, err := e.HTTP.Get(ctx, req)
		if err != nil {
			return nil, err
		}
		next, ok := res.(egress.Response)
		if !ok { // out of scope, excluded, unresolved or not answering: the chain stops here
			break
		}
		h := newHop(next)
		if hopIdx >= 0 { // a fetched url carries its status and technologies
			hopURL.Status = next.Status
			hopURL.Technologies = strings.Join(h.technologies(), technology.Sep)
			obs.list[hopIdx] = kinds.URL.Obs(target, hopURL)
		}
		last = next
		chain = append(chain, h)
	}
	return chain, nil //nolint:nilerr // a redirect that cannot be followed ends the chain, which is a result, not a failure
}

// recordHop records redirect URL, any different domain and storage reference. It returns the
// new URL observation's index, or -1 for a duplicate.
func recordHop(obs *obsSet, self string, last egress.Response, hopURL kinds.URLAttrs) int {
	target := hopURL.URL
	hopIdx := obs.add(kinds.URL.Obs(target, hopURL))
	if d, ok := otherHost(hopURL.Host, self); ok {
		obs.add(kinds.Hostname.Obs(d, kinds.HostnameAttrs{}))
	}
	// A redirect to a storage URL is a reference, and a browser follows it.
	if ref, ok := cloudstorage.ParseRef(target); ok {
		if page, ok := weburl.NormaliseURL(last.URL()); ok {
			obs.add(storageObservation(storageRef{ref: ref, url: target, page: page, via: "asset"}))
		}
	}
	return hopIdx
}

// certAttrs records certificate metadata and other valid DNS names as hostname observations. A
// certificate that does not name a host on shared provider infrastructure is the provider's
// default, and the names beside it are its other customers': only those in scope by their name
// are taken from it. An address's certificate, and one that names the host, give every name.
func certAttrs(attrs *kinds.WebServiceAttrs, first egress.Response, in probeInput, obs *obsSet) {
	host := in.host
	leaf := first.PeerCerts[0]
	sans := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}
	isSelfSigned := first.SelfSigned()
	attrs.TLSSubject = leaf.Subject.String()
	attrs.TLSSANs = strings.Join(sans, ";")
	attrs.TLSIssuer = leaf.Issuer.String()
	attrs.TLSExpiry = leaf.NotAfter.UTC().Format(time.DateOnly)
	attrs.TLSTrust = first.CertTrust()
	attrs.TLSSelfSigned = &isSelfSigned
	_, isIP := input.IPLiteral(host)
	foreign := in.shared && !isIP && leaf.VerifyHostname(host) != nil
	for _, name := range leaf.DNSNames {
		// Wildcard SANs contribute base names; invalid names, IPs and public suffixes
		// are ignored.
		d := input.CleanName(name)
		if d == "" || d == strings.ToLower(host) || (foreign && !in.sc.NameInScope(d)) {
			continue
		}
		obs.add(kinds.Hostname.Obs(d, kinds.HostnameAttrs{}))
	}
}

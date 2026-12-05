package risk

import (
	"context"
	"fmt"
	"iter"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/procedures/serveraddr"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/scope"
)

// Email collects root mail posture and SPF/DMARC/MX dependencies through public DNS, including
// passive runs. It does not fetch HTTPS MTA-STS policy files.
type Email struct{}

// NewEmail returns the email procedure.
func NewEmail() *Email { return &Email{} }

func (*Email) Name() string                      { return "email" }
func (*Email) Contact() run.Contact              { return run.ThirdParty }
func (*Email) Sources() []string                 { return nil }
func (*Email) Configured(run.Env) (bool, string) { return true, "" }

func (*Email) Describe() run.Description {
	return run.Description{Does: "Mail posture of each root (MX, SPF, DMARC, MTA-STS, DKIM) and its mail providers"}
}

// RetiresUnlistedJobs replaces evidence from superseded selector-list jobs.
func (*Email) RetiresUnlistedJobs() {}

// mtaSTSToken versions jobs so engagements created before MTA-STS support run their email
// jobs once more.
const mtaSTSToken = "|mta-sts"

// input carries the root and scope for classifying external mail dependencies.
type input struct {
	root string
	sc   *scope.Scope
}

// Jobs versions each in-scope input root by the selector list.
func (*Email) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return run.JobsOf(v.InScopeRoots(), func(root string) run.Job {
		return run.Job{Key: root + "|dkim=" + config.DKIMSelectorHash() + mtaSTSToken + serveraddr.KeyToken, Input: input{root, v.Scope()}}
	})
}

// txt treats NXDOMAIN/NODATA as empty and a timeout, SERVFAIL or any other failure rcode as
// an error, so a resolver failure is never read as a missing record.
func txt(ctx context.Context, e egress.Clients, name string) ([]string, error) {
	res, err := e.DNS.Query(ctx, name, egress.TypeTXT)
	if err != nil {
		return nil, err
	}
	if err := rcodeErr(name, "TXT", res.RCode); err != nil {
		return nil, err
	}
	var out []string
	for _, a := range res.Answers {
		if a.Type == "TXT" {
			out = append(out, a.Value)
		}
	}
	return out, nil
}

// withPrefix requires a case-insensitive tag prefix followed by whitespace or end of text.
func withPrefix(records []string, prefix string) []string {
	var out []string
	for _, r := range records {
		t := strings.TrimSpace(r)
		if len(t) >= len(prefix) && strings.EqualFold(t[:len(prefix)], prefix) && (len(t) == len(prefix) || t[len(prefix)] == ' ' || t[len(prefix)] == ';') {
			out = append(out, t)
		}
	}
	return out
}

// spfRecords are the SPF records among records: "v=spf1" followed by a space or the end of the
// text, as RFC 7208 section 4.5 requires.
func spfRecords(records []string) []string {
	const prefix = "v=spf1"
	var out []string
	for _, r := range withPrefix(records, prefix) {
		if len(r) == len(prefix) || r[len(prefix)] == ' ' {
			out = append(out, r)
		}
	}
	return out
}

// Run retries the whole job for core DNS, SPF traversal, DMARC or MTA-STS transient failures,
// storing no partial third parties. DKIM failures are recorded separately; mail-host address
// failures are best-effort. Missing or ambiguous included SPF records make SPF invalid.
func (*Email) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	in := c.Input.(input)
	root := in.root
	var attrs kinds.EmailPostureAttrs
	tp := &thirdParties{root: root, found: map[string]int{}}

	hosts, err := mxHosts(ctx, e, root)
	if err != nil {
		return nil, err
	}
	attrs.MX = strings.Join(hosts, ";")
	for _, h := range hosts {
		tp.add(kinds.MechanismMX, dnsname.Registrable(h), 0)
	}
	if err := readSPF(ctx, e, root, tp, &attrs); err != nil {
		return nil, err
	}
	if err := readDMARC(ctx, e, root, tp, &attrs); err != nil {
		return nil, err
	}

	l := lookUpConcurrently(ctx, e, in, hosts)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if l.mtaSTS.err != nil {
		return nil, l.mtaSTS.err
	}
	if len(hosts) > 0 {
		attrs.MTASTS = "absent"
		if len(withPrefix(l.mtaSTS.recs, "v=STSv1")) == 1 {
			attrs.MTASTS = "present"
		}
	}
	attrs.DKIMSelectors, attrs.DKIMErrors = l.dkimResults()
	obs := append([]run.Observation{kinds.EmailPosture.Obs(root, attrs)}, tp.observations()...)
	for _, addrs := range l.mailAddrs {
		obs = append(obs, addrs...)
	}
	return obs, nil
}

// rcodeErr is nil for an answer (NOERROR) or NXDOMAIN, and an error for any other rcode.
func rcodeErr(name, qtype string, rcode int) error {
	switch rcode {
	case egress.RCodeSuccess, egress.RCodeNXDomain:
		return nil
	case egress.RCodeServFail:
		return fmt.Errorf("%s %s: SERVFAIL", name, qtype)
	}
	return fmt.Errorf("%s %s: DNS rcode %d", name, qtype, rcode)
}

// mxHosts returns the root's mail hosts, sorted. A timeout, SERVFAIL or other failure rcode is
// an error.
func mxHosts(ctx context.Context, e egress.Clients, root string) ([]string, error) {
	mx, err := e.DNS.Query(ctx, root, egress.TypeMX)
	if err != nil {
		return nil, err
	}
	if err := rcodeErr(root, "MX", mx.RCode); err != nil {
		return nil, err
	}
	var hosts []string
	for _, a := range mx.Answers {
		if a.Type != "MX" {
			continue
		}
		if host, ok := dnsname.MX(a.Value); ok {
			hosts = append(hosts, host)
		}
	}
	slices.Sort(hosts)
	return hosts, nil
}

// readSPF evaluates includes/redirects only when exactly one SPF record exists.
func readSPF(ctx context.Context, e egress.Clients, root string, tp *thirdParties, attrs *kinds.EmailPostureAttrs) error {
	rootTXT, err := txt(ctx, e, root)
	if err != nil {
		return err
	}
	spfs := spfRecords(rootTXT)
	attrs.SPFRecords = len(spfs)
	if len(spfs) > 0 {
		attrs.SPF = spfs[0]
	}
	switch {
	case len(spfs) > 1:
		attrs.SPFError = fmt.Sprintf("%d v=spf1 records", len(spfs))
	case len(spfs) == 1:
		ev := &spfEval{ctx: ctx, e: e, tp: tp}
		all := ev.walk(spfs[0], map[string]bool{root: true}, 0)
		if ev.tempErr != nil {
			return ev.tempErr
		}
		attrs.SPFAll, attrs.SPFLookups, attrs.SPFError = all, ev.lookups, ev.err
	}
	return nil
}

// readDMARC prefers the root record, then the organisational domain. Several DMARC records at
// the root end discovery without the fallback, as RFC 7489 section 6.6.3 says.
func readDMARC(ctx context.Context, e egress.Clients, root string, tp *thirdParties, attrs *kinds.EmailPostureAttrs) error {
	rec, n, err := dmarc(ctx, e, "_dmarc."+root)
	if err != nil {
		return err
	}
	source, sub := "root", false
	if org, ok := dnsname.ETLDPlusOne(root); ok && org != root {
		sub = true
		if n == 0 {
			if rec, _, err = dmarc(ctx, e, "_dmarc."+org); err != nil {
				return err
			}
			source = "org"
		}
	}
	if rec == "" {
		return nil
	}
	tags := dmarcTags(rec)
	policy := strings.ToLower(tags["p"])
	if sub && source == "org" && tags["sp"] != "" {
		policy = strings.ToLower(tags["sp"])
	}
	// A missing or unknown policy enforces nothing: receivers act as if p=none or skip DMARC.
	if !slices.Contains([]string{"none", "quarantine", "reject"}, policy) {
		policy = "none"
	}
	attrs.DMARC, attrs.DMARCPolicy, attrs.DMARCSource = rec, policy, source
	for _, tag := range []string{"rua", "ruf"} {
		for _, domain := range reportDomains(tags[tag]) {
			tp.add(kinds.MechanismDMARC, domain, 0)
		}
	}
	return nil
}

// txtLookup is the result of one TXT lookup.
type txtLookup struct {
	recs []string
	err  error
}

// concurrentLookups preserves selector/mail-host ordering despite concurrent requests.
type concurrentLookups struct {
	sels      []string
	dkim      []txtLookup
	mtaSTS    txtLookup
	mailAddrs [][]run.Observation
}

// lookUpConcurrently resolves independent DKIM, MTA-STS and mail-host addresses while
// preserving result order. Egress still paces requests. Address failures leave no address
// rather than failing the email job; cancellation is handled by the caller.
func lookUpConcurrently(ctx context.Context, e egress.Clients, in input, hosts []string) *concurrentLookups {
	root := in.root
	mailHosts := slices.Compact(slices.Clone(hosts))
	l := &concurrentLookups{sels: config.DKIMSelectors(), mailAddrs: make([][]run.Observation, len(mailHosts))}
	l.dkim = make([]txtLookup, len(l.sels))
	var wg sync.WaitGroup
	for i, sel := range l.sels {
		wg.Go(func() {
			defer run.RecoverInto(&l.dkim[i].err)
			l.dkim[i].recs, l.dkim[i].err = txt(ctx, e, sel+"._domainkey."+root)
		})
	}
	// Only receiving roots need MTA-STS. Query their own DNS name without
	// organisational-domain fallback or fetching a policy file.
	if len(hosts) > 0 {
		wg.Go(func() {
			defer run.RecoverInto(&l.mtaSTS.err)
			l.mtaSTS.recs, l.mtaSTS.err = txt(ctx, e, "_mta-sts."+root)
		})
	}
	for i, h := range mailHosts {
		wg.Go(func() {
			var ignored error // the addresses are best-effort, as above
			defer run.RecoverInto(&ignored)
			l.mailAddrs[i], _ = serveraddr.Observations(ctx, e, in.sc, h)
		})
	}
	wg.Wait()
	return l
}

// dkimResults joins usable and failed selectors into separate semicolon-separated fields.
func (l *concurrentLookups) dkimResults() (found, failed string) {
	var ok, bad []string
	for i, sel := range l.sels {
		if l.dkim[i].err != nil {
			bad = append(bad, sel)
			continue
		}
		if slices.ContainsFunc(l.dkim[i].recs, isDKIMKey) {
			ok = append(ok, sel)
		}
	}
	return strings.Join(ok, ";"), strings.Join(bad, ";")
}

// thirdParties deduplicates mechanism/domain pairs and keeps nearest depth. It drops the root's
// own registrable domain; current scope decides whether other domains remain external when
// read.
type thirdParties struct {
	root  string
	found map[string]int // "<mechanism>|<domain>" -> depth
}

// add records lookupable dependency domains at depth, rejecting macros, malformed names and
// address literals.
func (t *thirdParties) add(mechanism, domain string, depth int) {
	domain = dnsname.Normalise(domain)
	if !lookupable(domain) || sameRegistrable(domain, t.root) {
		return
	}
	k := mechanism + "|" + domain
	if d, ok := t.found[k]; !ok || depth < d {
		t.found[k] = depth
	}
}

// observations gives one observation per third-party record. The domains of a provider family
// share one record, which keeps the nearest depth of any of them: the store keeps only the last
// observation of a key, so a later, deeper domain would otherwise replace it.
func (t *thirdParties) observations() []run.Observation {
	var obs []run.Observation
	at := map[string]int{} // record key -> index in obs
	depth := map[string]int{}
	for _, k := range slices.Sorted(maps.Keys(t.found)) {
		mechanism, domain, _ := strings.Cut(k, "|")
		o := kinds.ThirdPartyObs(t.root, mechanism, domain, t.found[k])
		i, ok := at[o.Key]
		switch {
		case !ok:
			at[o.Key], depth[o.Key] = len(obs), t.found[k]
			obs = append(obs, o)
		case t.found[k] < depth[o.Key]:
			obs[i], depth[o.Key] = o, t.found[k]
		}
	}
	return obs
}

// sameRegistrable compares registrable domains, falling back to equal/ancestor names where no
// registrable domain exists.
func sameRegistrable(a, b string) bool {
	ra, oka := dnsname.ETLDPlusOne(a)
	rb, okb := dnsname.ETLDPlusOne(b)
	if oka && okb {
		return ra == rb
	}
	return dnsname.Under(a, b) || dnsname.Under(b, a)
}

// reportDomains extracts mailbox domains from DMARC mailto URIs, ignoring other schemes and
// optional !size suffixes.
func reportDomains(value string) []string {
	var out []string
	for uri := range strings.SplitSeq(value, ",") {
		rest, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(uri)), "mailto:")
		if !ok {
			continue
		}
		addr, _, _ := strings.Cut(rest, "!")
		if _, domain, ok := strings.Cut(addr, "@"); ok {
			out = append(out, domain)
		}
	}
	return out
}

// dmarc returns the DMARC record at name and how many there are. Only a single record applies,
// so rec is "" unless n is 1.
func dmarc(ctx context.Context, e egress.Clients, name string) (rec string, n int, err error) {
	recs, err := txt(ctx, e, name)
	if err != nil {
		return "", 0, err
	}
	m := withPrefix(recs, "v=DMARC1")
	if len(m) != 1 {
		return "", len(m), nil
	}
	return m[0], 1, nil
}

// isDKIMKey requires a nonempty p= and, when present, v=DKIM1. Revoked keys and unrelated
// wildcard TXT records do not count.
func isDKIMKey(rec string) bool {
	t := dmarcTags(rec)
	if v, ok := t["v"]; ok && !strings.EqualFold(v, "DKIM1") {
		return false
	}
	return strings.Join(strings.Fields(t["p"]), "") != ""
}

// dmarcTags parses a tag=value list (DMARC, DKIM), lower-casing the tag names.
func dmarcTags(rec string) map[string]string {
	tags := map[string]string{}
	for part := range strings.SplitSeq(rec, ";") {
		if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			tags[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return tags
}

// spfEval counts DNS-querying SPF terms through includes/redirects with loop detection and a
// hard stop. err marks permanent invalidity; tempErr preserves timeout/SERVFAIL so the whole
// job can retry.
type spfEval struct {
	ctx     context.Context
	e       egress.Clients
	lookups int
	queries int
	err     string
	tempErr error
	// tp collects dependency domains with traversal depth: zero in the root record,
	// increasing for followed includes/redirects.
	tp *thirdParties
}

const spfMaxQueries = 30 // a hard stop on what one record may make us ask

func (s *spfEval) fail(msg string) {
	if s.err == "" {
		s.err = msg
	}
}

// name records a domain a record at depth names.
func (s *spfEval) name(domain string, depth int) { s.tp.add(kinds.MechanismSPF, domain, depth) }

// walk evaluates one SPF record and returns its qualified all mechanism, if any.
func (s *spfEval) walk(record string, path map[string]bool, depth int) string {
	all, redirect := "", ""
	for _, term := range strings.Fields(record)[1:] {
		q := byte('+')
		if strings.ContainsRune("+-~?", rune(term[0])) {
			q, term = term[0], term[1:]
		}
		name, arg, _ := strings.Cut(term, ":")
		if n, a, ok := strings.Cut(term, "="); ok && strings.EqualFold(n, "redirect") {
			name, arg = "redirect", a
		}
		name = strings.ToLower(strings.SplitN(name, "/", 2)[0])
		switch name {
		case "all":
			all = string(q) + "all"
		case "include":
			s.lookups++
			s.name(arg, depth)
			s.follow(arg, path, depth+1)
		case "redirect":
			redirect = arg
		case "a", "mx", "exists":
			s.lookups++
			// Strip CIDR suffixes from lookup arguments; bare a/mx refers to the
			// root.
			host, _, _ := strings.Cut(arg, "/")
			s.name(host, depth)
		case "ptr":
			s.lookups++
		}
		if all != "" {
			break // terms after all are never evaluated, per RFC 7208 section 5.1
		}
	}
	// An all mechanism suppresses redirect evaluation, per RFC 7208 section 6.1.
	if redirect != "" && all == "" {
		s.lookups++
		s.name(redirect, depth)
		return s.follow(redirect, path, depth+1)
	}
	return all
}

// spfDomain matches a domain that can be looked up: dot-separated labels of
// letters, digits, "-" and "_".
var spfDomain = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)+$`)

// lookupable requires a normalised domain matching spfDomain, at most 253 characters, with
// neither macros nor address literals.
func lookupable(domain string) bool {
	if _, err := netip.ParseAddr(domain); err == nil {
		return false
	}
	return len(domain) <= 253 && spfDomain.MatchString(domain)
}

// follow fetches and evaluates the SPF record of an included or redirected domain.
func (s *spfEval) follow(domain string, path map[string]bool, depth int) string {
	domain = dnsname.Normalise(domain)
	switch {
	case s.tempErr != nil:
		return ""
	case domain == "":
		s.fail("include with no domain")
		return ""
	case strings.Contains(domain, "%"):
		return "" // a macro expands per message, so it cannot be followed here
	case len(domain) > 253 || !spfDomain.MatchString(domain):
		s.fail(fmt.Sprintf("include %q is not a domain name", domain))
		return ""
	case path[domain]:
		s.fail("include loop at " + domain)
		return ""
	case s.queries >= spfMaxQueries:
		s.fail("too many includes")
		return ""
	}
	s.queries++
	recs, err := txt(s.ctx, s.e, domain)
	if err != nil {
		s.tempErr = fmt.Errorf("SPF include %s: %w", domain, err)
		return ""
	}
	spfs := spfRecords(recs)
	if len(spfs) != 1 {
		s.fail(fmt.Sprintf("include %s: %d SPF records", domain, len(spfs)))
		return ""
	}
	path[domain] = true
	defer delete(path, domain)
	return s.walk(spfs[0], path, depth)
}

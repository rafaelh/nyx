// Package findings calculates exposures from stored evidence, scope, inventory, settings and
// date without I/O. Procedures store evidence rather than findings. Recalculation removes findings
// that no longer apply after exclusions, renewed certificates or time changes.
package findings

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/spf"
	"github.com/rafaelh/nyx/internal/recon/analysis/attribution"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/scope"
	"github.com/rafaelh/nyx/internal/threatdata/abusive"
	"github.com/rafaelh/nyx/internal/threatdata/spamhaus"
)

// Input supplies derivation dependencies. Records is called only for needed kinds; derivation
// uses current records.
type Input struct {
	Scope    *scope.Scope
	Inv      *inventory.Inventory
	Settings config.Settings
	Today    string // YYYY-MM-DD
	Records  func(kinds.Named) []store.Record
	// Abusive is the snapshot of abusive networks and ASNs to check addresses against; nil checks none.
	Abusive *abusive.Snapshot
	// Drop is Spamhaus's DROP, DROPv6 and ASN-DROP lists to check addresses against; nil checks
	// none.
	Drop *spamhaus.Lists
	// HistoryOnly reports whether DNS history alone names the address; nil means none is.
	HistoryOnly func(netip.Addr) bool
	// Public reports whether an address is public; nil means those addrkind classifies as public.
	Public func(netip.Addr) bool
	// Roots are the input roots, which the ThreatFox check asks about whether or not a source
	// records them as hostnames.
	Roots []string
	// Vis, if set, is the Visibility of Scope and Inv to reuse, with the host
	// decisions it has already made.
	Vis *kinds.Visibility
}

// Finding pairs an exposure with its stored attributes: category, type, severity, target,
// detail and category-specific output columns.
type Finding struct {
	Category, Type, Severity, Target, Detail string
	Attrs                                    map[string]any
	// Evidence names the records whose attributes the finding states.
	Evidence []kinds.Ref
}

// newFinding is a finding that names the records its attributes state as evidence, sorted and
// without repeats.
func newFinding(category, typ, severity, target, detail string, attrs map[string]any, evidence ...kinds.Ref) Finding {
	a := map[string]any{"category": category, "type": typ, "severity": severity, "target": target, "detail": detail}
	maps.Copy(a, attrs)
	return Finding{Category: category, Type: typ, Severity: severity, Target: target, Detail: detail, Attrs: a, Evidence: refSet(evidence)}
}

// refSet is refs sorted by kind then key and without repeats. It is nil for no refs.
func refSet(refs []kinds.Ref) []kinds.Ref {
	if len(refs) == 0 {
		return nil
	}
	return store.SortRefs(slices.Clone(refs))
}

// resolutionRef names the resolution record of r.
func resolutionRef(r inventory.Resolution) kinds.Ref {
	return kinds.RefTo(kinds.Resolution, kinds.Resolution.Key(kinds.ResolutionAttrs{Name: r.Name, Type: r.Type, Value: r.Value}))
}

// Derive computes the findings of in, sorted and unique by key.
func Derive(in Input) []Finding { return newCalc(in).findings() }

func (d *calc) findings() []Finding {
	var out []Finding
	out = append(out, d.takeovers()...)
	out = append(out, d.publicDatabases()...)
	out = append(out, d.nonProduction()...)
	out = append(out, d.firebaseReadable()...)
	out = append(out, d.storage()...)
	out = append(out, d.sensitivePaths()...)
	out = append(out, d.email()...)
	out = append(out, d.dnsPosture()...)
	out = append(out, d.ports()...)
	out = append(out, d.certificates()...)
	out = append(out, d.sharedCertificates()...)
	out = append(out, d.codeSecrets()...)
	out = append(out, d.webPosture()...)
	out = append(out, d.debugPages()...)
	out = append(out, d.corsCredentials()...)
	out = append(out, d.originDown()...)
	out = append(out, d.wildcardServices()...)
	out = append(out, d.samePages()...)
	out = append(out, d.originExposure()...)
	out = append(out, d.eolSoftware()...)
	out = append(out, d.abusiveNetworks()...)
	out = append(out, d.threatFoxIOCs()...)
	// Sorted and deduplicated by key, each key built once.
	type keyed struct {
		key string
		f   Finding
	}
	ks := make([]keyed, len(out))
	for i, f := range out {
		ks[i] = keyed{f.Key(), f}
	}
	slices.SortStableFunc(ks, func(a, b keyed) int { return strings.Compare(a.key, b.key) })
	ks = slices.CompactFunc(ks, func(a, b keyed) bool { return a.key == b.key })
	out = out[:len(ks)]
	for i, k := range ks {
		out[i] = k.f
	}
	return out
}

// calc holds one calculation's input and caches the indexes its findings share.
type calc struct {
	in   Input
	vis  *kinds.Visibility
	attr *attribution.Storage    // see storageAttr
	svcs map[string]store.Record // see services
	// svcAttrs are the decoded attributes of svcs (see serviceAttrs).
	svcAttrs map[string]kinds.WebServiceAttrs

	hosts   map[netip.Addr][]string          // see hostnamesByIP
	keysOf  map[string]map[netip.Addr]string // see addrKeys
	portIdx *portIndex                       // see portIndex
	abusive []netip.Addr                     // see abusiveAddrs
}

func newCalc(in Input) *calc {
	vis := in.Vis
	if vis == nil {
		vis = kinds.NewVisibility(in.Scope, in.Inv)
	}
	return &calc{in: in, vis: vis}
}

// current is the current records of a kind.
func (d *calc) current(k kinds.Named) []store.Record {
	var out []store.Record
	for _, r := range d.in.Records(k) {
		if r.Current {
			out = append(out, r)
		}
	}
	return out
}

// services indexes the current, visible web services by key.
func (d *calc) services() map[string]store.Record {
	if d.svcs != nil {
		return d.svcs
	}
	d.svcs = map[string]store.Record{}
	for _, r := range d.current(kinds.WebService) {
		if d.vis.Shown(kinds.WebService, r) {
			d.svcs[r.Key] = r
		}
	}
	return d.svcs
}

// serviceAttrs caches decoded visible-service attributes by key.
func (d *calc) serviceAttrs() map[string]kinds.WebServiceAttrs {
	if d.svcAttrs != nil {
		return d.svcAttrs
	}
	d.svcAttrs = make(map[string]kinds.WebServiceAttrs, len(d.services()))
	for key, r := range d.services() {
		d.svcAttrs[key] = kinds.WebService.Attrs(r)
	}
	return d.svcAttrs
}

// hostnamesByIP is the non-excluded hostnames behind each address, computed once. They include
// candidates as well as in-scope names, as ips.csv does.
func (d *calc) hostnamesByIP() map[netip.Addr][]string {
	if d.hosts == nil {
		d.hosts = d.in.Inv.HostnamesByIP(d.in.Scope)
	}
	return d.hosts
}

// portIndex holds the ports the risky-port and end-of-life findings read.
type portIndex struct {
	open        map[netip.AddrPort]portRecord // each shown open port
	confirmed   map[netip.AddrPort]portRecord // each shown report of a port nyx found open
	unconfirmed map[netip.AddrPort]portRecord // each shown report nyx has not confirmed
}

// portRecord is a port's banner and the record that holds it.
type portRecord struct {
	banner string
	ref    kinds.Ref
}

// reportRefs names the shown reported_port record of the port, if there is one.
func (p *portIndex) reportRefs(addr netip.AddrPort) []kinds.Ref {
	if r, ok := p.confirmed[addr]; ok {
		return []kinds.Ref{r.ref}
	}
	if r, ok := p.unconfirmed[addr]; ok {
		return []kinds.Ref{r.ref}
	}
	return nil
}

// portIndex indexes the current ports, computed once.
func (d *calc) portIndex() *portIndex {
	if d.portIdx != nil {
		return d.portIdx
	}
	opens := d.current(kinds.OpenPort)
	d.portIdx = &portIndex{open: map[netip.AddrPort]portRecord{}, confirmed: map[netip.AddrPort]portRecord{},
		unconfirmed: map[netip.AddrPort]portRecord{}}
	for _, r := range opens {
		if addr, ok := kinds.ParsePortKey(r.Key); ok && d.vis.Shown(kinds.OpenPort, r) {
			d.portIdx.open[addr] = portRecord{kinds.OpenPort.Attrs(r).Banner, kinds.RefTo(kinds.OpenPort, r.Key)}
		}
	}
	reports := d.vis.PortReports(opens)
	for _, r := range d.current(kinds.ReportedPort) {
		rec := portRecord{kinds.ReportedPort.Attrs(r).Banner, kinds.RefTo(kinds.ReportedPort, r.Key)}
		switch addr, status := reports.Of(r); status {
		case kinds.ReportConfirmed:
			d.portIdx.confirmed[addr] = rec
		case kinds.ReportUnconfirmed:
			d.portIdx.unconfirmed[addr] = rec
		case kinds.ReportHidden:
		}
	}
	return d.portIdx
}

// horizon is the date days after today, or false when today does not parse.
func (d *calc) horizon(days int) (string, bool) {
	today, err := time.Parse(time.DateOnly, d.in.Today)
	if err != nil {
		return "", false
	}
	return today.AddDate(0, 0, days).Format(time.DateOnly), true
}

// isTrue reads an attribute that may be unknown: only a known true is true.
func isTrue(b *bool) bool { return b != nil && *b }

func (d *calc) sensitivePaths() []Finding {
	svcs := d.services()
	severity := map[string]string{} // path|hash -> the entry's severity
	for _, e := range d.in.Settings.SensitivePathList() {
		if k := e.Path + "|" + e.Hash(); severity[k] == "" {
			severity[k] = e.Severity
		}
	}
	var out []Finding
	// Entries with the same path but different matchers share a finding key: keep the most
	// severe hit, so the result does not depend on the order of the entries' hashes.
	at := map[string]int{} // finding key -> index in out
	for _, r := range d.current(kinds.SensitiveHit) {
		a := kinds.SensitiveHit.Attrs(r)
		if _, ok := svcs[a.Service]; !ok {
			continue
		}
		sev := cmp.Or(severity[a.Path+"|"+a.Hash], Medium)
		f := newFinding(SensitivePaths, a.Path, sev, a.URL,
			fmt.Sprintf("%s answered %d with %q", a.URL, a.Status, a.Signature),
			map[string]any{"url": a.URL, "path": a.Path, "status": a.Status, "size": a.Size, "signature": a.Signature},
			kinds.RefTo(kinds.SensitiveHit, r.Key))
		k := f.Key()
		if i, ok := at[k]; ok {
			// Both hits are evidence of the finding, whichever one gives its severity.
			f.Evidence = refSet(append(slices.Clone(out[i].Evidence), f.Evidence...))
			if Higher(sev, out[i].Severity) {
				out[i] = f
			} else {
				out[i].Evidence = f.Evidence
			}
			continue
		}
		at[k] = len(out)
		out = append(out, f)
	}
	return out
}

func (d *calc) email() []Finding {
	var out []Finding
	for _, r := range d.current(kinds.EmailPosture) {
		if !d.vis.Shown(kinds.EmailPosture, r) {
			continue
		}
		root := r.Key
		add := func(typ, detail string) {
			out = append(out, newFinding(Email, typ, Severity(Email, typ), root, detail, map[string]any{"root": root}, kinds.RefTo(kinds.EmailPosture, r.Key)))
		}
		a := kinds.EmailPosture.Attrs(r)
		record := a.SPF
		invalid := a.SPFError != "" || a.SPFRecords > 1
		switch {
		case invalid:
			add("spf-invalid", "SPF is invalid: "+a.SPFError)
		case record == "":
			add("spf-missing", "no SPF record")
		default:
			switch n := a.SPFLookups; {
			case n > 10:
				add("spf-lookups", fmt.Sprintf("SPF needs %d DNS lookups (the limit is 10)", n))
			case n >= 9:
				add("spf-lookups-at-limit", fmt.Sprintf("SPF needs %d DNS lookups (the limit is 10); one more include breaks it", n))
			}
		}
		if terms := hostBitTerms(record); len(terms) > 0 {
			add("spf-cidr-host-bits", "SPF networks with host bits set, which authorise the whole block: "+strings.Join(terms, "; "))
		}
		// Report the all mechanism SPF evaluation reached (the root's record, or the record it
		// redirects to) even when an included record makes SPF invalid.
		switch a.SPFAll {
		case "+all":
			add("spf-all-plus", "SPF allows anyone to send: "+record)
		case "?all":
			add("spf-all-neutral", "SPF ends in ?all: "+record)
		}
		if a.DMARC == "" {
			add("dmarc-missing", "no DMARC record")
		} else if a.DMARCPolicy == "none" {
			add("dmarc-none", "the applicable DMARC policy is none: "+a.DMARC)
		}
		if a.MX == "" && !strings.EqualFold(strings.Join(strings.Fields(record), " "), "v=spf1 -all") {
			add("no-mx-spf", "no MX record, and the domain does not say it sends no mail (v=spf1 -all)")
		}
		// mta_sts is empty for a root with no mail host, which has no policy to publish.
		if a.MTASTS == "absent" {
			add("mta-sts-missing", "the domain receives mail but publishes no single MTA-STS policy record (v=STSv1) at _mta-sts."+root)
		}
	}
	return out
}

// hostBitTerms gives the ip4 and ip6 mechanisms of an SPF record that take effect and whose
// address has bits set beyond the prefix length, such as ip4:192.0.2.227/27, each with the network
// it authorises. Such a term is usually a typo for a single address, yet receivers mask it and
// accept the whole block.
func hostBitTerms(record string) []string {
	var out []string
	p := spf.Parse(record)
	for _, t := range p.Terms {
		n, ok := t.Network()
		if !ok || !p.Applies(t) {
			continue
		}
		written, err := netip.ParsePrefix(t.Value)
		if err != nil || written.Addr() == n.Addr() {
			continue // a bare address, or a prefix with no host bits
		}
		out = append(out, fmt.Sprintf("%s:%s authorises %s", t.Name, t.Value, n))
	}
	return out
}

// ports assigns full severity to nyx-confirmed risky ports. Third-party-only ports start one
// level lower and unconfirmed, unless nyx found them closed. Confirmation updates the same
// finding.
func (d *calc) ports() []Finding {
	risky := map[int]bool{}
	for _, p := range d.in.Settings.RiskyPorts {
		risky[p] = true
	}
	var out []Finding
	add := func(addr netip.AddrPort, severity, banner, detail, confirmed string, evidence ...kinds.Ref) {
		hostnames := d.hostnamesByIP()
		out = append(out, newFinding(Ports, "risky-port", severity, addr.String(), detail,
			map[string]any{"ip": addr.Addr().String(), "port": int(addr.Port()), "banner": banner,
				"hostnames": strings.Join(hostnames[addr.Addr()], ";"), "confirmed": confirmed}, evidence...))
	}
	p := d.portIndex()
	for addr, o := range p.open {
		if risky[int(addr.Port())] {
			add(addr, Severity(Ports, "risky-port"), o.banner,
				fmt.Sprintf("port %d is open on %s", addr.Port(), addr.Addr()), "yes", append(p.reportRefs(addr), o.ref)...)
		}
	}
	for addr, u := range p.unconfirmed {
		if risky[int(addr.Port())] {
			add(addr, StepDown(Severity(Ports, "risky-port")), u.banner,
				fmt.Sprintf("port %d is reported open on %s by Shodan; nyx has not confirmed it", addr.Port(), addr.Addr()), "no",
				u.ref)
		}
	}
	return out
}

func (d *calc) certificates() []Finding {
	horizon, ok := d.horizon(d.in.Settings.CertExpiryDays)
	if !ok {
		return nil
	}
	var out []Finding
	for key, a := range d.serviceAttrs() {
		var types []string
		expiry := a.TLSExpiry
		switch {
		case expiry == "":
		case expiry < d.in.Today:
			types = append(types, "expired")
		case expiry < horizon:
			types = append(types, "expiring")
		}
		if d.hostnameMismatch(a) {
			types = append(types, "hostname-mismatch")
		}
		legacy := a.TLSVersion == "TLS 1.0" || a.TLSVersion == "TLS 1.1"
		if legacy {
			types = append(types, "legacy-tls")
		}
		if isTrue(a.TLSSelfSigned) {
			types = append(types, "self-signed")
		}
		if len(types) == 0 {
			continue
		}
		typ := strings.Join(types, ";") // in the order of the types, which is alphabetical
		detail := fmt.Sprintf("%s certificate (%s), expires %s", typ, a.TLSSubject, expiry)
		if legacy {
			detail += ", negotiated " + a.TLSVersion
		}
		out = append(out, newFinding(Certificates, typ, Severity(Certificates, typ), key, detail,
			map[string]any{"url": key, "tls_subject": a.TLSSubject, "tls_issuer": a.TLSIssuer, "tls_expiry": expiry},
			kinds.RefTo(kinds.WebService, key)))
	}
	return out
}

// hostnameMismatch checks certificate names only where the target can fix them. IP literals and
// services on shared CDN/SaaS infrastructure are excluded.
func (d *calc) hostnameMismatch(a kinds.WebServiceAttrs) bool {
	if kinds.TLSTrust(a) != kinds.TrustHostnameMismatch {
		return false
	}
	_, isIP := input.IPLiteral(a.Host)
	return !isIP && !d.in.Inv.ProviderServed(a.Host)
}

// Package contact gives the contact verdict for a hostname, address or URL: which kinds of contact
// a run without --passive would make under the recorded settings, and the rule that refuses any
// other. It is the egress policy's own decision, with the refusal named by a stable rule code.
package contact

import (
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/scope"
)

// Rule is the stable code of the rule that refuses a kind of contact.
type Rule string

// The rule codes.
const (
	Excluded             Rule = "excluded"
	OutsideScope         Rule = "outside-scope"
	Candidate            Rule = "candidate"
	SharedInfrastructure Rule = "shared-infrastructure"
	CloudNotDedicated    Rule = "cloud-not-dedicated"
	UnknownOwner         Rule = "unknown-owner"
	NonPublic            Rule = "non-public"
	DNSHistoryOnly       Rule = "dns-history-only"
	WildcardOnly         Rule = "wildcard-only"
	OutsideNetblock      Rule = "outside-netblock"
	SkippedBySettings    Rule = "skipped-by-settings"
	SchemeNotRequested   Rule = "scheme-not-requested"
	PortNotRequested     Rule = "port-not-requested"
)

// Decision is the verdict for one kind of contact.
type Decision struct {
	Allowed bool
	// Rule names the rule that refuses it; "" when allowed.
	Rule Rule
	// Reason is the policy's refusal as egress gives it.
	Reason string
	// Setting marks a refusal by a run setting rather than a scope rule.
	Setting bool
	// Addrs are the addresses an allowed HTTP request would dial.
	Addrs []netip.Addr
	// Note qualifies an allowed decision, such as HTTP to a wildcard-only name.
	Note string
}

// AddrDecision is the port-check decision for one address.
type AddrDecision struct {
	Addr netip.Addr
	Decision
}

// Verdict is the contact verdict for one item.
type Verdict struct {
	// DNS is whether nyx resolves a hostname through the configured resolvers; nil for an address
	// or URL.
	DNS *bool
	// HTTP is the decision for HTTP requests.
	HTTP Decision
	// Ports holds a port-check decision for each address.
	Ports []AddrDecision
	// ThirdParty names the service when nyx contacts the item only as a third party; "" otherwise.
	ThirdParty string
}

// Model is what verdicts are decided over, built from one view of an engagement.
type Model struct {
	// Policy is egress.NewPolicy's for the scope and inventory, with passive false.
	Policy    *egress.Policy
	Scope     *scope.Scope
	Inventory *inventory.Inventory
	// HistoryOnly is run.HistoryOnly's predicate; nil when no procedure is Historical.
	HistoryOnly func(netip.Addr) bool
	// Procedures are the registered procedures, and Skip the recorded --skip list.
	Procedures []run.Procedure
	Skip       []string
	// Public says which addresses are public; nil means those addrkind classifies as public.
	Public func(netip.Addr) bool
	// StorageRefs are the URLs of the recorded storage references.
	StorageRefs []string
	// FirebaseHosts are the database hosts of the recorded Firebase references.
	FirebaseHosts []string

	once      sync.Once
	namesByIP map[netip.Addr][]string
}

// wildcardNote qualifies HTTP to a wildcard-only name, which the policy allows.
const wildcardNote = "the name is matched only by a wildcard, and httpprobe probes one name per wildcard zone"

// Hostname is the verdict for a hostname; recorded says whether nyx holds a record of it.
func (m *Model) Hostname(host string, recorded bool) Verdict {
	host = dnsname.Normalise(host)
	if !recorded {
		return m.unrecorded(host)
	}
	yes := m.resolves(host)
	v := Verdict{DNS: &yes, HTTP: m.web("http", host, 80), ThirdParty: m.thirdParty(host, host)}
	for _, a := range m.hostAddrs(host) {
		v.Ports = append(v.Ports, m.port(a, host))
	}
	return v
}

// unrecorded is the verdict for a name nyx holds no record of. Only a name under an input root
// that is not excluded is resolved, and it is DNS only until a run resolves it. A storage host
// that only a recorded storage reference names is still contacted as a third party.
func (m *Model) unrecorded(host string) Verdict {
	c := m.Scope.ClassifyName(host)
	yes := c.Class == scope.InScope
	d := Decision{Rule: OutsideScope, Reason: "nyx has no record of " + host + ", so it has no address to contact"}
	switch {
	case c.Class == scope.Excluded:
		d = Decision{Rule: Excluded, Reason: "host is excluded: " + c.Reason}
	case !yes:
		d.Reason = "host is not in scope"
	}
	return Verdict{DNS: &yes, HTTP: d, ThirdParty: m.thirdParty(host, host)}
}

// resolves reports whether nyx resolves a recorded name: in-scope and excluded names always, and
// a candidate while promotion by address is on with a netblock in scope.
func (m *Model) resolves(host string) bool {
	if m.Scope.ClassifyHost(host).Class == scope.Candidate {
		return m.Scope.PromotesByAddress()
	}
	return true
}

// Address is the verdict for an address, which is normalised (package ipaddr).
func (m *Model) Address(a netip.Addr) Verdict {
	return Verdict{HTTP: m.web("http", a.String(), 80), Ports: []AddrDecision{m.port(a)}}
}

// URL is the verdict for an absolute URL whose host nyx holds a record of: its own scheme, host
// and port.
func (m *Model) URL(rawURL string) Verdict { return m.URLOf(rawURL, true) }

// URLOf is the verdict for an absolute URL: its own scheme, host and port. hostRecorded says
// whether nyx holds a record of its host. A name it holds none of that is outside the input roots
// is refused as outside scope, as Hostname refuses it, not as a candidate.
func (m *Model) URLOf(rawURL string, hostRecorded bool) Verdict {
	v := m.url(rawURL)
	if !hostRecorded && v.HTTP.Rule == Candidate {
		v.HTTP.Rule = OutsideScope
	}
	return v
}

func (m *Model) url(rawURL string) Verdict {
	refused := func(why string) Verdict {
		return Verdict{HTTP: Decision{Rule: OutsideScope, Reason: why}}
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return refused("invalid URL: unparsable URL")
	}
	if u.User != nil {
		return refused("invalid URL: userinfo is not permitted")
	}
	host := dnsname.Normalise(u.Hostname())
	port := weburl.DefaultPort(u.Scheme)
	if ps := u.Port(); ps != "" {
		port, _ = strconv.Atoi(ps)
	}
	v := Verdict{HTTP: m.web(u.Scheme, host, port), ThirdParty: m.thirdParty(host, rawURL)}
	if lit, ok := input.IPLiteral(host); ok {
		v.Ports = []AddrDecision{m.port(lit)}
		return v
	}
	for _, a := range m.hostAddrs(host) {
		v.Ports = append(v.Ports, m.port(a, host))
	}
	return v
}

// web is the HTTP decision for a request to "/" of the scheme, host and port: the policy's own,
// with the rule that refused it, then the run settings.
func (m *Model) web(scheme, host string, port int) Decision {
	dec := m.Policy.WebDecision(scheme, host, port, m.Public)
	if !dec.Allowed {
		return Decision{Rule: m.webRule(scheme, host, port), Reason: dec.Reason}
	}
	if m.skipped(func(p run.Procedure) bool { return !p.Describe().PortChecksOnly }) {
		return settingRefusal("every procedure that sends HTTP requests is skipped")
	}
	d := Decision{Allowed: true, Addrs: dec.Addrs}
	if _, isIP := input.IPLiteral(host); !isIP && m.Inventory.WildcardOnly()[host] {
		d.Note = wildcardNote
	}
	return d
}

// port is the port-check decision for an address. names are those of the hostname it was listed
// under, which may not be in the inventory yet.
func (m *Model) port(a netip.Addr, names ...string) AddrDecision {
	dec := m.Policy.PortDecision(a)
	out := AddrDecision{Addr: a}
	switch {
	case dec.Allowed:
		if m.skipped(func(p run.Procedure) bool { return p.Describe().PortChecksOnly }) {
			out.Decision = settingRefusal("the ports procedure is skipped")
			return out
		}
		out.Decision = Decision{Allowed: true}
		if dec.Port == scope.PortDedicatedAlias {
			out.Note = m.dedicatedNote(a)
		}
		return out
	case dec.Port == scope.PortExcluded:
		out.Rule = Excluded
	case dec.Port == scope.PortSharedInfrastructure:
		out.Rule = SharedInfrastructure
	case dec.Port == scope.PortCloudNotDedicated:
		out.Rule = CloudNotDedicated
	case dec.Port == scope.PortUnknownOwner:
		out.Rule = UnknownOwner
	case dec.Port == scope.PortOutsideScope:
		out.Rule = m.outsideRule(a, names)
	case len(m.Policy.Ports) == 0: // the settings request no port, so none is checked
		out.Decision = Decision{Rule: PortNotRequested, Reason: dec.Reason, Setting: true}
		return out
	default: // refused before the scope was asked, such as by --passive
		out.Rule = OutsideScope
	}
	out.Reason = dec.Reason
	return out
}

// dedicatedNote says why an address its owner alone would not let nyx port-check is taken as the
// organisation's own: the in-scope aliases of customer-specific endpoints that resolve to it.
func (m *Model) dedicatedNote(a netip.Addr) string {
	var why []string
	for _, d := range m.Inventory.DedicatedAliases(a) {
		if m.Scope.NameInScope(d.Name) {
			why = append(why, d.Name+" is an alias of "+d.Entry.Provider+" "+d.Entry.Service+" endpoint "+d.Target)
		}
	}
	return "taken as dedicated, because " + strings.Join(why, "; ")
}

func settingRefusal(why string) Decision {
	return Decision{Rule: SkippedBySettings, Reason: why + " (--skip)", Setting: true}
}

// skipped reports whether the recorded skip list holds every Target procedure that makes a kind
// of contact, chosen by makes. A kind no registered procedure makes is not refused by settings.
func (m *Model) skipped(makes func(run.Procedure) bool) bool {
	found := false
	for _, p := range m.Procedures {
		if p.Contact() != run.Target || !makes(p) {
			continue
		}
		if !slices.Contains(m.Skip, p.Name()) {
			return false
		}
		found = true
	}
	return found
}

// webRule names the rule that refused HTTP to the scheme, host and port, taking the policy's
// checks in its own order: scheme, host or address scope, port, then the addresses it would dial.
func (m *Model) webRule(scheme, host string, port int) Rule {
	lit, isIP := input.IPLiteral(host)
	switch {
	case scheme != "http" && scheme != "https":
		return SchemeNotRequested
	case isIP:
		if !m.Scope.InScopeIP(lit) {
			return m.outsideRule(lit, nil)
		}
		if ex, _ := m.Scope.ExcludedFor(lit, m.Policy.IsSharedInfra(lit)); ex {
			return Excluded
		}
	default:
		switch m.Scope.ClassifyHost(host).Class {
		case scope.Excluded:
			return Excluded
		case scope.Candidate:
			return Candidate
		case scope.InScope:
		}
	}
	if port != 80 && port != 443 && !slices.Contains(m.Policy.Ports, port) {
		return PortNotRequested
	}
	if isIP {
		return OutsideScope
	}
	return m.dialRule(host)
}

// dialRule names why no address of an in-scope name may be dialled: a non-public address, an
// excluded one, or none recorded. A name in scope by address always has one inside its netblock.
func (m *Model) dialRule(host string) Rule {
	excluded := false
	for _, a := range m.Scope.DialAddrs(host) {
		if ex, _ := m.Scope.ExcludedFor(a, m.Policy.IsSharedInfra(a)); ex {
			excluded = true
		} else if !m.public(a) && !m.Scope.InScopeIP(a) {
			return NonPublic
		}
	}
	if excluded {
		return Excluded
	}
	return OutsideScope
}

func (m *Model) public(a netip.Addr) bool {
	if m.Public != nil {
		return m.Public(a)
	}
	return egress.Public(a, nil)
}

// outsideRule names the cause a refusal as "not in scope" rests on for an address: known only
// from DNS history, only wildcard-only names use it, or a name in scope by address uses it
// outside its netblock. names are extra names that use the address.
func (m *Model) outsideRule(a netip.Addr, names []string) Rule {
	if m.HistoryOnly != nil && m.HistoryOnly(a) {
		return DNSHistoryOnly
	}
	var inScope, byAddress, plain int
	for _, n := range append(slices.Clone(m.names(a)), names...) {
		if m.Scope.ClassifyHost(n).Class != scope.InScope {
			continue
		}
		inScope++
		switch {
		case m.Scope.InScopeByAddress(n):
			byAddress++
		case !m.Inventory.WildcardOnly()[n]:
			plain++
		}
	}
	switch {
	case inScope > 0 && byAddress == 0 && plain == 0:
		return WildcardOnly
	case byAddress > 0:
		return OutsideNetblock
	}
	return OutsideScope
}

// names are the names the inventory has the address for.
func (m *Model) names(a netip.Addr) []string {
	m.once.Do(func() {
		m.namesByIP = map[netip.Addr][]string{}
		for n, addrs := range m.Inventory.Addrs() {
			for _, x := range addrs {
				m.namesByIP[x] = append(m.namesByIP[x], n)
			}
		}
	})
	return m.namesByIP[a]
}

// hostAddrs are the current addresses of a name, without repeats: those the scope resolved it to
// and those the inventory holds.
func (m *Model) hostAddrs(host string) []netip.Addr {
	var out []netip.Addr
	for _, a := range append(m.Scope.Addrs(host), m.Inventory.Addrs()[host]...) {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// thirdParty names the storage provider or Firebase service when the item is a candidate host
// that a recorded reference names, which nyx contacts only as a third-party service. item is the
// host or URL to match against the storage references.
func (m *Model) thirdParty(host, item string) string {
	if m.Scope.ClassifyHost(host).Class != scope.Candidate {
		return ""
	}
	if slices.Contains(m.FirebaseHosts, host) {
		return "Firebase Realtime Database"
	}
	ref, ok := cloudstorage.ParseRef(item)
	if !ok {
		return ""
	}
	for _, s := range m.StorageRefs {
		if r, ok := cloudstorage.ParseRef(s); ok && r.Provider == ref.Provider && r.Name == ref.Name {
			return ref.Provider
		}
	}
	return ""
}

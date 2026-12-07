package query

import (
	"fmt"
	"net/netip"

	"github.com/rafaelh/nyx/internal/scope"
)

// The classes of an item in a scope check. In scope, candidate and excluded are the classes
// nyx recon export gives; the others say where an item is not one of those.
const (
	ClassInScope   = "in-scope"
	ClassCandidate = "candidate"
	ClassExcluded  = "excluded"
	// ClassOutside is a hostname, address or netblock outside scope.
	ClassOutside = "outside-scope"
	// ClassPartly is a netblock partly in scope.
	ClassPartly = "partly-in-scope"
	// ClassInput is an ASN or organisation that is an input, and ClassNeither one that is
	// neither an input nor a candidate.
	ClassInput   = "input"
	ClassNeither = "neither"
)

// Entry is the answer for one item of any type; an ASN or organisation has no more than this.
type Entry struct {
	// Item is the item as given.
	Item string `json:"item"`
	Type string `json:"type"`
	// Recorded is whether the engagement holds a record of the item. When it does not, the
	// answer rests on the inputs alone.
	Recorded bool   `json:"recorded"`
	Class    string `json:"class"`
	Reason   string `json:"reason"`
}

// Role is one way an item is placed: as a hostname or as a root.
type Role struct {
	Role   string `json:"role"`
	Class  string `json:"class"`
	Reason string `json:"reason"`
}

// ContactEntry is the answer for a hostname, address or URL: its class, and the contact verdict.
type ContactEntry struct {
	Entry
	// Roles are the ways a hostname is placed, one for each of its roles.
	Roles   []Role  `json:"roles,omitempty"`
	Verdict Verdict `json:"verdict"`
}

// Parts name the parts of a netblock, as CIDR prefixes.
type Parts struct {
	InScope  []string `json:"in_scope"`
	Excluded []string `json:"excluded"`
	Outside  []string `json:"outside"`
}

// NetblockEntry is the answer for a netblock: how much of it is in scope, and the candidate
// netblock that is it or contains it.
type NetblockEntry struct {
	Entry
	Parts Parts `json:"parts"`
	// Candidate is the narrowest candidate netblock that is this netblock or contains it; null
	// when there is none.
	Candidate *string `json:"candidate"`
}

// The roles of a hostname.
const (
	RoleHostname = "hostname"
	RoleRoot     = "root"
)

// Check answers a scope check for one item: a *ContactEntry for a hostname, address or URL, a
// *NetblockEntry for a netblock and an *Entry for an ASN or organisation.
func (m *Model) Check(it Item) any {
	e := Entry{Item: it.Raw, Type: it.Type}
	switch it.Type {
	case TypeHostname:
		return m.checkHost(e, it.Host)
	case TypeAddress:
		e.Recorded = m.AddrRecorded(it.Addr)
		e.Class, e.Reason = m.addrClass(it.Addr)
		return &ContactEntry{Entry: e, Verdict: NewVerdict(m.Contact.Address(it.Addr))}
	case TypeURL:
		return m.checkURL(e, it)
	case TypeNetblock:
		return m.checkNetblock(e, it.Prefix)
	case TypeASN:
		return m.checkASN(e, it.ASN)
	default:
		return m.checkOrg(e, it.Org)
	}
}

// checkHost answers for a hostname: its class and reason, one role for each way it is placed, and
// its verdict.
func (m *Model) checkHost(e Entry, host string) *ContactEntry {
	e.Recorded = m.HostRecorded(host)
	e.Class, e.Reason = m.hostClass(host, e.Recorded)
	out := &ContactEntry{Entry: e, Verdict: NewVerdict(m.Contact.Hostname(host, e.Recorded))}
	hostnameRole := m.rec.hostnames[host]
	rootRole := m.rec.roots[host]
	if hostnameRole || !rootRole {
		out.Roles = append(out.Roles, Role{RoleHostname, e.Class, e.Reason})
	}
	if rootRole {
		c := m.Built.Scope.ClassifyName(host)
		out.Roles = append(out.Roles, Role{RoleRoot, c.Class.String(), m.nameReason(host, c)})
	}
	return out
}

// checkURL answers for a URL: the class and reason of its host, and the verdict for its own
// scheme, host and port.
func (m *Model) checkURL(e Entry, it Item) *ContactEntry {
	hostRecorded := true // an address's rules do not depend on a record of it
	if it.Addr.IsValid() {
		e.Recorded = m.AddrRecorded(it.Addr)
		e.Class, e.Reason = m.addrClass(it.Addr)
	} else {
		e.Recorded = m.HostRecorded(it.Host)
		e.Class, e.Reason = m.hostClass(it.Host, e.Recorded)
		hostRecorded = e.Recorded
	}
	return &ContactEntry{Entry: e, Verdict: NewVerdict(m.Contact.URLOf(it.URL, hostRecorded))}
}

// hostClass is the class of a hostname, as scope classifies it, and the reason. A name nyx has no
// record of that is not under an input root is outside scope, not a candidate: nothing nyx
// holds makes it one.
func (m *Model) hostClass(host string, recorded bool) (class, reason string) {
	sc := m.Built.Scope
	c := sc.ClassifyHost(host)
	switch {
	case c.Class == scope.InScope && sc.NameInScope(host):
		reason = m.nameReason(host, scope.Classification{})
		if !recorded {
			reason += "; nyx has no record of it, so it is DNS only until a run resolves it"
		}
		return ClassInScope, reason
	case c.Class == scope.InScope:
		addr, block, _ := sc.ByAddress(host)
		return ClassInScope, fmt.Sprintf("it resolves to %s, inside the in-scope netblock %s%s", addr, block, m.fromASN(block))
	case c.Class == scope.Excluded:
		return ClassExcluded, c.Reason
	case !recorded:
		return ClassOutside, "it is not under an input root, and nyx has no record of it"
	}
	return ClassCandidate, "it is not under an input root, and none of its addresses is in an in-scope netblock"
}

// nameReason is the reason for a classification by name alone.
func (m *Model) nameReason(host string, c scope.Classification) string {
	switch c.Class {
	case scope.Excluded:
		return c.Reason
	case scope.Candidate:
		return "it is not under an input root"
	case scope.InScope:
	}
	return "it is under the input root " + m.Built.Scope.RootOf(host)
}

// fromASN says which input ASN brought a netblock into scope, or "".
func (m *Model) fromASN(block netip.Prefix) string {
	if asn, ok := m.Built.ASNNetblocks[block.String()]; ok {
		return " (from " + asn + ")"
	}
	return ""
}

// addrClass is the class of an address: excluded, inside an in-scope netblock, or neither.
func (m *Model) addrClass(a netip.Addr) (class, reason string) {
	sc := m.Built.Scope
	if ex, why := sc.ExcludedFor(a, m.Policy.IsSharedInfra(a)); ex {
		return ClassExcluded, why
	}
	if block, ok := sc.Holder(a); ok {
		return ClassInScope, fmt.Sprintf("it is inside the in-scope netblock %s%s", block, m.fromASN(block))
	}
	return ClassOutside, "it is not inside an in-scope netblock"
}

// checkNetblock answers whether a netblock is wholly, partly or not in scope, naming its parts.
func (m *Model) checkNetblock(e Entry, p netip.Prefix) *NetblockEntry {
	parts := m.Built.Scope.SplitNetblock(p)
	out := &NetblockEntry{Entry: e, Parts: Parts{InScope: prefixes(parts.InScope), Excluded: prefixes(parts.Excluded),
		Outside: prefixes(parts.Outside)}}
	out.Recorded = m.rec.netblocks[p.Masked()] || m.Built.Scope.HasNetblock(p.String())
	if c, ok := m.Candidates.Netblock(p); ok {
		s := c.String()
		out.Candidate, out.Recorded = &s, true
	}
	in, ex, outside := len(parts.InScope), len(parts.Excluded), len(parts.Outside)
	switch {
	case in > 0 && ex == 0 && outside == 0:
		out.Class, out.Reason = ClassInScope, "it is wholly inside in-scope netblocks"
	case in > 0:
		out.Class = ClassPartly
		out.Reason = fmt.Sprintf("%d in-scope, %d excluded and %d outside parts", in, ex, outside)
	case ex > 0 && outside == 0:
		out.Class, out.Reason = ClassExcluded, "it is wholly inside excluded netblocks"
	case ex > 0:
		out.Class, out.Reason = ClassOutside, fmt.Sprintf("no part is in scope: %d excluded and %d outside parts", ex, outside)
	default:
		out.Class, out.Reason = ClassOutside, "it is not inside an in-scope netblock"
	}
	return out
}

// prefixes is the prefixes as text, never nil.
func prefixes(ps []netip.Prefix) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

// checkASN answers whether an ASN is an --asn input, a candidate, or neither.
func (m *Model) checkASN(e Entry, asn string) *Entry {
	switch {
	case m.Built.Scope.HasASN(asn):
		e.Class, e.Reason, e.Recorded = ClassInput, "it is an --asn input", true
	case m.Candidates.ASN(asn):
		e.Class, e.Reason, e.Recorded = ClassCandidate, "it is listed in candidates.csv", true
	default:
		e.Class, e.Reason = ClassNeither, "it is not an input or a candidate"
	}
	return &e
}

// checkOrg answers whether an organisation is an --org input, as nyx matches them when building
// scope (every meaningful word of the input), a candidate, or neither.
func (m *Model) checkOrg(e Entry, org string) *Entry {
	switch {
	case m.Built.Scope.MatchesOrg(org):
		e.Class, e.Reason, e.Recorded = ClassInput, "it matches an --org input", true
	case m.Candidates.Organisation(org):
		e.Class, e.Reason, e.Recorded = ClassCandidate, "it is listed in candidates.csv", true
	default:
		e.Class, e.Reason = ClassNeither, "it is not an input or a candidate"
	}
	return &e
}

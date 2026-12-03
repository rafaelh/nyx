package viewer

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// roleColumn is a column a colour rule names; file is "" when the rule holds in every file.
type roleColumn struct{ file, column string }

// rule is how a column's colour is chosen.
type rule int

const (
	ruleFixed      rule = iota // one role for every value
	ruleSeverity               // high, medium and low
	ruleConfidence             // high, medium and low, apart from the severities
	ruleStatus                 // by the status code's class
	ruleYesNo                  // yes or true, no or false
	ruleByType                 // address or host, from the row's own type or kind
	ruleByContent              // address or host, from the value itself
)

// spec is the rule of one column. For ruleByType, by is the column that holds the row's type.
type spec struct {
	rule rule
	role string
	by   string
}

// Columns coloured by name, in every file.
var (
	hostColumns    = []string{"host", "hostname", "hostnames", "name", "target"}
	addressColumns = []string{"ip", "address", "registrant_netblock", "asn"}
	urlColumns     = []string{"url", "final_url", "redirect"}
	yesNoColumns   = []string{"confirmed", "self_hosted", "hsts", "directory_listing", "public", "in_scope", "port_eligible", "resolves", "exists", "listable", "current"}
	dateColumns    = []string{"first_seen", "last_seen", "tls_expiry", "end_date", "historical_first_seen", "historical_last_seen", "shodan_last_seen"}
	numberColumns  = []string{"port", "evidence_count", "spf_lookups", "depth", "object_count", "size"}
)

// columnSpecs are the rules that hold for a column name in every file.
var columnSpecs = func() map[string]spec {
	m := map[string]spec{"severity": {rule: ruleSeverity}, "status": {rule: ruleStatus}}
	for role, names := range map[string][]string{
		"host": hostColumns, "address": addressColumns, "url": urlColumns, "date": dateColumns, "number": numberColumns,
	} {
		for _, n := range names {
			m[n] = spec{role: role}
		}
	}
	for _, n := range yesNoColumns {
		m[n] = spec{rule: ruleYesNo}
	}
	return m
}()

// fileSpecs are the rules of one column of one file, which take precedence over columnSpecs.
var fileSpecs = map[roleColumn]spec{
	{"candidates.csv", "confidence"}:                      {rule: ruleConfidence},
	{"scope.csv", "value"}:                                {rule: ruleByType, by: "type"},
	{"candidates.csv", "value"}:                           {rule: ruleByType, by: "type"},
	{"resolutions.csv", "value"}:                          {rule: ruleByType, by: "type"},
	{"changes.csv", "key"}:                                {rule: ruleByType, by: "kind"},
	{"excluded.csv", "value"}:                             {rule: ruleByContent},
	{"risk-abusive-network.csv", "drop_networks_updated"}: {role: "date"},
	{"risk-abusive-network.csv", "drop_asn_updated"}:      {role: "date"},
	{"risk-abusive-network.csv", "networks_updated"}:      {role: "date"},
	{"risk-abusive-network.csv", "asns_updated"}:          {role: "date"},
}

// roleColumns lists every column the colour rules name.
func roleColumns() []roleColumn {
	var out []roleColumn
	for name := range columnSpecs {
		out = append(out, roleColumn{"", name})
	}
	for rc := range fileSpecs {
		out = append(out, rc)
	}
	slices.SortFunc(out, func(a, b roleColumn) int {
		return strings.Compare(a.file+"\x00"+a.column, b.file+"\x00"+b.column)
	})
	return out
}

// colStyle colours one column of one section.
type colStyle struct {
	spec spec
	// byIdx is the index of the column that holds the row's type, or -1.
	byIdx int
}

// styleOf is the colour rule of the column called name in file, whose header is header.
func styleOf(file, name string, header []results.Cell) colStyle {
	s, ok := fileSpecs[roleColumn{file, name}]
	if !ok {
		s = columnSpecs[name]
	}
	cs := colStyle{spec: s, byIdx: -1}
	if s.rule == ruleByType {
		cs.byIdx = slices.IndexFunc(header, func(c results.Cell) bool { return c.Text == s.by })
	}
	return cs
}

// role is the palette role of value in row, or "" for plain.
func (c colStyle) role(value string, row []results.Cell) string {
	switch c.spec.rule {
	case ruleFixed:
		return c.spec.role
	case ruleSeverity:
		return levelRole("severity-", value)
	case ruleConfidence:
		return levelRole("confidence-", value)
	case ruleStatus:
		return statusRole(value)
	case ruleYesNo:
		switch value {
		case "yes", "true":
			return "yes"
		case "no", "false":
			return "no"
		}
	case ruleByType:
		// A type that names no role, such as a CNAME record or a candidate change, leaves the
		// value to say what it is.
		if c.byIdx < 0 || c.byIdx >= len(row) {
			return ""
		}
		if role := roleOfType(row[c.byIdx].Text); role != "" {
			return role
		}
		return roleOfContent(value)
	case ruleByContent:
		return roleOfContent(value)
	}
	return ""
}

func levelRole(prefix, v string) string {
	switch v {
	case "high", "medium", "low":
		return prefix + v
	}
	return ""
}

// statusRole is the role of an HTTP status code, by its class.
func statusRole(v string) string {
	if len(v) != 3 || v[0] < '2' || v[0] > '5' || v[1] < '0' || v[1] > '9' || v[2] < '0' || v[2] > '9' {
		return ""
	}
	return "status-" + v[:1] + "xx"
}

// roleOfType is the role of a value in a row of the given scope, candidate, resolution or change
// type. A resolution from DNS history has type A-historical or AAAA-historical, and a change of
// an address has kind address.
func roleOfType(t string) string {
	switch t {
	case "hostname", "root":
		return "host"
	case "cidr", "netblock", "asn", "A", "AAAA", "A-historical", "AAAA-historical", "address":
		return "address"
	}
	return ""
}

// roleOfContent is the role of a value that says nothing of its own type: an address, a netblock
// or an AS number, or a name with a dot that is a valid hostname.
func roleOfContent(v string) string {
	if _, err := netip.ParseAddr(v); err == nil {
		return "address"
	}
	if _, err := netip.ParsePrefix(v); err == nil {
		return "address"
	}
	if n, ok := strings.CutPrefix(v, "AS"); ok && n != "" && strings.Trim(n, "0123456789") == "" {
		return "address"
	}
	if dnsname.IsHostname(v) {
		return "host"
	}
	return ""
}

// paint is s in a Viewer role; an empty role is plain.
func (m *model) paint(role, s string) layout.Span {
	if role == "" {
		return screen.Plain(s)
	}
	return screen.PaintIn(m.o.Depth, palette.Viewer, role, s)
}

// bold is s in a Viewer role, and bold.
func (m *model) bold(role, s string) layout.Span {
	return screen.StrongIn(m.o.Depth, palette.Viewer, role, s)
}

// valueSpan is a value in the Viewer role it takes; severity-high is bold.
func (m *model) valueSpan(role, s string) layout.Span {
	if role == "severity-high" {
		return m.bold(role, s)
	}
	return m.paint(role, s)
}

// chrome is s in a Setup role.
func (m *model) chrome(role, s string) layout.Span { return screen.Paint(m.o.Depth, role, s) }

// chromeBold is s in a Setup role, and bold.
func (m *model) chromeBold(role, s string) layout.Span { return screen.Strong(m.o.Depth, role, s) }

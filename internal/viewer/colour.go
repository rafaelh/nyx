package viewer

import (
	"net/netip"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/level"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// colStyle colours one column of one section.
type colStyle struct {
	typ schema.Type
	// byIdx is the index of the column that holds the row's type, or -1. For a Code column it is
	// the column that holds the file's path.
	byIdx int
	// matchIdx is the index of a Code column's column whose value is highlighted in it, or -1.
	matchIdx int
	// detailOnly keeps the column out of the table.
	detailOnly bool
}

// fixedRoles are the roles of the types whose every value takes one role.
var fixedRoles = map[schema.Type]string{
	schema.Host: "host", schema.Address: "address", schema.URL: "url", schema.Date: "date", schema.Number: "number",
}

// styleOf is the colour rule of the column called name in file, whose header is header: the
// column's type, as the output schema says.
func styleOf(file, name string, header []results.Cell) colStyle {
	col := schema.ColumnOf(file, name)
	cs := colStyle{typ: col.Type, byIdx: -1, matchIdx: -1, detailOnly: col.DetailOnly}
	if col.Type == schema.ByColumn || col.Type == schema.Code {
		cs.byIdx = results.ColumnIndex(header, col.By)
	}
	if col.Type == schema.Code {
		cs.matchIdx = results.ColumnIndex(header, col.Match)
	}
	return cs
}

// role is the palette role of value in row, or "" for plain.
func (c colStyle) role(value string, row []results.Cell) string {
	switch c.typ {
	case schema.Severity:
		return levelRole("severity-", value)
	case schema.Confidence:
		return levelRole("confidence-", value)
	case schema.Status:
		return statusRole(value)
	case schema.YesNo:
		switch value {
		case "yes", "true":
			return "yes"
		case "no", "false":
			return "no"
		}
	case schema.ByColumn:
		// A type that names no role, such as a CNAME record or a candidate change, leaves the
		// value to say what it is.
		if c.byIdx < 0 || c.byIdx >= len(row) {
			return ""
		}
		if role := roleOfType(row[c.byIdx].Text); role != "" {
			return role
		}
		return roleOfContent(value)
	case schema.ByContent:
		return roleOfContent(value)
	case schema.Text, schema.Host, schema.Address, schema.URL, schema.Date, schema.Number:
		return fixedRoles[c.typ]
	case schema.Code: // highlighted by its tokens in a row's detail (highlight)
	}
	return ""
}

// levelRole is the role of level v, in any case, or "" when v is not a level.
func levelRole(prefix, v string) string {
	if l, ok := level.Of(v); ok {
		return prefix + l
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

// separators are the characters drawn in a role's -sep tint within a value of the role: the
// punctuation between an address's, a hostname's, a URL's or a date's parts, and the separator
// between a list's entries.
var separators = map[string]string{
	"host":    ".;,",
	"address": ".:/;,-",
	"url":     ":/.?&=#;,",
	"date":    "-:;,",
	"number":  ";,",
}

// paint is s in a Viewer role, its separators in the role's -sep tint; an empty role is plain.
func (m *model) paint(role, s string) layout.Span {
	if role == "" {
		return screen.Plain(s)
	}
	seps, ok := separators[role]
	if !ok {
		return screen.PaintIn(m.o.Depth, palette.Viewer, role, s)
	}
	d := m.o.Depth
	return layout.Span{Text: s, Style: func(t string) string { return splitSeps(t, seps, d, role) }}
}

// splitSeps draws t in role, each run of the characters in seps in role's -sep tint.
func splitSeps(t, seps string, d palette.Depth, role string) string {
	if d == palette.None {
		return t
	}
	var b strings.Builder
	for len(t) > 0 {
		isSep := strings.ContainsRune(seps, rune(t[0]))
		n := strings.IndexFunc(t, func(r rune) bool { return strings.ContainsRune(seps, r) != isSep })
		if n < 0 {
			n = len(t)
		}
		name := role
		if isSep {
			name += "-sep"
		}
		b.WriteString(d.Text(palette.Viewer, name, t[:n]))
		t = t[n:]
	}
	return b.String()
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

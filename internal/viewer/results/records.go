package results

import (
	"slices"
	"strings"
)

// ResolutionsFile is the file of DNS records, whose rows' details show only the technologies and
// findings that fit each record's type.
const ResolutionsFile = "resolutions.csv"

// mailCategories are Wappalyzer's categories of a technology that serves mail.
var mailCategories = []string{"Email", "Webmail"}

// recordType is the upper-cased record type of row of sec, an address from DNS history taking
// its record's (A-historical is A), and whether sec is the resolutions file, whose rows' details
// show only what fits their type.
func recordType(sec Section, row []Cell) (string, bool) {
	if sec.File != ResolutionsFile {
		return "", false
	}
	typ := strings.ToUpper(sec.Value(row, "type"))
	return strings.TrimSuffix(typ, "-HISTORICAL"), true
}

// fitsRecord reports whether tc belongs in the detail of row of sec. In the resolutions file, an
// A or AAAA record, an address something can connect to, shows every technology; an MX record
// shows only those that serve mail; any other record shows none. A row of any other file shows
// every technology.
func (tc Technology) fitsRecord(sec Section, row []Cell) bool {
	typ, ok := recordType(sec, row)
	switch {
	case !ok, typ == "A", typ == "AAAA":
		return true
	case typ == "MX":
		return slices.ContainsFunc(tc.Categories, func(c string) bool { return slices.Contains(mailCategories, c) })
	}
	return false
}

// Fits reports whether f belongs in the detail of row of sec. In the resolutions file, an A or
// AAAA record shows every finding but email, dns and takeover ones; a CNAME record, takeover ones;
// an MX or TXT record, email ones; a CAA, SOA or NS record, dns ones; any other record, none. A
// row of any other file shows every finding.
func (f Finding) Fits(sec Section, row []Cell) bool {
	typ, ok := recordType(sec, row)
	if !ok {
		return true
	}
	switch typ {
	case "A", "AAAA":
		return f.Category != "email" && f.Category != "dns" && f.Category != "takeover"
	case "CNAME":
		return f.Category == "takeover"
	case "MX", "TXT":
		return f.Category == "email"
	case "CAA", "SOA", "NS":
		return f.Category == "dns"
	}
	return false
}

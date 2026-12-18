package findings

import "strings"

// Class is how a finding type reads in a vulnerability report: its class tag and its CWE.
type Class struct {
	// VulnType is the report's class tag, such as CONFIG or INFODISC.
	VulnType string
	// CWE is the weakness, such as CWE-319, or "" when no CWE fits the type well.
	CWE string
}

// ClassOf is the report class of a finding of category and typ: the class its category gives
// the type, or for a type that joins several with semicolons, the first that has one; otherwise
// the category's class. An unknown category is CONFIG with no CWE.
func ClassOf(category, typ string) Class {
	c := categoryOf(category)
	for t := range strings.SplitSeq(typ, ";") {
		if tc, ok := c.types[t]; ok {
			return tc
		}
	}
	return c.class
}

// Meaning is the severity table's meaning of a finding of category and typ: of the first of
// several joined with semicolons that has one, and of any path for a sensitive path. It is ""
// for an unknown type.
func Meaning(category, typ string) string {
	for t := range strings.SplitSeq(typ, ";") {
		for _, r := range table {
			if r.Category == category && (r.Type == t || category == SensitivePaths) {
				return r.Meaning
			}
		}
	}
	return ""
}

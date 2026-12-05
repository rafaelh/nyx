package results

import (
	"strings"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// The output schema (internal/recon/output/schema) says which tab shows each file nyx recon
// writes, how its rows are grouped and which of its columns are lists. A file it does not know
// (an older run's, or one a person put there) is placed and grouped by its name: a risk-*.csv
// joins the Findings tab, grouped by severity, after the risk files the schema knows; any other
// goes to Other, ungrouped.

// otherTab is the last tab, which holds every file the schema does not place.
const otherTab = "Other"

// FixedTabs are the names of the tabs that are always shown, in order.
func FixedTabs() []string {
	names := make([]string, 0, len(schema.Tabs()))
	for _, t := range schema.Tabs() {
		names = append(names, t.Name)
	}
	return names
}

// TabNames are the viewer's tabs, in order. The last, Other, is shown only when it has files.
func TabNames() []string { return append(FixedTabs(), otherTab) }

// known reports whether the schema describes the file called name.
func known(name string) bool {
	_, ok := schema.Lookup(name)
	return ok
}

// groupRule is how a file's rows are grouped: by column, and, when fromURL names a column, with
// an empty value taken from the host of that column's URL (a row no longer current loses its
// host but keeps its URL). note, when set, names the column a value group's heading shows, and
// tag the true/false column it is tagged by (Group.Tag).
type groupRule struct{ column, fromURL, note, tag string }

// groupRuleOf is how file's rows are grouped; its column is "" when they are not.
func groupRuleOf(file string) groupRule {
	if f, ok := schema.Lookup(file); ok {
		return groupRule{column: f.GroupBy, fromURL: f.GroupFromURL, note: f.GroupNote, tag: f.GroupTag}
	}
	if schema.IsRiskFile(file) {
		return groupRule{column: "severity"}
	}
	return groupRule{}
}

// otherLevel is severityRank's rank of a value that is not high, medium or low.
const otherLevel = 3

// severityRank orders a severity: high before medium before low before anything else, in any
// case, as a risk file a person adds may write "High".
func severityRank(severity string) int {
	switch strings.ToLower(severity) {
	case "high":
		return 0
	case "medium":
		return 1
	case "low":
		return 2
	}
	return otherLevel
}

// ListSeparator is the separator nyx joins a list column of file with, or "" when the column
// is not a list and is shown whole. Nothing in a file the schema does not know is a list. A
// column nyx view combines (schema File.Combine) that is not a list is one in the view, joined
// with combinedSep.
func ListSeparator(file, column string) string {
	if sep := schema.ColumnOf(file, column).Sep; sep != "" || !combines(file, column) {
		return sep
	}
	return combinedSep
}

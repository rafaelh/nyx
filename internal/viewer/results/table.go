package results

import "strings"

// tabSpec is one tab and the files it shows, in order. Findings also shows every other
// risk-*.csv in name order between files and tail.
type tabSpec struct {
	name  string
	files []string
	risk  bool     // other risk-*.csv files follow files
	tail  []string // files after the other risk files
}

// otherTab is the last tab, which holds every file the table does not name.
const otherTab = "Other"

// tabTable is the only place the tabs and the files each shows are defined, in order.
var tabTable = []tabSpec{
	{name: "Scope", files: []string{"scope.csv", "candidates.csv", "excluded.csv"}},
	{name: "Hosts", files: []string{"subdomains.txt", "unresolved.txt", "wildcard-excluded.txt", "resolutions.csv", "ips.csv", "provider-hosts.csv"}},
	{name: "Web", files: []string{"web-services.csv", "urls.csv"}},
	{name: "Services", files: []string{"open-ports.csv", "email-posture.csv"}},
	{name: "Third parties", files: []string{"third-parties.csv", "code-mentions.csv"}},
	{
		name: "Findings",
		files: []string{
			"risk-takeover.csv", "risk-storage.csv", "risk-sensitive-paths.csv", "risk-email.csv", "risk-ports.csv",
			"risk-certificates.csv", "risk-web-posture.csv", "risk-eol-software.csv", "risk-origin-exposure.csv",
			"risk-abusive-network.csv",
		},
		risk: true,
		tail: []string{"storage-unattributed.csv"},
	},
	{name: "Changes", files: []string{"changes.csv"}},
}

// knownFiles is the name of every file the table names.
var knownFiles = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range tabTable {
		for _, f := range t.files {
			m[f] = true
		}
		for _, f := range t.tail {
			m[f] = true
		}
	}
	return m
}()

// FixedTabs are the names of the tabs that are always shown, in order.
func FixedTabs() []string {
	names := make([]string, 0, len(tabTable))
	for _, t := range tabTable {
		names = append(names, t.name)
	}
	return names
}

// TabNames are the viewer's tabs, in order. The last, Other, is shown only when it has files.
func TabNames() []string { return append(FixedTabs(), otherTab) }

// isRiskFile reports whether name is a risk file; callers check knownFiles first for the ones
// the table names.
func isRiskFile(name string) bool {
	return strings.HasPrefix(name, "risk-") && strings.HasSuffix(name, ".csv")
}

// groupRule is how a file's rows are grouped: by column, and, when fromURL names a column, with
// an empty value taken from the host of that column's URL (a row no longer current loses its
// host but keeps its URL).
type groupRule struct{ column, fromURL string }

// groupTable is how each grouped file's rows are grouped. Every risk file is grouped by severity
// besides; no other file is grouped.
var groupTable = map[string]groupRule{
	"storage-unattributed.csv": {column: "severity"},
	"resolutions.csv":          {column: "name"},
	"open-ports.csv":           {column: "ip"},
	"urls.csv":                 {column: "host", fromURL: "url"},
	"web-services.csv":         {column: "host", fromURL: "url"},
	"third-parties.csv":        {column: "root"},
	"code-mentions.csv":        {column: "repository"},
	"scope.csv":                {column: "type"},
	"changes.csv":              {column: "change"},
}

// groupRuleOf is how file's rows are grouped; its column is "" when they are not.
func groupRuleOf(file string) groupRule {
	if r, ok := groupTable[file]; ok {
		return r
	}
	if isRiskFile(file) {
		return groupRule{column: "severity"}
	}
	return groupRule{}
}

// otherLevel is severityRank's rank of a value that is not high, medium or low.
const otherLevel = 3

// severityRank orders a severity: high before medium before low before anything else.
func severityRank(severity string) int {
	switch severity {
	case "high":
		return 0
	case "medium":
		return 1
	case "low":
		return 2
	}
	return otherLevel
}

// listTable are the columns nyx joins as lists, by file, and the separator of each. Every
// other column is shown whole, including free text that may hold a separator.
var listTable = []struct {
	sep, file string
	columns   []string
}{
	{";", "ips.csv", []string{"hostnames", "provider", "service", "srv_ports"}},
	{";", "provider-hosts.csv", []string{"provider", "service"}},
	{";", "resolutions.csv", []string{"source"}},
	{";", "open-ports.csv", []string{"hostnames", "source"}},
	{";", "web-services.csv", []string{"technologies", "tls_sans", "insecure_cookies", "version_disclosure", "analytics_ids", "pixel_ids", "favicon_hash", "copyright"}},
	{";", "email-posture.csv", []string{"mx", "dkim_selectors", "mx_self_hosted"}},
	{";", "candidates.csv", []string{"sources"}},
	{";", "code-mentions.csv", []string{"hostnames"}},
	{";", "storage-unattributed.csv", []string{"first_keys", "generated_from"}},
	{";", "risk-storage.csv", []string{"first_keys", "referenced_by"}},
	{";", "risk-ports.csv", []string{"hostnames"}},
	{";", "risk-eol-software.csv", []string{"hostnames"}},
	{";", "risk-abusive-network.csv", []string{"hostnames", "drop_networks", "drop_asn", "networks", "asn"}},
	{";", "risk-origin-exposure.csv", []string{"found_by"}},
	{";", "risk-takeover.csv", []string{"type"}},
	{";", "risk-certificates.csv", []string{"type"}},
	{",", "urls.csv", []string{"found_by"}},
}

// separators maps a file and column to the column's list separator.
var separators = func() map[[2]string]string {
	m := map[[2]string]string{}
	for _, l := range listTable {
		for _, c := range l.columns {
			m[[2]string{l.file, c}] = l.sep
		}
	}
	return m
}()

// ListSeparator is the separator nyx joins a list column of file with, or "" when the column
// is not a list and is shown whole.
func ListSeparator(file, column string) string {
	return separators[[2]string{file, column}]
}

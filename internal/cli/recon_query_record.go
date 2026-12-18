package cli

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// readAnswer answers as answer does, except under --format record, where it reads the evidence
// of each finding and writes the findings as Markdown vulnerability records.
func (q *findingsQuery) readAnswer(m *query.Model, r store.Reader) (queryAnswer, error) {
	if !strings.EqualFold(q.o.format, formatRecord) {
		return q.answer(m), nil
	}
	list := m.Findings(findingsOptions(q.o, q.asset))
	ev, err := readFindingEvidence(m, r, list)
	if err != nil {
		return queryAnswer{}, err
	}
	name, _ := input.EngagementName(q.o.engagement) // checked by parse
	text := func(d *textDoc) { writeFindingRecords(d, name, list, ev, q.o.ungrouped) }
	return queryAnswer{data: list, count: list.Total(), text: text, bare: true}, nil
}

// findingEvidence is what the stored state holds about one finding record beyond the model.
type findingEvidence struct {
	// found is the date nyx first recorded the finding, YYYY-MM-DD.
	found string
	// recorded is whether nyx stored evidence for the finding, and refs the records it names.
	recorded bool
	refs     []store.Ref
	// requests are the requests behind the evidence, and unreferenced is whether some of the
	// evidence has none recorded.
	requests     []egress.RequestRecord
	unreferenced bool
}

// readFindingEvidence reads the evidence of each finding in list that a current record is, by
// the record's key.
func readFindingEvidence(m *query.Model, r store.Reader, list *query.FindingsList) (map[string]findingEvidence, error) {
	evidence, err := r.Evidence(kinds.Finding.Name())
	if err != nil {
		return nil, err
	}
	found := map[string]string{}
	for _, rec := range m.Snapshot.Records[kinds.Finding.Name()] {
		found[rec.Key] = recordDate(rec.FirstSeen)
	}
	out := map[string]findingEvidence{}
	for f := range list.All() {
		key := f.Record()
		if _, done := out[key]; key == "" || done {
			continue
		}
		e := findingEvidence{found: found[key]}
		if refs, ok := evidence[key]; ok {
			e.recorded, e.refs = true, refs
			if e.requests, e.unreferenced, err = r.References(refs); err != nil {
				return nil, err
			}
		}
		out[key] = e
	}
	return out, nil
}

// recordDate is the date part of a stored first_seen or last_seen value.
func recordDate(seen string) string {
	if len(seen) >= len(time.DateOnly) {
		return seen[:len(time.DateOnly)]
	}
	return seen
}

// writeFindingRecords writes a record for each group of findings, or for each finding when
// ungrouped, the guessed storage buckets' after the rest.
func writeFindingRecords(d *textDoc, engagement string, l *query.FindingsList, ev map[string]findingEvidence, ungrouped bool) {
	if l.Total() == 0 {
		d.line("No findings.")
		d.blank()
		writeAcknowledgedHidden(d, l)
		return
	}
	started := false
	for _, fs := range [][]query.Finding{l.Findings, l.StorageUnattributed} {
		groups := query.GroupFindings(fs)
		if ungrouped {
			groups = groups[:0:0]
			for _, f := range fs {
				groups = append(groups, query.GroupFindings([]query.Finding{f})...)
			}
		}
		for _, g := range groups {
			if started {
				d.blank()
			}
			started = true
			writeFindingRecord(d, engagement, g, ev)
		}
	}
}

// writeFindingRecord writes one group of findings as a vulnerability record: front matter, a
// summary, then the problem, the steps that reproduce it, the evidence nyx holds and a remediation
// for the reader to write.
func writeFindingRecord(d *textDoc, engagement string, g query.FindingGroup, ev map[string]findingEvidence) {
	class := findings.ClassOf(g.Category, g.Type)
	var locations []string
	found := ""
	for _, f := range g.Members {
		if loc := findingLocation(f); loc != "" && !slices.Contains(locations, loc) {
			locations = append(locations, loc)
		}
		if e := ev[f.Record()]; e.found != "" && (found == "" || e.found < found) {
			found = e.found
		}
	}

	d.line("---")
	d.line("VulnType: %s", class.VulnType)
	d.line("Severity: %s", yamlScalar(capitalise(g.Severity)))
	d.line("CWE: %s", cmp.Or(class.CWE, "<CWE-ID>"))
	d.line("Location: %s", yamlScalar(cmp.Or(first(locations), "<location>")))
	d.line("Found: %s", cmp.Or(found, "<YYYY-MM-DD>"))
	d.line("---")
	d.blank()

	title := strings.TrimSpace(fmt.Sprintf("%s %s %s", g.Category, g.Type, sanitize.Squash(g.Value)))
	if len(locations) > 0 {
		title += " on " + locations[0]
		if more := len(locations) - 1; more > 0 {
			title += fmt.Sprintf(" and %d more", more)
		}
	}
	d.line("# Vulnerability: %s", title)
	d.blank()
	summary := findings.Meaning(g.Category, g.Type)
	if summary == "" {
		summary = fmt.Sprintf("nyx found a %s %s finding.", g.Category, g.Type)
	} else if !strings.HasSuffix(summary, ".") {
		summary += "."
	}
	if g.Unconfirmed {
		summary += " Only a third party reports it: nyx has not confirmed it."
	}
	d.line("%s", summary)
	d.blank()

	d.blank()
	d.line("## Problem")
	d.blank()
	d.line("Where nyx found it:")
	d.blank()
	for _, f := range g.Members {
		d.line("- %s", recordProblemLine(f))
		for _, n := range f.Notes {
			d.line("  - Note: %s", sanitize.Squash(n.Text))
		}
	}
	d.blank()

	d.blank()
	d.line("## Reproduction Steps")
	d.blank()
	writeRecordSteps(d, engagement, g, ev)

	d.blank()
	d.line("## Evidence")
	d.blank()
	for i, f := range g.Members {
		if i > 0 {
			d.blank()
		}
		writeRecordEvidence(d, f, ev)
	}
	d.blank()

	d.blank()
	d.line("## Remediation")
	d.blank()
	d.line("<What is required to fix the issue.>")
}

// recordProblemLine writes a finding of a record's problem on one line: where it is, the
// hostnames that name an address, its detail and its markers.
func recordProblemLine(f query.Finding) string {
	loc := cmp.Or(findingLocation(f), f.File)
	line := "`" + loc + "`"
	var others []string
	for _, h := range f.Hostnames {
		if !strings.Contains(loc, h) {
			others = append(others, h)
		}
	}
	if len(others) > 0 {
		line += " (" + strings.Join(others, ", ") + ")"
	}
	if f.Detail != "" {
		line += ": " + sanitize.Squash(f.Detail)
	}
	if f.Unconfirmed {
		line += " (unconfirmed: only a third party reports it)"
	}
	if f.Acknowledged != nil {
		line += " (acknowledged: " + *f.Acknowledged + ")"
	}
	return line
}

// writeRecordSteps writes how to reproduce a record's findings: repeat the requests behind them,
// and have nyx recheck each.
func writeRecordSteps(d *textDoc, engagement string, g query.FindingGroup, ev map[string]findingEvidence) {
	var values []string
	requests := false
	for _, f := range g.Members {
		if f.NoteValue != nil && !slices.Contains(values, f.NoteValue.Value) {
			values = append(values, f.NoteValue.Value)
		}
		requests = requests || len(ev[f.Record()].requests) > 0
	}
	step := 1
	if requests {
		d.line("%d. Repeat the requests listed under Evidence and compare the responses with the problem above.", step)
		step++
	}
	if len(values) > 0 {
		d.line("%d. Have nyx perform again the jobs behind %s and say whether %s still holds:", step,
			layout.Plural(len(values), "the finding", "each finding"), layout.Plural(len(values), "it", "each"))
		d.blank()
		d.line("   ```")
		for _, v := range values {
			d.line("   nyx recon verify -e %s %s", engagement, strconv.Quote(sanitize.Squash(v)))
		}
		d.line("   ```")
		step++
	}
	if step == 1 {
		d.line("nyx recorded no request behind it and no value to recheck it by; confirm it from the records under Evidence.")
	}
}

// writeRecordEvidence writes what nyx holds about one finding: the output file that lists it,
// the records it was derived from and the requests behind them.
func writeRecordEvidence(d *textDoc, f query.Finding, ev map[string]findingEvidence) {
	d.line("### %s", cmp.Or(findingLocation(f), f.File))
	d.blank()
	d.line("- Listed in: %s", f.File)
	e, ok := ev[f.Record()]
	if !ok || !e.recorded {
		d.line("- nyx recorded no evidence for it, as the version of nyx that found it kept none.")
		return
	}
	if len(e.refs) > 0 {
		var refs []string
		for _, r := range e.refs {
			refs = append(refs, r.Kind+" "+sanitize.Squash(r.Key))
		}
		d.line("- Derived from: %s", strings.Join(refs, "; "))
	}
	switch {
	case len(e.requests) == 0:
		d.line("- Requests: none recorded")
	default:
		d.line("- Requests, in the order sent:")
		for _, q := range e.requests {
			d.line("  - %s", requestText(q))
		}
		if e.unreferenced {
			d.line("- Some of its evidence has no recorded request.")
		}
	}
}

// requestText writes a recorded request on one line: when it was sent, its type, what it went to
// and how it failed, if it did.
func requestText(q egress.RequestRecord) string {
	var target string
	switch q.Type {
	case "http":
		target = q.URL
		if q.Address != "" {
			target += " at " + q.Address
		}
	case "tcp":
		target = hostPort(q.Address, q.Port)
	case "dns":
		target = strings.TrimSpace(q.Name + " " + q.RecordType)
		if q.Address != "" {
			target += " via " + q.Address
		}
	default:
		target = cmp.Or(q.URL, q.Host)
	}
	line := strings.TrimSpace(exportTime(q.SentAt) + " " + q.Type + " " + sanitize.Squash(target))
	if q.Outcome != "" {
		line += ": " + q.Outcome
	}
	return line
}

// findingLocation is where a finding is, as a record's Location gives it: the address and port
// of a port, else its URL, else its first hostname, else its address; empty when it names none.
func findingLocation(f query.Finding) string {
	switch {
	case f.Port != nil && f.Address != nil:
		return hostPort(*f.Address, *f.Port)
	case f.URL != nil:
		return *f.URL
	case f.Hostname != nil:
		return *f.Hostname
	case f.Address != nil:
		return *f.Address
	}
	return ""
}

// hostPort joins an address and a port, bracketing an IPv6 address.
func hostPort(addr string, port int) string {
	if a, err := netip.ParseAddr(addr); err == nil && port >= 0 && port <= 65535 {
		return netip.AddrPortFrom(a, uint16(port)).String()
	}
	if strings.Contains(addr, ":") {
		return "[" + addr + "]:" + strconv.Itoa(port)
	}
	return addr + ":" + strconv.Itoa(port)
}

// first is the first of ss, or "" when there is none.
func first(ss []string) string {
	if len(ss) == 0 {
		return ""
	}
	return ss[0]
}

// capitalise gives s an upper-case first letter.
func capitalise(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// yamlScalar is s as a YAML front-matter value: plain where YAML reads it back as the same
// string, else double-quoted.
func yamlScalar(s string) string {
	s = sanitize.Squash(s)
	if s == "" || strings.ContainsAny(s[:1], "[]{}&*!|>'\"%@`#,?-") ||
		strings.Contains(s, ": ") || strings.Contains(s, " #") || strings.HasSuffix(s, ":") {
		return strconv.Quote(s)
	}
	return s
}

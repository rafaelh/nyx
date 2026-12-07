package cli

import (
	"fmt"
	"strings"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/recon/query"
)

// scopeHint says what a scope check takes.
const scopeHint = "give a hostname, IP address, URL, netblock (CIDR) or ASN, and --org for an organisation"

// scopeQuery is nyx recon scope: for each item, its class and the reason, and for a hostname,
// address or URL the contact verdict.
type scopeQuery struct {
	orgs []string
	// items are the items that parsed, in the order given, then the organisations; failed are the
	// ones that did not.
	items  []query.Item
	failed []parseFailure
}

// parseFailure is an item that could not be parsed, the input it came from (item or org), and
// why.
type parseFailure struct{ field, raw, msg string }

// parse reads the positional items and --org values. Items that can't be parsed are kept apart,
// and answered beside the rest. When none can, or something else is wrong, they are problems.
func (q *scopeQuery) parse(args []string, probs *clierr.Problems) {
	for _, raw := range args {
		it, err := query.ParseItem(raw)
		q.add(it, "item", raw, err)
	}
	for _, raw := range q.orgs {
		it, err := query.ParseOrg(raw)
		q.add(it, "org", raw, err)
	}
	if len(args)+len(q.orgs) == 0 {
		probs.Add("item", "", "nothing to check: "+scopeHint, "nyx recon scope -e <engagement> <item>...")
		return
	}
	if len(*probs) > 0 || len(q.items) == 0 {
		for _, f := range q.failed {
			probs.Add(f.field, f.raw, f.msg, scopeHint)
		}
	}
}

func (q *scopeQuery) add(it query.Item, field, raw string, err error) {
	if err != nil {
		q.failed = append(q.failed, parseFailure{field, raw, err.Error()})
		return
	}
	q.items = append(q.items, it)
}

// answer checks each item that parsed. The ones that did not are meta.errors, and the call ends
// PARTIAL once the answers are printed.
func (q *scopeQuery) answer(m *query.Model) queryAnswer {
	data := make([]any, len(q.items))
	for i, it := range q.items {
		data[i] = m.Check(it)
	}
	ans := queryAnswer{data: data, count: len(data), text: func(d *textDoc) { writeScopeText(d, data) }}
	if len(q.failed) == 0 {
		return ans
	}
	input := map[string][]string{}
	final := &clierr.Error{Code: clierr.Partial, Hint: scopeHint,
		Message: fmt.Sprintf("%d of %d items answered, %d could not be parsed", len(q.items), len(q.items)+len(q.failed), len(q.failed))}
	for _, f := range q.failed {
		ans.errs = append(ans.errs, &clierr.Error{Code: clierr.InvalidInput, Message: f.msg, Hint: scopeHint, Input: f.raw})
		input[f.field] = append(input[f.field], f.raw)
		final.Targets = append(final.Targets, clierr.Target{Input: f.raw, Message: f.msg, Code: clierr.InvalidInput})
	}
	final.Input = input
	ans.final = final
	return ans
}

// writeScopeText writes each answer: the item, its class and reason, and its verdict or parts.
func writeScopeText(d *textDoc, data []any) {
	for _, a := range data {
		switch e := a.(type) {
		case *query.ContactEntry:
			writeEntryHead(d, e.Entry)
			if len(e.Roles) > 1 {
				var roles []string
				for _, r := range e.Roles {
					roles = append(roles, r.Role+" "+r.Class)
				}
				d.line("  roles: %s", strings.Join(roles, "; "))
				for _, r := range e.Roles {
					d.line("    %s: %s", r.Role, r.Reason)
				}
			}
			writeVerdictText(d, "  ", e.Verdict)
		case *query.NetblockEntry:
			writeEntryHead(d, e.Entry)
			d.line("  in scope: %s", listText(e.Parts.InScope))
			d.line("  excluded: %s", listText(e.Parts.Excluded))
			d.line("  outside:  %s", listText(e.Parts.Outside))
			if e.Candidate != nil {
				d.line("  candidate netblock: %s", *e.Candidate)
			}
		case *query.Entry:
			writeEntryHead(d, *e)
		}
		d.blank()
	}
}

// writeEntryHead writes the item, its type and whether it is recorded, then its class and reason.
func writeEntryHead(d *textDoc, e query.Entry) {
	recorded := "recorded"
	if !e.Recorded {
		recorded = "not recorded"
	}
	d.line("%s (%s, %s)", e.Item, e.Type, recorded)
	d.line("  class: %s, because %s", e.Class, e.Reason)
}

// writeVerdictText writes a contact verdict, indented by indent.
func writeVerdictText(d *textDoc, indent string, v query.Verdict) {
	if v.DNS != nil {
		if *v.DNS {
			d.line("%sdns: resolved through the configured resolvers", indent)
		} else {
			d.line("%sdns: not resolved", indent)
		}
	}
	d.line("%shttp: %s", indent, decisionText(v.HTTP))
	if len(v.Ports) == 0 {
		d.line("%sports: no address to check", indent)
	}
	for _, p := range v.Ports {
		d.line("%sports on %s: %s", indent, p.Address, decisionText(p.Decision))
	}
	if v.ThirdParty != nil {
		d.line("%sthird party: contacted only as the %s service, apart from the target", indent, *v.ThirdParty)
	}
}

// decisionText says whether a kind of contact is allowed, or the rule that refuses it.
func decisionText(d query.Decision) string {
	if d.Allowed {
		s := "allowed"
		if len(d.Addresses) > 0 {
			s += ", would dial " + strings.Join(d.Addresses, ", ")
		}
		if d.Note != "" {
			s += " (" + d.Note + ")"
		}
		return s
	}
	rule, reason := "", ""
	if d.Rule != nil {
		rule = *d.Rule
	}
	if d.Reason != nil {
		reason = ": " + *d.Reason
	}
	if d.Setting {
		return "refused by a setting (" + rule + ")" + reason
	}
	return "refused (" + rule + ")" + reason
}

// listText joins a list for one line, or says there is none.
func listText(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

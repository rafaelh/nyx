package cli

import (
	"context"
	"strings"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/lookup/iplookup"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/setup"
	"github.com/rafaelh/nyx/internal/setup/keycheck"
	"github.com/rafaelh/nyx/internal/threatdata"
	"github.com/rafaelh/nyx/internal/threatdata/spamhaus"
)

// commandKeyUses describes what a source's key does for a command other than recon, after the
// procedures it turns on.
var commandKeyUses = map[string]string{
	"nvd":            "increases cve requests from 5 per 30 seconds to 50",
	iplookup.KeyName: "adds ThreatFox IOCs to ip",
}

// keyTurnsOn describes procedures requiring or optionally using a source's key, in that order,
// then its use by other commands. Optional-only keys, such as Cert Spotter's, are labelled
// accordingly. The text starts with a capital letter.
func keyTurnsOn(source string, procedures []run.Procedure) string {
	var needs, adds []string
	for _, s := range procedures {
		switch d := s.Describe(); {
		case d.Key != source:
		case d.KeyOptional:
			adds = append(adds, s.Name())
		default:
			needs = append(needs, s.Name())
		}
	}
	var parts []string
	if len(needs) > 0 {
		parts = append(parts, "turns on "+strings.Join(needs, ", "))
	}
	if len(adds) > 0 {
		parts = append(parts, "adds to "+strings.Join(adds, ", "))
	}
	if len(needs) == 0 && len(adds) > 0 {
		parts = append(parts, "also works without a key")
	}
	if use, ok := commandKeyUses[source]; ok {
		parts = append(parts, use)
	}
	line := strings.Join(parts, "; ")
	if line == "" {
		return ""
	}
	return strings.ToUpper(line[:1]) + line[1:]
}

// setupSources lists credentials with their enabled features.
func setupSources(procedures []run.Procedure) []setup.Source {
	var out []setup.Source
	for _, name := range keycheck.Sources() {
		out = append(out, setup.Source{Name: name, Turns: keyTurnsOn(name, procedures), GHSignIn: fillsFromGH(name, procedures)})
	}
	return out
}

// fillsFromGH reports whether a procedure of the source's name uses gh's sign-in for the source's
// blank key. The name must match: setup checks the saved skip list for the source's name.
func fillsFromGH(source string, procedures []run.Procedure) bool {
	for _, p := range procedures {
		if g, ok := p.(run.GHSignIn); ok && p.Name() == source && g.GHSignInKey() == source {
			return true
		}
	}
	return false
}

// setupProcedures lists skippable procedures in registry order with their help descriptions.
func setupProcedures(procedures []run.Procedure) []setup.Procedure {
	var out []setup.Procedure
	for _, s := range procedures {
		if isRequired(s) {
			continue
		}
		out = append(out, setup.Procedure{Name: s.Name(), Does: s.Describe().Does})
	}
	return out
}

// testKey limits credential checks to one authenticated source request, through the relay when
// one is set, to the configured resolvers for the source's hostname, and to its broker when
// sources.base_urls names one. The relay's password is
// masked in the reason, as the key is.
func testKey(ctx context.Context, opts egress.Options, source string, key config.Secret, network config.Network) setup.TestResult {
	ns := openNetwork(opts, network, nil)
	defer ns.Close()
	r := keycheck.Run(ctx, ns.Options(), source, key)
	switch r.Status {
	case keycheck.Accepted:
		return setup.TestResult{Status: setup.TestAccepted}
	case keycheck.Rejected:
		return setup.TestResult{Status: setup.TestRejected}
	case keycheck.Unknown:
	}
	return setup.TestResult{Status: setup.TestUnknown, Reason: relayRedactor(network.Relay).Redact(r.Reason)}
}

// Info includes config metadata, any missing threat-storage explanation and the tab-completion
// line.
func (b setupBackend) Info() setup.Info {
	info := b.Store.Info()
	info.Completion = b.completion
	if b.dir == "" {
		info.ThreatUnavailable = nowhereToKeepThreatData
	}
	return info
}

// ThreatData reports the five lists in use. Spamhaus credit belongs to drop_v4. An unreadable
// downloaded source adds a warning to each of its lists.
func (k threatKeeper) ThreatData() []setup.ThreatList {
	set := k.load()
	notes := map[string]string{}
	for _, w := range set.Warnings {
		notes[w.Source] = w.Text
	}
	lists := make([]setup.ThreatList, len(set.Lists))
	for i, l := range set.Lists {
		lists[i] = setup.ThreatList{Source: l.Source, List: l.Name, Date: l.Updated, Entries: l.Entries,
			Downloaded: l.Downloaded, Note: notes[l.Source]}
		if l.Name == spamhaus.ListV4 {
			lists[i].Copyright, lists[i].Terms = set.Copyright, set.Terms
		}
	}
	return lists
}

// UpdateThreatData shares command update logic and converts results into list rows. source
// limits it to one source ("" updates both), and the result then holds only that source's lists.
//
// It uses the relay, dns and sources settings as saved in the file now. While they can't be read or are
// invalid, it sends nothing and every list it would update says the update failed because of it.
func (k threatKeeper) UpdateThreatData(ctx context.Context, source string) setup.ThreatResult {
	network, err := k.loadNetwork()
	relay := network.Relay
	if err != nil {
		var out setup.ThreatResult
		for _, l := range k.ThreatData() {
			if source != "" && l.Source != source {
				continue
			}
			out.Lists = append(out.Lists, setup.ThreatListResult{ThreatList: l, Outcome: setup.ThreatFailed,
				Text: "failed: " + networkProblem(k.configPath, err)})
		}
		return out
	}
	red := relayRedactor(relay)
	ns := k.openNetwork(network, red)
	defer ns.Close()
	res := k.update(ctx, ns, red, source)
	sources := sourcesByName(res)
	byList := map[string]threatdata.ListResult{}
	for _, l := range res.Lists {
		byList[l.Source+"/"+l.List] = l
	}
	var out setup.ThreatResult
	for _, l := range k.ThreatData() {
		if source != "" && l.Source != source {
			continue
		}
		r := setup.ThreatListResult{ThreatList: l, Outcome: setup.ThreatCurrent}
		if lr, ok := byList[l.Source+"/"+l.List]; ok {
			r.Outcome, r.Text = threatOutcomeOf(lr.Outcome), listStatus(lr, sources[l.Source])
			if lr.Outcome == threatdata.Updated {
				r.Text = "updated " + listChange(lr)
			}
		}
		out.Lists = append(out.Lists, r)
	}
	return out
}

// threatOutcomeOf maps updater status to the setup tab's status.
func threatOutcomeOf(o threatdata.Outcome) setup.ThreatOutcome {
	switch o {
	case threatdata.Updated:
		return setup.ThreatUpdated
	case threatdata.Skipped:
		return setup.ThreatSkipped
	case threatdata.Failed:
		return setup.ThreatFailed
	case threatdata.Current:
	}
	return setup.ThreatCurrent
}

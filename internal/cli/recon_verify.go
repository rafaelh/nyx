package cli

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// verifyOptions holds the flags of nyx recon verify.
type verifyOptions struct {
	engagement, configPath, progress string
	passive                          bool
}

// The statuses verify gives a finding. They are stable: the JSON output carries them.
const (
	// verifyHolds is a finding still current once every job behind it was performed again.
	verifyHolds = "holds"
	// verifyGone is a finding no longer current after the jobs were performed again.
	verifyGone = "gone"
	// verifyNotRechecked is a finding still current that rests, at least in part, on evidence no
	// job gathered again: a job behind it failed or was not run, or nyx knows of none.
	verifyNotRechecked = "not-rechecked"
	// verifyNew is a finding with the value that was not current before the jobs were performed
	// again.
	verifyNew = "new"
)

// interruptedVerify is the hint after a signal ends verify.
const interruptedVerify = "jobs performed again so far are saved; run the same command again to recheck the rest"

// newVerifyCommand builds nyx recon verify.
func newVerifyCommand(inv *invocation) *cobra.Command {
	o := &verifyOptions{}
	cmd := &cobra.Command{
		Use:   "verify -e <engagement> <finding value> [flags]",
		Short: "Perform again the jobs behind one finding and say whether it still holds",
		Long: "verify performs again only the jobs whose results a finding was derived from, such as the port check or\n" +
			"web request behind it, then derives the findings again and says whether each finding with the value still\n" +
			"holds. Use it to check whether a fix has landed. A finding value is \"<category> <asset>\", as nyx recon\n" +
			"findings --ungrouped gives it, quoted, with or without the word finding before it; a value covers every\n" +
			"finding of its category on its asset, acknowledged or not.\n\n" +
			"verify contacts only what the contact verdict allowed before it began, under the ports and skip list\n" +
			"the last run recorded, and --passive leaves out the jobs that contact the target. It refreshes nothing\n" +
			"else and leaves the next run's refresh as it was. It updates the output files and the change log as\n" +
			"any run does, so a finding that is gone shows as gone in nyx recon changes.",
		Example: "  nyx recon verify -e example.com \"ports 203.0.113.7:3389\" --json\n" +
			"  nyx recon verify -e example.com \"web-posture https://www.example.com\"",
		Args: cobra.ArbitraryArgs,
		RunE: func(c *cobra.Command, args []string) error {
			return inv.start(c, runVerify(c.Context(), inv, c, o, args))
		},
	}
	f := cmd.Flags()
	f.SortFlags = false
	f.StringVarP(&o.engagement, "engagement", "e", "", "Engagement name (required)")
	f.BoolVar(&o.passive, "passive", false, "Perform again only the jobs that use third-party sources; never contact target-owned systems")
	f.StringVar(&o.progress, "progress", progressText, "How stderr reports the run, as a `format`: text (log lines) or jsonl (one JSON object per event)")
	socks5Flag(f)
	addEngagementSettingsFlags(f, &o.configPath, cmd.Name())
	return cmd
}

// parseVerifyArgs checks the finding value verify was given, adding each problem to probs.
func parseVerifyArgs(args []string, probs *clierr.Problems) notes.Value {
	const hint = "nyx recon verify --help"
	if len(args) == 2 && strings.EqualFold(args[0], notes.Finding.String()) {
		args = args[1:]
	}
	switch len(args) {
	case 0:
		probs.Add("argument", "", "give the value of the finding to verify, quoted", hint)
	case 1:
		v, err := notes.NewValue(notes.Finding, args[0])
		if err != nil {
			probs.Add("value", args[0], fmt.Sprintf("%q is not a valid finding: %v", args[0], err),
				"nyx recon findings -e <engagement> --ungrouped gives each finding's note value")
		}
		return v
	default:
		probs.Add("argument", args[1], "give one finding value, quoted", hint)
	}
	return notes.Value{}
}

// verifyPlan is what verify reads before it runs: the current findings with the value, the jobs
// behind each, and the contact settings the last run recorded.
type verifyPlan struct {
	findings []plannedFinding
	// recorded are the ports and skip list the last run recorded, or nil when it recorded none.
	recorded *store.RunSettings
}

// plannedFinding is a current finding with the value, and the jobs its evidence was observed by.
type plannedFinding struct {
	query.Finding
	jobs []store.Observer
	// why says why no job can recheck the finding; "" when one can.
	why string
}

// jobs are the distinct jobs behind every finding, in the order the findings name them.
func (p verifyPlan) jobs() []store.Observer {
	var out []store.Observer
	for _, f := range p.findings {
		for _, j := range f.jobs {
			if !slices.Contains(out, j) {
				out = append(out, j)
			}
		}
	}
	return out
}

// runVerify finds the jobs behind the finding, performs them again in a verify run and reports
// what became of each finding with the value.
func runVerify(ctx context.Context, inv *invocation, cmd *cobra.Command, o *verifyOptions, args []string) error {
	started := strings.ToLower(o.progress)
	if started == progressJSONL {
		inv.startEvents() // first, so even a usage error is an event a consumer can read
	}
	var value notes.Value
	eng, err := resolveEngagement(inv, cmd, o.engagement, o.configPath, "missing -e: name the engagement whose finding to verify",
		func(probs *clierr.Problems) {
			if started != progressJSONL && started != progressText {
				probs.Add("progress", o.progress, fmt.Sprintf("unknown --progress format %q", o.progress), "valid formats: "+strings.Join(progressFormats, ", "))
			}
			value = parseVerifyArgs(args, probs)
		})
	if err != nil {
		return err
	}
	probs := inv.problems()
	relay := effectiveRelay(cmd.Flags(), eng.settings.Relay, probs)
	sourceProblems(eng.settings.Sources, declaredSources(inv.d.Procedures), relay.Set(), probs)
	if err := probs.Err(); err != nil {
		return err
	}

	plan, err := planVerify(inv, eng, value)
	if err != nil {
		return err
	}
	if len(plan.findings) == 0 {
		return &clierr.Error{Code: clierr.NotFound, Message: fmt.Sprintf("engagement %s has no current finding %s", eng.name, value.Text),
			Hint: "nyx recon findings -e " + eng.name + " --ungrouped gives each finding's note value", Input: map[string][]string{"value": {value.Text}}}
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}

	var res run.Result
	var warnings []string
	if jobs := plan.jobs(); len(jobs) > 0 {
		if res, warnings, err = verifyJobs(ctx, inv, eng, relay, plan, jobs, o.passive); err != nil {
			return err
		}
	}
	return reportVerify(inv, eng, value, plan, res, warnings)
}

// planVerify reads the current findings with the value, acknowledged or not, and the jobs behind
// each: the jobs of the procedures whose observations make up its evidence.
func planVerify(inv *invocation, eng resolvedEngagement, value notes.Value) (verifyPlan, error) {
	db, err := engagement.OpenReadOnly(eng.dir)
	if err != nil {
		return verifyPlan{}, err
	}
	defer db.Close() // nothing to save: it cannot write
	procedures := procedureNames(inv.d.Procedures)
	var plan verifyPlan
	err = db.View(func(r store.Reader) error {
		plan = verifyPlan{}
		m, err := query.Build(r, inv.modelOptions(eng.dir, eng.settings))
		if err != nil {
			return err
		}
		rec, err := r.RunInfo()
		if err != nil {
			return err
		}
		plan.recorded = rec.Settings
		evidence, err := r.Evidence(kinds.Finding.Name())
		if err != nil {
			return err
		}
		for _, f := range findingsValued(m, value) {
			p := plannedFinding{Finding: f}
			refs, ok := evidence[f.Record()]
			if !ok {
				p.why = "nyx recorded no evidence for it, as the version of nyx that found it kept none; nyx recon -e " +
					eng.name + " performs its procedures again"
				plan.findings = append(plan.findings, p)
				continue
			}
			observers, err := r.ObserversOf(refs)
			if err != nil {
				return err
			}
			for _, j := range observers {
				if slices.Contains(procedures, j.Procedure) { // not an analysis
					p.jobs = append(p.jobs, j)
				}
			}
			if len(p.jobs) == 0 {
				p.why = "no job of a procedure observed its evidence"
			}
			plan.findings = append(plan.findings, p)
		}
		return nil
	})
	return plan, err
}

// findingsValued are the model's current findings whose note value is value, acknowledged or not,
// in the order nyx recon findings lists them.
func findingsValued(m *query.Model, value notes.Value) []query.Finding {
	want, ok := value.Key()
	if !ok {
		return nil
	}
	list := m.Findings(query.FindingsOptions{IncludeAcknowledged: true})
	var out []query.Finding
	for _, group := range [][]query.Finding{list.Findings, list.StorageUnattributed} {
		for _, f := range group {
			if f.NoteValue == nil {
				continue
			}
			if k, ok := (notes.Value{Kind: notes.Finding, Text: f.NoteValue.Value}).Key(); ok && k == want {
				out = append(out, f)
			}
		}
	}
	return out
}

// verifyJobs performs the jobs again in a verify run of the engagement, under the ports and skip
// list the last run recorded, and returns the run's result and warnings. It takes the
// engagement's lock, as a run does.
func verifyJobs(ctx context.Context, inv *invocation, eng resolvedEngagement, relay config.Relay, plan verifyPlan, jobs []store.Observer, passive bool) (run.Result, []string, error) {
	d := inv.d
	settings, red := eng.settings, eng.red
	if plan.recorded != nil {
		settings.Ports, settings.Skip = plan.recorded.Ports, plan.recorded.Skip
	}
	inv.setInterruptHint(interruptedVerify)
	borrowed := borrowGHToken(ctx, inv, &settings, relay.Set(), verifyProcedures(d.Procedures, jobs))
	if ctx.Err() != nil {
		return run.Result{}, nil, context.Cause(ctx)
	}
	if len(settings.KeysFromGH) > 0 {
		red = keyRedactor(settings.KeyValues())
		inv.fw.setRedactor(red)
	}
	e, err := engagement.Open(filepath.Join(settings.OutputDir, eng.name), engagement.Options{Clock: d.Clock, Redactor: red})
	if err != nil {
		return run.Result{}, nil, openError(err, eng.name)
	}
	engOpen := true
	defer func() {
		if engOpen {
			e.Close() // preserve the run's terminating error
		}
	}()

	em, warnings := newEmitter(inv, red)
	threat := inv.loadThreat(em, warnings, func(string) bool { return true })
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	eopts := d.Egress.WithSettings(settings, red)
	eopts.RequestIDHeader = settings.HTTP.RequestIDHeader
	if eopts.Now == nil {
		eopts.Now = d.Clock
	}
	ns := openNetwork(eopts, config.Network{Relay: relay, DNS: settings.DNS, Sources: settings.Sources},
		func(err error) { cancel(err) })
	defer ns.Close()
	runner := run.New(run.Config{
		Engagement: e, Settings: settings, Procedures: d.Procedures, Egress: ns.Egress(), Emitter: em,
		Files: d.Files, Clock: d.Clock, Passive: passive, Verify: jobs, NoFsync: d.NoFsync,
		Abusive: threat.Abusive, Drop: &threat.Drop,
		StartNotes: borrowed.notes, StartWarnings: borrowed.warnings, Relay: relay.String(),
	})
	res, runErr := runner.Run(runCtx)
	stop := newReconStop(runErr, relay.String(), ns.Relay().Down())
	engOpen = false
	closeErr := e.Close()
	if err := reconFailure(ctx, inv, runErr, closeErr, stop); err != nil {
		return run.Result{}, nil, err
	}
	var list []string
	if warnings != nil {
		list = warnings.List()
	}
	return res, list, nil
}

// verifyProcedures are the procedures of the registry that have a job among jobs, in registry
// order.
func verifyProcedures(procedures []run.Procedure, jobs []store.Observer) []run.Procedure {
	return slices.DeleteFunc(slices.Clone(procedures), func(p run.Procedure) bool {
		return !slices.ContainsFunc(jobs, func(j store.Observer) bool { return j.Procedure == p.Name() })
	})
}

// verifyJob is one job verify performed again, or meant to, as the JSON output gives it.
type verifyJob struct {
	Procedure string `json:"procedure"`
	Key       string `json:"key"`
	// Outcome is rechecked, failed or not-run.
	Outcome string `json:"outcome"`
	// Reason says why it failed or was not run; null when it was rechecked.
	Reason *string `json:"reason"`
}

// verifiedFinding is one finding with the value, and what became of it.
type verifiedFinding struct {
	Status   string  `json:"status"`
	Severity string  `json:"severity"`
	Category string  `json:"category"`
	Type     string  `json:"type"`
	File     string  `json:"file"`
	Detail   string  `json:"detail"`
	Reason   *string `json:"reason"`
	// Jobs are the jobs behind the finding before verify, and what became of each; empty for a
	// new finding.
	Jobs []verifyJob `json:"jobs"`
}

// verifyData is the data of verify.
type verifyData struct {
	Value    string            `json:"value"`
	Findings []verifiedFinding `json:"findings"`
}

// verifyMeta is the meta of verify: that of a query, read after the run, and the run's warnings.
type verifyMeta struct {
	queryMeta
	Warnings []string `json:"warnings"`
}

// reportVerify reads the findings with the value again and reports what became of each: those
// the plan found, then any new ones. It returns PARTIAL when a finding could not be rechecked.
func reportVerify(inv *invocation, eng resolvedEngagement, value notes.Value, plan verifyPlan, res run.Result, warnings []string) error {
	db, err := engagement.OpenReadOnly(eng.dir)
	if err != nil {
		return err
	}
	defer db.Close() // nothing to save: it cannot write
	var meta queryMeta
	var after []query.Finding
	err = db.View(func(r store.Reader) error {
		m, err := query.Build(r, inv.modelOptions(eng.dir, eng.settings))
		if err != nil {
			return err
		}
		after = findingsValued(m, value)
		meta = queryMeta{Engagement: eng.name, Run: m.Run, Files: m.Output, RecordedThrough: textOrNil(m.RecordedThrough), Settings: m.Settings}
		return nil
	})
	if err != nil {
		return err
	}
	data := verifyData{Value: value.Text, Findings: verifiedFindings(plan, res.Verified, after)}
	meta.Count, meta.Errors = len(data.Findings), []errorLine{}
	env := notesEnvelope[verifyData, verifyMeta]{data, verifyMeta{meta, append([]string{}, warnings...)}}
	if err := inv.writeAnswer(eng.red, env, func() string { return verifyText(meta, data) }); err != nil {
		return err
	}
	return verifyPartial(inv, data)
}

// verifiedFindings says what became of each planned finding, given the outcome of each job and
// the current findings with the value after the run, then lists those that are new.
func verifiedFindings(plan verifyPlan, outcomes []run.VerifiedJob, after []query.Finding) []verifiedFinding {
	outcome := map[store.Observer]run.VerifiedJob{}
	for _, j := range outcomes {
		outcome[store.Observer{Procedure: j.Procedure, JobKey: j.Key}] = j
	}
	now := map[string]query.Finding{}
	for _, f := range after {
		now[findingID(f)] = f
	}
	out := []verifiedFinding{}
	for _, p := range plan.findings {
		jobs := []verifyJob{}
		rechecked := p.why == ""
		for _, j := range p.jobs {
			vj := verifyJob{Procedure: j.Procedure, Key: j.JobKey, Outcome: run.VerifyNotRun, Reason: textOrNil("the run did not reach it")}
			if o, ok := outcome[j]; ok {
				vj.Outcome, vj.Reason = o.Outcome, textOrNil(o.Reason)
			}
			rechecked = rechecked && vj.Outcome == run.VerifyRechecked
			jobs = append(jobs, vj)
		}
		id := findingID(p.Finding)
		f, current := now[id]
		delete(now, id)
		v := newVerifiedFinding(p.Finding)
		if current {
			v = newVerifiedFinding(f) // as it reads now
		}
		v.Jobs = jobs
		switch {
		case !current:
			v.Status = verifyGone
		case rechecked:
			v.Status = verifyHolds
		default:
			v.Status = verifyNotRechecked
			v.Reason = textOrNil(cmp.Or(p.why, notRecheckedWhy(jobs)))
		}
		out = append(out, v)
	}
	for _, f := range after {
		if _, isNew := now[findingID(f)]; isNew {
			v := newVerifiedFinding(f)
			v.Status = verifyNew
			out = append(out, v)
		}
	}
	return out
}

// findingID tells a finding apart from the others with its value: its record's key, or for a
// finding no current record is, its file and type.
func findingID(f query.Finding) string {
	if r := f.Record(); r != "" {
		return r
	}
	return f.File + "\x00" + f.Type
}

func newVerifiedFinding(f query.Finding) verifiedFinding {
	return verifiedFinding{Severity: f.Severity, Category: f.Category, Type: f.Type, File: f.File, Detail: f.Detail, Jobs: []verifyJob{}}
}

// notRecheckedWhy says how many of a finding's jobs were not performed again, and why the first
// was not.
func notRecheckedWhy(jobs []verifyJob) string {
	var missed []verifyJob
	for _, j := range jobs {
		if j.Outcome != run.VerifyRechecked {
			missed = append(missed, j)
		}
	}
	if len(missed) == 0 {
		return ""
	}
	first := missed[0]
	which := fmt.Sprintf("%d of its %d jobs were", len(missed), len(jobs))
	switch {
	case len(jobs) == 1:
		which = "its only job was"
	case len(missed) == 1:
		which = fmt.Sprintf("1 of its %d jobs was", len(jobs))
	}
	why := fmt.Sprintf("%s not performed again, so its earlier evidence stands; %s %s: %s", which, first.Procedure, first.Key, first.Outcome)
	if first.Reason != nil {
		why += ", " + *first.Reason
	}
	return why
}

// verifyPartial is PARTIAL when a finding could not be rechecked, and nil otherwise.
func verifyPartial(inv *invocation, data verifyData) error {
	n := 0
	var first string
	for _, f := range data.Findings {
		if f.Status == verifyNotRechecked {
			if n == 0 && f.Reason != nil {
				first = *f.Reason
			}
			n++
		}
	}
	if n == 0 {
		return nil
	}
	msg := fmt.Sprintf("%d of %d %s could not be rechecked", n, len(data.Findings), plural(len(data.Findings), "finding", "findings"))
	if first != "" {
		msg += ": " + first
	}
	return &clierr.Error{Code: clierr.Partial, Message: msg, Hint: invocationHint(inv.args), Transient: true}
}

// verifyStatusText is how a status reads in text.
var verifyStatusText = map[string]string{
	verifyHolds:        "holds",
	verifyGone:         "gone",
	verifyNotRechecked: "not rechecked",
	verifyNew:          "new",
}

// verifyText is the text answer of verify: the header of a query, then each finding with its
// status, then the jobs performed again and what became of each.
func verifyText(meta queryMeta, data verifyData) string {
	var d textDoc
	meta.writeText(&d)
	counts := map[string]int{}
	for _, f := range data.Findings {
		counts[f.Status]++
	}
	var parts []string
	for _, s := range []string{verifyHolds, verifyGone, verifyNotRechecked, verifyNew} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], verifyStatusText[s]))
		}
	}
	d.line("Verified finding %s: %s.", sanitize.Squash(data.Value), strings.Join(parts, ", "))
	d.blank()
	d.line("Findings (%d)", len(data.Findings))
	var jobs []verifyJob
	for _, f := range data.Findings {
		line := fmt.Sprintf("  %-13s %s", verifyStatusText[f.Status], strings.TrimSpace(fmt.Sprintf("%s %s %s", f.Severity, f.Category, f.Type)))
		if f.Detail != "" {
			line += ": " + sanitize.Squash(f.Detail)
		}
		d.line("%s [%s]", line, f.File)
		if f.Reason != nil {
			d.line("                why: %s", sanitize.Squash(*f.Reason))
		}
		for _, j := range f.Jobs {
			if !slices.ContainsFunc(jobs, func(k verifyJob) bool { return k.Procedure == j.Procedure && k.Key == j.Key }) {
				jobs = append(jobs, j)
			}
		}
	}
	d.blank()
	if len(jobs) == 0 {
		d.line("No job was performed again.")
		return d.String()
	}
	d.line("Jobs (%d)", len(jobs))
	for _, j := range jobs {
		line := fmt.Sprintf("  %-9s %s %s", j.Outcome, j.Procedure, sanitize.Squash(j.Key))
		if j.Reason != nil {
			line += ": " + sanitize.Squash(*j.Reason)
		}
		d.line("%s", line)
	}
	return d.String()
}

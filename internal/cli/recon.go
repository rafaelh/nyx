package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/console"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/ghauth"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/lookup/batch"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/recon/store"
)

type reconOptions struct {
	domainsFile, excludeFile, engagement, redo, configPath string
	orgs, asns, cidrs, exclude                             []string
	passive, allowLarge, resume, palette                   bool
	timeout, progress                                      string
}

// The formats --progress takes: log lines, or one JSON object per event.
const (
	progressText  = "text"
	progressJSONL = "jsonl"
)

// progressFormats are --progress's values, the default first.
var progressFormats = []string{progressText, progressJSONL}

// progressFlag registers --progress, the format of stderr's report of a run.
func progressFlag(f *pflag.FlagSet, p *string) {
	f.StringVar(p, "progress", progressText, "How stderr reports the run, as a `format`: text (log lines) or jsonl (one JSON object per event)")
}

// startProgress switches stderr to events under --progress jsonl. Call it first, so even a usage
// error is an event a consumer can read.
func startProgress(inv *invocation, progress string) {
	if strings.ToLower(progress) == progressJSONL {
		inv.startEvents()
	}
}

// progressProblem adds a problem to probs when progress is not a --progress format.
func progressProblem(probs *clierr.Problems, progress string) {
	if !slices.Contains(progressFormats, strings.ToLower(progress)) {
		probs.Add("progress", progress, fmt.Sprintf("unknown --progress format %q", progress), "valid formats: "+strings.Join(progressFormats, ", "))
	}
}

// configFlagUsage shares config-path guidance between recon and export.
const configFlagUsage = "Config file " + configDefaultText

// configDefaultText says where the config file is when --config isn't given.
const configDefaultText = "(default $XDG_CONFIG_HOME/nyx/config.yaml, else ~/.config/nyx/config.yaml)"

// interruptedRecon handles cleanup after a signal ends recon.
const interruptedRecon = "completed work is saved; run the same command again to continue"

// newReconCommand builds engagement discovery and its controls.
func newReconCommand(inv *invocation) *cobra.Command {
	o := &reconOptions{}
	cmd := &cobra.Command{
		Use:   "recon [domain...] [flags]",
		Short: "Passive-first reconnaissance of a target's domains, organisations and netblocks",
		Long: "recon records a target's hosts, IPs, web services, URLs and open ports, plus a severity-ranked\n" +
			"list of obvious exposures, using only third-party sources and the kind of contact any member of\n" +
			"the public could make. Results go to the console and to TXT/CSV files in an engagement directory.\n" +
			"Re-run with the same engagement (nyx recon -e <name>) to refresh its results, or add --resume to\n" +
			"do only new or unfinished work. A run cut short is continued by the next run.",
		Example: "  nyx recon example.com --json --timeout 30m\n" +
			"  nyx recon example.com --org 'Example Pty Ltd' --json --timeout 30m\n" +
			"  nyx recon -e example.com --resume --json --timeout 30m\n" +
			"  nyx recon -e example.com --redo crtsh --json --timeout 30m",
		Args: cobra.ArbitraryArgs,
		// The procedures --redo, --skip and --no-refresh take are in nyx help procedures.
		Annotations: map[string]string{annotationFooter: reconFooter},
		RunE: func(c *cobra.Command, positional []string) error {
			return inv.start(c, runRecon(c.Context(), inv, c, positional, o))
		},
	}
	f := cmd.Flags()
	f.SortFlags = false
	f.StringVarP(&o.domainsFile, "domains-file", "d", "", "File of root domains, one per line (# comments allowed)")
	f.StringArrayVar(&o.orgs, "org", nil, "Organisation name (repeatable)")
	f.StringArrayVar(&o.asns, "asn", nil, "ASN, AS123 or 123; its announced netblocks become in scope (repeatable)")
	f.StringArrayVar(&o.cidrs, "cidr", nil, "Netblock in CIDR notation (repeatable)")
	f.StringArrayVarP(&o.exclude, "exclude", "x", nil, "Excluded hostname, *.wildcard or CIDR (repeatable)")
	f.StringVar(&o.excludeFile, "exclude-file", "", "File of exclusions, one per line (# comments allowed)")
	f.StringVarP(&o.engagement, "engagement", "e", "", "Engagement name (default: derived from the first input)")
	f.BoolVar(&o.passive, "passive", false, "Use third-party sources only; never contact target-owned systems")
	f.BoolVar(&o.allowLarge, "allow-large-netblocks", false, "Proceed even if in-scope IPv4 netblocks exceed --netblock-limit")
	f.StringVar(&o.redo, "redo", "", "Re-perform every job of one procedure (see nyx help procedures)")
	f.BoolVar(&o.resume, "resume", false, "Do only new or unfinished work; keep earlier results instead of refreshing them")
	f.Var(timeoutFlag(&o.timeout), "timeout", "Stop by this deadline, e.g. 30m or 2h, and exit 7; run again to carry on (default: none)")
	progressFlag(f, &o.progress)
	f.BoolVar(&o.palette, "palette", false, "Print the colour palette sheet and exit")
	_ = f.MarkHidden("palette") // only fails for an unknown flag
	f.StringVar(&o.configPath, "config", "", configFlagUsage)
	socks5Flag(f)
	config.RegisterFlags(f)
	f.BoolP("help", "h", false, "Help for recon")
	return cmd
}

// reconFooter supplies text after recon's flags.
const reconFooter = `Configuration:
  Settings come from a YAML config file or flags; flags override the file. The default config
  file is $XDG_CONFIG_HOME/nyx/config.yaml (default ~/.config/nyx/config.yaml). No setting is
  read from the environment. API keys are never flags: set keys.<source> in the config file.
  The github procedure uses gh's sign-in when keys.github is empty.
`

// runRecon collects validation problems before creating state or making requests, then executes
// the engagement.
func runRecon(ctx context.Context, inv *invocation, cmd *cobra.Command, positional []string, o *reconOptions) error {
	started := time.Now() // the deadline counts from here; not d.Clock, which tests fix
	d := inv.d
	if o.palette {
		// Handle this early so config/scope errors cannot cause side effects for a
		// non-running invocation.
		report.Sheet(d.Stdout, inv.helpStream(), d.Clock().In(d.Location))
		return nil
	}
	inv.noteNoConfig(o.configPath)
	startProgress(inv, o.progress)
	probs := inv.problems()
	progressProblem(probs, o.progress)
	settings, red := inv.loadSettings(cmd.Flags(), o.configPath, probs)
	relay := effectiveRelay(cmd.Flags(), settings.Relay, probs)
	sourceProblems(settings.Sources, declaredSources(d.Procedures), relay.Set(), probs)
	timeout := optionalTimeout(probs, cmd, o.timeout, "--timeout 30m")

	parsed, perr := input.Parse(input.Raw{
		Domains: positional, DomainsFile: o.domainsFile, Orgs: o.orgs, ASNs: o.asns, CIDRs: o.cidrs,
		Exclude: o.exclude, ExcludeFile: o.excludeFile,
	})
	probs.Merge(perr)
	// A domains file with no entries gives no inputs either: otherwise -e with a new name would
	// create the engagement and only then fail for having no scope.
	noInputs := len(positional) == 0 && len(o.orgs)+len(o.asns)+len(o.cidrs) == 0 &&
		(o.domainsFile == "" || (perr == nil && parsed.Empty()))
	name := reconEngagementName(probs, o.engagement, parsed.First, noInputs, perr == nil)
	// Probe before Open creates anything: reject foreign directories and require scope
	// inputs to start a missing engagement.
	given := o.engagement
	if given == "" {
		given = parsed.First
	}
	absent, probeErr := probeEngagement(probs, settings.OutputDir, name, given)
	absent = absent && noInputs
	names := procedureNames(d.Procedures)
	if o.redo != "" && !slices.Contains(names, o.redo) {
		probs.Add("redo", o.redo, fmt.Sprintf("unknown procedure %q for --redo", o.redo), "valid procedures: "+strings.Join(names, ", "))
	}
	validateSkip(probs, settings.Skip, o.redo, names, requiredProcedures(d.Procedures))
	validateNoRefresh(probs, settings.NoRefresh, names)
	if err := probs.Err(); err != nil {
		return err
	}
	// Defer unreadable-directory errors until all usage problems have been collected.
	if probeErr != nil {
		return probeErr
	}
	if absent {
		return engagementNotFound(settings.OutputDir, name, o.engagement, true)
	}

	out, err := runEngagement(ctx, inv, engagementRun{
		settings: settings, red: red, relay: relay, name: name, given: given,
		// The interrupt hint is set before gh runs: an interrupt during its wait ends the run as
		// an interrupted recon does, with nothing yet written.
		interrupted: interruptedRecon, ghProcedures: d.Procedures,
		config: run.Config{Passive: o.passive, AllowLargeNetblocks: o.allowLarge, Redo: o.redo, Resume: o.resume},
		prepare: func(eng *engagement.Engagement, cfg *run.Config) error {
			var err error
			cfg.PriorInputs, err = prepareEngagement(eng, parsed, name, o)
			return err
		},
		timeout: timeout, started: started,
	})
	if err != nil {
		return err
	}
	return reportRecon(inv, o, out.red, out.res, out.warnings, out.stop)
}

// engagementRun is a run of an engagement as recon and verify start one.
type engagementRun struct {
	settings config.Settings
	red      *config.Redactor
	relay    config.Relay
	// name is the engagement's directory name, and given how the command named it, for an error
	// opening it.
	name, given string
	// interrupted is the hint after a signal ends the run.
	interrupted string
	// ghProcedures are the procedures that may use gh's sign-in.
	ghProcedures []run.Procedure
	// config holds the command's own fields of the run's configuration.
	config run.Config
	// prepare, when set, runs once the engagement is open and before anything is emitted. It may
	// fill in more of the run's configuration.
	prepare func(*engagement.Engagement, *run.Config) error
	// timeout, when positive, stops the run by a deadline counted from started.
	timeout time.Duration
	started time.Time
}

// engagementRunResult is what a run gave: its result, its warnings, why it stopped, and the
// redactor of its keys.
type engagementRunResult struct {
	res      run.Result
	warnings *console.Warnings
	stop     reconStop
	red      *config.Redactor
}

// runEngagement borrows gh's token when needed, opens the engagement, performs the run and
// closes the engagement. It returns the run's failure, as reconFailure resolves it, as an error.
func runEngagement(ctx context.Context, inv *invocation, r engagementRun) (engagementRunResult, error) {
	d := inv.d
	settings, red, relay := r.settings, r.red, r.relay
	inv.setInterruptHint(r.interrupted)
	borrowed := borrowGHToken(ctx, inv, &settings, relay.Set(), r.ghProcedures)
	if ctx.Err() != nil {
		return engagementRunResult{}, context.Cause(ctx)
	}
	if len(settings.KeysFromGH) > 0 {
		red = keyRedactor(settings.KeyValues())
		inv.fw.setRedactor(red)
	}

	eng, err := engagement.Open(filepath.Join(settings.OutputDir, r.name), engagement.Options{Clock: d.Clock, Redactor: red})
	if err != nil {
		return engagementRunResult{}, openError(err, r.given)
	}
	engOpen := true
	defer func() {
		if engOpen {
			eng.Close() // preserve the run's terminating error
		}
	}()
	cfg := r.config
	if r.prepare != nil {
		if err := r.prepare(eng, &cfg); err != nil {
			return engagementRunResult{}, err
		}
	}

	em, warnings := newEmitter(inv, red)
	threat := inv.loadThreat(em, warnings, func(string) bool { return true })
	// Use a cancellation timer rather than a context deadline, which would make rate-limit
	// waits fail early. Stop jobs before the deadline to reserve time for output. A relay that
	// proves unusable cancels the run with its error as the cause.
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	eopts := d.Egress.WithSettings(settings, red)
	eopts.RequestIDHeader = settings.HTTP.RequestIDHeader // recon and verify only: nyx cve and nyx ip send none
	if eopts.Now == nil {
		eopts.Now = d.Clock
	}
	ns := openNetwork(eopts, config.Network{Relay: relay, DNS: settings.DNS, Sources: settings.Sources},
		func(err error) { cancel(err) })
	defer ns.Close()
	cfg.Engagement, cfg.Settings, cfg.Procedures, cfg.Egress, cfg.Emitter = eng, settings, d.Procedures, ns.Egress(), em
	cfg.Files, cfg.Clock, cfg.NoFsync, cfg.Abusive, cfg.Drop = d.Files, d.Clock, d.NoFsync, threat.Abusive, &threat.Drop
	cfg.StartNotes, cfg.StartWarnings, cfg.Relay = borrowed.notes, borrowed.warnings, relay.String()
	runner := run.New(cfg)

	if r.timeout > 0 {
		timer := time.AfterFunc(r.timeout-reserve(r.timeout)-time.Since(r.started), func() { cancel(errDeadline) })
		defer timer.Stop()
	}
	res, runErr := runner.Run(runCtx)
	stop := newReconStop(runErr, relay.String(), ns.Relay().Down())

	// Choose the outcome after Close so state-save failures can be reported before
	// interpreting signals, run errors or partial results.
	engOpen = false
	closeErr := eng.Close()
	if err := reconFailure(ctx, inv, runErr, closeErr, stop); err != nil {
		return engagementRunResult{}, err
	}
	return engagementRunResult{res: res, warnings: warnings, stop: stop, red: red}, nil
}

// ghWaitLine tells the user nyx is waiting for gh, which can stall on a keyring prompt.
const ghWaitLine = "asking gh for its github.com token…"

// ghBorrow is the console lines a run starts with after asking gh.
type ghBorrow struct {
	notes    []string
	warnings []string
}

// borrowGHToken asks gh for its token once when one of procedures can use gh's sign-in, is not
// skipped and its key source has no key. It puts the token into settings.Keys, names those key
// sources in settings.KeysFromGH, and returns the lines the run starts with. The caller redacts
// the token and checks for an interrupt. While a relay is set it doesn't run gh, whose own
// traffic can't go through the relay, and warns instead.
func borrowGHToken(ctx context.Context, inv *invocation, settings *config.Settings, relaySet bool, procedures []run.Procedure) ghBorrow {
	var sources []string
	for _, p := range procedures {
		g, ok := p.(run.GHSignIn)
		if !ok || slices.Contains(settings.Skip, p.Name()) {
			continue
		}
		src := g.GHSignInKey()
		if settings.Keys[src].Blank() && !slices.Contains(sources, src) {
			sources = append(sources, src)
		}
	}
	if len(sources) == 0 {
		return ghBorrow{}
	}
	if relaySet {
		var b ghBorrow
		for _, src := range sources {
			b.warnings = append(b.warnings, src+": the gh sign-in isn't used because a SOCKS5 relay is set; set keys."+src+" to use a key")
		}
		return b
	}
	inv.writeGHWaitLine()
	res := inv.d.GHToken(ctx, inv.d.Env)
	if ctx.Err() != nil {
		return ghBorrow{}
	}
	var b ghBorrow
	if res.State != ghauth.SignedIn {
		for _, src := range sources {
			if res.State == ghauth.Failed {
				b.notes = append(b.notes, src+": gh did not hand over a token: "+res.Problem+"; run gh auth status to see why")
			}
			b.notes = append(b.notes, src+": set keys."+src+", or run gh auth login to use gh's sign-in")
		}
		return b
	}
	if settings.Keys == nil {
		settings.Keys = map[string]config.Secret{}
	}
	for _, src := range sources {
		settings.Keys[src] = res.Token
		settings.KeysFromGH = append(settings.KeysFromGH, src)
		b.notes = append(b.notes, src+": using the gh sign-in for github.com")
	}
	return b
}

// writeGHWaitLine writes the line that says nyx is asking gh, as a console line of the log
// layout or a note event. It is left out under --quiet, and under --json unless stderr has
// events. It holds no secret, and gh runs before the emitter exists, so it is written directly.
func (inv *invocation) writeGHWaitLine() {
	if ev := inv.eventStream(); ev != nil {
		ev.Emit(console.Event{Type: "note", Fields: map[string]any{"name": "gh", "text": ghWaitLine}})
		return
	}
	if inv.sh.json || inv.sh.quiet {
		return
	}
	d := inv.d
	_, _ = fmt.Fprintln(d.Stderr, console.Line(inv.st.err, d.Clock().In(d.Location), console.Info, ghWaitLine))
}

// reconEngagementName uses -e or the first parsed input. Missing both is a validation problem.
func reconEngagementName(probs *clierr.Problems, engagement, first string, noInputs, parsed bool) string {
	switch {
	case engagement != "":
		n, err := input.EngagementName(engagement)
		if err != nil {
			probs.Add("engagement", engagement, err.Error(), "")
			return ""
		}
		return n
	case noInputs:
		probs.Add("", "", "no inputs: give domains, --org, --asn or --cidr, or -e <engagement> to resume one", "")
	case parsed:
		n, err := input.EngagementName(first)
		if err != nil {
			probs.Add("engagement", first, err.Error()+"; name the engagement with -e", "")
		}
		return n
	}
	return ""
}

// prepareEngagement unions stored inputs and requires nonempty scope. It returns the stored inputs
// as they were before, or nil when the union added none.
func prepareEngagement(eng *engagement.Engagement, parsed input.Parsed, name string, o *reconOptions) ([]store.Input, error) {
	before, err := eng.Store().Inputs()
	if err != nil {
		return nil, err
	}
	if err := eng.MergeInputs(parsed); err != nil {
		return nil, err
	}
	after, err := eng.Store().Inputs()
	if err != nil {
		return nil, err
	}
	if engagement.ParseInputs(after).Empty() {
		return nil, &clierr.Error{Code: clierr.InvalidInput,
			Message: fmt.Sprintf("engagement %s has no scope; give domains, --org, --asn or --cidr", name),
			Hint:    "nyx recon --help", Input: map[string][]string{"engagement": {o.engagement}}}
	}
	if len(after) == len(before) {
		return nil, nil
	}
	return before, nil
}

// reconFailure resolves errors before summary output: fatal run errors/signals, state-save
// failure, then a signal during deadline cleanup. Netblock limits become usage errors. A relay
// that rejected the credentials is AUTH_FAILED with no summary, while one that is unusable stops
// the run like the deadline does, so the summary is written. Nil means the summary can be
// written.
func reconFailure(ctx context.Context, inv *invocation, runErr, closeErr error, stop reconStop) error {
	// The relay stopped the run only when the run ended cleanly or with the relay's error as its
	// cause: any other run error (a failed flush, a netblock limit found in wrap-up) still fails it.
	relayStopped := stop.relayDown != nil && (runErr == nil || errors.Is(runErr, stop.relayDown))
	stopped := stop.deadline || relayStopped
	switch {
	case runErr != nil && !stopped:
		if nl, ok := errors.AsType[*run.NetblockLimitError](runErr); ok {
			return &clierr.Error{Code: clierr.InvalidInput, Message: nl.Error(), Hint: invocationHint(inv.args, "--allow-large-netblocks")} // approves the netblocks without repeating a procedure
		}
		return runErr
	case closeErr != nil:
		return closeErr
	case relayStopped && errors.Is(stop.relayDown, egress.ErrRelayAuth):
		if e, ok := batch.RelayFailure(stop.relayDown); ok {
			return e
		}
		return stop.relayDown // never a nil *clierr.Error, which would read as a non-nil error
	case stopped && ctx.Err() != nil:
		return context.Cause(ctx) // interruption during deadline cleanup must leave stdout empty
	}
	return nil
}

// reportRecon writes the summary as text or a JSON envelope, then returns any
// deadline, relay or job-failure partial error.
func reportRecon(inv *invocation, o *reconOptions, red *config.Redactor, res run.Result, warnings *console.Warnings, stop reconStop) error {
	d := inv.d
	env := report.Envelope{Data: res.Summary, Meta: report.Meta{Count: 1, DeadlineExceeded: stop.deadline,
		JobsCompleted: res.Completed, JobsCancelled: sumCounts(res.Cancelled), Relay: textOrNil(stop.relay)}}
	if warnings != nil {
		env.Meta.Warnings = warnings.List()
	}
	env = env.Map(func(s string) string { return cleanText(s, red) })
	if inv.sh.json {
		if err := report.WriteEnvelope(d.Stdout, env); err != nil {
			return err
		}
	} else {
		report.WriteSummary(d.Stdout, inv.st.out, env)
	}
	if e := partialError(inv.args, o.timeout, stop, res); e != nil {
		return e
	}
	return nil
}

// validateSkip collects unknown procedures, redo conflicts and procedures required for contact
// decisions (see requiredProcedures).
func validateSkip(probs *clierr.Problems, skip []string, redo string, names, required []string) {
	for _, n := range skip {
		if msg, hint := skipProblem(n, redo, names, required); msg != "" {
			probs.Add("skip", n, msg, hint)
		}
	}
}

// validateNoRefresh collects the unknown procedures of no_refresh.
func validateNoRefresh(probs *clierr.Problems, noRefresh, names []string) {
	for _, n := range noRefresh {
		if msg := noRefreshProblem(n, names); msg != "" {
			probs.Add("no-refresh", n, msg, "valid procedures: "+strings.Join(names, ", "))
		}
	}
}

// noRefreshProblem is why n can't be in no_refresh, or "". A name of the default is accepted
// without its procedure, which only a test's registry lacks.
func noRefreshProblem(n string, names []string) string {
	if !slices.Contains(names, n) && !slices.Contains(config.DefaultNoRefresh, n) {
		return fmt.Sprintf("unknown procedure %q for --no-refresh or the no_refresh setting", n)
	}
	return ""
}

// skipProblem returns a reason and hint for an unknown, redone or required procedure, otherwise
// empty strings.
func skipProblem(n, redo string, names, required []string) (msg, hint string) {
	switch {
	case !slices.Contains(names, n):
		return fmt.Sprintf("unknown procedure %q for --skip or the skip setting", n), "valid procedures: " + strings.Join(names, ", ")
	case n == redo:
		return fmt.Sprintf("procedure %q is named in both --redo and --skip", n), skippableHint(names, required)
	case slices.Contains(required, n):
		return fmt.Sprintf("procedure %q cannot be skipped: other procedures' safety depends on it", n), skippableHint(names, required)
	}
	return "", ""
}

// skippableHint lists the procedures that can be skipped.
func skippableHint(names, required []string) string {
	return "procedures that can be skipped: " + strings.Join(skippableNames(names, required), ", ")
}

// skippableNames are names without the required ones, in their given order.
func skippableNames(names, required []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(s string) bool { return slices.Contains(required, s) })
}

package cli

import (
	"bufio"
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
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/ghauth"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/lookup/batch"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/report"
	"github.com/rafaelh/nyx/internal/recon/run"
)

type reconOptions struct {
	domainsFile, excludeFile, engagement, redo, configPath string
	orgs, asns, cidrs, exclude                             []string
	passive, authorised, allowLarge, palette               bool
	timeout                                                string
}

// configFlagUsage shares config-path guidance between recon and export.
const configFlagUsage = "Config file " + configDefaultText

// configDefaultText says where the config file is when --config isn't given.
const configDefaultText = "(default $XDG_CONFIG_HOME/nyx/config.yaml, else ~/.config/nyx/config.yaml)"

// reconEveryday limits root help to common flags; command help includes tuning settings.
var reconEveryday = []string{"domains-file", "org", "asn", "cidr", "exclude", "exclude-file", "engagement",
	"passive", "authorised", "redo", "skip", "allow-large-netblocks", "timeout", "config", "output-dir"}

// interruptedRecon handles cleanup after a signal ends recon.
const interruptedRecon = "completed work is saved; run the same command again to continue"

// newReconCommand builds engagement discovery and its controls.
func newReconCommand(inv *invocation) *cobra.Command {
	o := &reconOptions{}
	names := procedureNames(inv.d.Procedures)
	cmd := &cobra.Command{
		Use:   "recon [domain...] [flags]",
		Short: "Passive-first reconnaissance of a target's domains, organisations and netblocks",
		Long: "recon records a target's hosts, IPs, web services, URLs and open ports, plus a severity-ranked\n" +
			"list of obvious exposures, using only third-party sources and the kind of contact any member of\n" +
			"the public could make. Results go to the console and to TXT/CSV files in an engagement directory.\n" +
			"Re-run with the same engagement (nyx recon -e <name>) to resume.",
		Example: "  nyx recon example.com --json --timeout 30m\n" +
			"  nyx recon example.com --org 'Example Pty Ltd' --authorised --json --timeout 30m\n" +
			"  nyx recon -e example.com --redo crtsh --json --timeout 30m",
		Args: cobra.ArbitraryArgs,
		Annotations: map[string]string{
			annotationEveryday: strings.Join(reconEveryday, ","),
			annotationValues: "Procedures accepted by --redo and --skip: " + strings.Join(names, ", ") + "\n" +
				"Procedures --skip refuses: " + strings.Join(requiredProcedures(inv.d.Procedures), ", "),
			annotationNote:   "Tuning settings (rates, limits, ports, lists and the rest) are listed by nyx recon --help.",
			annotationFooter: reconFooter,
		},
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
	f.BoolVar(&o.authorised, "authorised", false, "Confirm you are authorised to test this scope, for this and later runs; asked on a terminal when omitted (alias --authorized)")
	f.BoolVar(&o.allowLarge, "allow-large-netblocks", false, "Proceed even if in-scope IPv4 netblocks exceed --netblock-limit")
	f.StringVar(&o.redo, "redo", "", "Re-perform every job of one procedure (see nyx help procedures)")
	f.Var(timeoutFlag(&o.timeout), "timeout", "Stop by this deadline, e.g. 30m or 2h, and exit 7; run again to carry on (default: none)")
	f.BoolVar(&o.palette, "palette", false, "Print the colour palette sheet and exit")
	_ = f.MarkHidden("palette") // only fails for an unknown flag
	f.StringVar(&o.configPath, "config", "", configFlagUsage)
	socks5Flag(f)
	config.RegisterFlags(f)
	f.BoolP("help", "h", false, "Help for recon")
	f.SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		if name == "authorized" {
			name = "authorised"
		}
		return pflag.NormalizedName(name)
	})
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
	probs := inv.problems()
	settings, red := inv.loadSettings(cmd.Flags(), o.configPath, probs)
	relay := effectiveRelay(cmd.Flags(), settings.Relay, probs)
	timeout := optionalTimeout(probs, cmd, o.timeout, "--timeout 30m")

	parsed, perr := input.Parse(input.Raw{
		Domains: positional, DomainsFile: o.domainsFile, Orgs: o.orgs, ASNs: o.asns, CIDRs: o.cidrs,
		Exclude: o.exclude, ExcludeFile: o.excludeFile,
	})
	probs.Merge(perr)
	noInputs := len(positional) == 0 && o.domainsFile == "" && len(o.orgs)+len(o.asns)+len(o.cidrs) == 0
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

	// The interrupt hint is set before gh runs: an interrupt during its wait ends the run as an
	// interrupted recon does, with nothing yet written.
	inv.setInterruptHint(interruptedRecon)
	borrowed := borrowGHToken(ctx, inv, &settings, relay.Set())
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if borrowed.signedIn() {
		red = keyRedactor(settings.KeyValues())
		inv.fw.setRedactor(red)
	}

	eng, err := engagement.Open(filepath.Join(settings.OutputDir, name), engagement.Options{Clock: d.Clock, Redactor: red})
	if err != nil {
		return openError(err, given)
	}
	engOpen := true
	defer func() {
		if engOpen {
			eng.Close() // preserve the run's terminating error
		}
	}()
	if err := prepareEngagement(eng, parsed, name, o); err != nil {
		return err
	}
	if err := askAuthorisation(ctx, inv, eng, name, o, settings.Skip); err != nil {
		return err
	}

	em, warnings := newEmitter(inv, red)
	threat := inv.loadThreat(em, warnings, func(string) bool { return true })
	// Use a cancellation timer rather than a context deadline, which would make rate-limit
	// waits fail early. Stop jobs before the deadline to reserve time for output. A relay that
	// proves unusable cancels the run with its error as the cause.
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	session := newRelay(relay, func(err error) { cancel(err) })
	defer session.Close()
	eopts := d.Egress.WithSettings(settings, red).WithDNS(settings.DNS)
	eopts.Relay = session
	if eopts.Now == nil {
		eopts.Now = d.Clock
	}
	eg := egress.New(eopts)
	defer eg.Close()
	runner := run.New(run.Config{
		Engagement: eng, Settings: settings, Procedures: d.Procedures, Egress: eg, Emitter: em,
		Files: d.Files, Clock: d.Clock,
		Passive: o.passive, AllowLargeNetblocks: o.allowLarge, Redo: o.redo, NoFsync: d.NoFsync, Abusive: threat.Abusive, Drop: &threat.Drop,
		KeyFrom: borrowed.keyFrom, StartNotes: borrowed.notes, StartWarnings: borrowed.warnings,
		Relay: relay.String(),
	})

	if timeout > 0 {
		timer := time.AfterFunc(timeout-reserve(timeout)-time.Since(started), func() { cancel(errDeadline) })
		defer timer.Stop()
	}
	res, runErr := runner.Run(runCtx)
	stop := reconStop{deadline: errors.Is(runErr, errDeadline), relay: relay.String(), relayDown: session.Down()}

	// Choose the outcome after Close so state-save failures can be reported before
	// interpreting signals, run errors or partial results.
	engOpen = false
	closeErr := eng.Close()
	if err := reconFailure(ctx, inv, runErr, closeErr, stop); err != nil {
		return err
	}
	return reportRecon(inv, o, red, res, warnings, stop)
}

// ghWaitLine tells the user nyx is waiting for gh, which can stall on a keyring prompt.
const ghWaitLine = "asking gh for its github.com token…"

// ghBorrow is what asking gh gave a run: the key sources it filled and the console lines about it.
type ghBorrow struct {
	keyFrom  map[string]string
	notes    []string
	warnings []string
}

// signedIn reports whether gh's token now sits in the settings.
func (b ghBorrow) signedIn() bool { return len(b.keyFrom) > 0 }

// borrowGHToken asks gh for its token once when a procedure that can use gh's sign-in is not
// skipped and its key source has no key. It puts the token into settings.Keys and returns the
// lines the run starts with. The caller redacts the token and checks for an interrupt. While a
// relay is set it doesn't run gh, whose own traffic can't go through the relay, and warns instead.
func borrowGHToken(ctx context.Context, inv *invocation, settings *config.Settings, relaySet bool) ghBorrow {
	var sources []string
	for _, p := range inv.d.Procedures {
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
	b.keyFrom = make(map[string]string, len(sources))
	for _, src := range sources {
		settings.Keys[src] = res.Token
		b.keyFrom[src] = run.KeyFromGH
		b.notes = append(b.notes, src+": using the gh sign-in for github.com")
	}
	return b
}

// writeGHWaitLine writes the line that says nyx is asking gh, as a console line of the log
// layout. It is left out under --json and --quiet. It holds no secret, and gh runs before the
// emitter exists, so it is written directly.
func (inv *invocation) writeGHWaitLine() {
	if inv.sh.json || inv.sh.quiet {
		return
	}
	d := inv.d
	_, _ = fmt.Fprintln(d.Stderr, report.Line(inv.st.err, d.Clock().In(d.Location), report.Info, ghWaitLine))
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

// prepareEngagement unions stored inputs, requires nonempty scope and persists explicit
// authorisation.
func prepareEngagement(eng *engagement.Engagement, parsed input.Parsed, name string, o *reconOptions) error {
	if err := eng.MergeInputs(parsed); err != nil {
		return err
	}
	stored, err := eng.Inputs()
	if err != nil {
		return err
	}
	if stored.Empty() {
		return &clierr.Error{Code: clierr.InvalidInput,
			Message: fmt.Sprintf("engagement %s has no scope; give domains, --org, --asn or --cidr", name),
			Hint:    "nyx recon --help", Input: map[string][]string{"engagement": {o.engagement}}}
	}
	if o.authorised {
		return eng.SetAck()
	}
	return nil
}

// authorisationPrompt asks on a terminal whether the run is authorised; %s is the engagement name.
const authorisationPrompt = "Are you authorised to test the scope of engagement %s? " +
	"Yes lets procedures contact target-owned systems, on this run and later ones. [y/N] "

// askAuthorisation asks whether the operator is authorised when a person is at a terminal, the
// engagement holds no acknowledgement, and a target procedure would otherwise be left out for the
// lack of one. A yes is recorded as --authorised is; anything else, or end of input, runs without
// it. It never asks under --json, --passive or --authorised, or when stdin or stderr is not a
// terminal, so scripts and pipelines never wait on it. An interrupt while it waits ends the run.
func askAuthorisation(ctx context.Context, inv *invocation, eng *engagement.Engagement, name string, o *reconOptions, skip []string) error {
	d := inv.d
	if o.authorised || o.passive || inv.sh.json || !d.StdinIsTTY() || !inv.st.err.Terminal || eng.Acked() ||
		!slices.ContainsFunc(d.Procedures, func(p run.Procedure) bool {
			return p.Contact() == run.Target && !slices.Contains(skip, p.Name())
		}) {
		return nil
	}
	_, _ = fmt.Fprintf(d.Stderr, authorisationPrompt, name)
	answer := make(chan string, 1)
	go func() { // left blocked on stdin if an interrupt ends the run first
		line, _ := bufio.NewReader(d.Stdin).ReadString('\n')
		answer <- line
	}()
	select {
	case <-ctx.Done():
		_, _ = fmt.Fprintln(d.Stderr)
		return context.Cause(ctx)
	case line := <-answer:
		if !strings.HasSuffix(line, "\n") {
			_, _ = fmt.Fprintln(d.Stderr) // end of input left the cursor on the prompt's line
		}
		if a := strings.ToLower(strings.TrimSpace(line)); a == "y" || a == "yes" {
			return eng.SetAck()
		}
		return nil
	}
}

// reconFailure resolves errors before summary output: fatal run errors/signals, state-save
// failure, then a signal during deadline cleanup. Netblock limits become usage errors. A relay
// that rejected the credentials is AUTH_FAILED with no summary, while one that is unusable stops
// the run like the deadline does, so the summary is written. Nil means the summary can be
// written.
func reconFailure(ctx context.Context, inv *invocation, runErr, closeErr error, stop reconStop) error {
	stopped := stop.deadline || stop.relayDown != nil
	switch {
	case runErr != nil && !stopped:
		if nl, ok := errors.AsType[*run.NetblockLimitError](runErr); ok {
			return &clierr.Error{Code: clierr.InvalidInput, Message: nl.Error(), Hint: invocationHint(inv.args, "--allow-large-netblocks")} // approves the netblocks without repeating a procedure
		}
		return runErr
	case closeErr != nil:
		return closeErr
	case stop.relayDown != nil && errors.Is(stop.relayDown, egress.ErrRelayAuth):
		e, _ := batch.RelayFailure(stop.relayDown)
		return e
	case stopped && ctx.Err() != nil:
		return context.Cause(ctx) // interruption during deadline cleanup must leave stdout empty
	}
	return nil
}

// reportRecon writes the summary as text or a JSON envelope, then returns any
// deadline, relay or job-failure partial error.
func reportRecon(inv *invocation, o *reconOptions, red *config.Redactor, res run.Result, warnings *report.Warnings, stop reconStop) error {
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

package cli

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// queryOptions holds the flags the engagement query commands share or add.
type queryOptions struct {
	engagement, configPath, minSeverity, asset string
	orgs                                       []string
	contactable                                bool
}

// newQueryCommands builds the read-only commands that answer questions about an engagement from
// its stored state: list, scope, asset and findings.
func newQueryCommands(inv *invocation) []*cobra.Command {
	return []*cobra.Command{
		newQueryCommand(inv, "list", "list [flags]", "List the engagements in the output directory", nil),
		newQueryCommand(inv, "scope", "scope -e <engagement> <item>... [flags]", "Say whether items are in scope and how they may be contacted",
			func(f *pflag.FlagSet, o *queryOptions) {
				f.StringArrayVar(&o.orgs, "org", nil, "Organisation name to check (repeatable)")
			}),
		newQueryCommand(inv, "asset", "asset -e <engagement> <item> [flags]", "Show what an engagement records about one hostname, address or URL", nil),
		newQueryCommand(inv, "findings", "findings -e <engagement> [flags]", "List an engagement's current findings",
			func(f *pflag.FlagSet, o *queryOptions) {
				f.StringVar(&o.minSeverity, "min-severity", "", "Only findings at or above this severity")
				f.StringVar(&o.asset, "asset", "", "Only the findings that the asset view shows for this asset")
				f.BoolVar(&o.contactable, "contactable", false, "Only findings on assets that may be contacted")
			}),
	}
}

// queryExamples gives each query command its example; the first line passes --json.
var queryExamples = map[string]string{
	"list":     "  nyx recon list --json",
	"scope":    "  nyx recon scope -e example.com www.example.com 203.0.113.7 --json",
	"asset":    "  nyx recon asset -e example.com www.example.com --json",
	"findings": "  nyx recon findings -e example.com --min-severity medium --json",
}

// newQueryCommand builds one query command.
func newQueryCommand(inv *invocation, name, use, short string, extra func(*pflag.FlagSet, *queryOptions)) *cobra.Command {
	o := &queryOptions{}
	newQuery := engagementQueries[name] // nil for list, which takes no engagement
	cmd := &cobra.Command{
		Use:     use,
		Short:   short,
		Example: queryExamples[name],
		Args:    cobra.ArbitraryArgs,
		RunE: func(c *cobra.Command, args []string) error {
			if newQuery == nil {
				return inv.start(c, runList(c.Context(), inv, c, o, args))
			}
			return inv.start(c, runEngagementQuery(c.Context(), inv, c, o, args, newQuery(o)))
		},
	}
	f := cmd.Flags()
	f.SortFlags = false
	if newQuery != nil {
		f.StringVarP(&o.engagement, "engagement", "e", "", "Engagement name (required)")
	}
	if extra != nil {
		extra(f, o)
	}
	settings := pflag.NewFlagSet("settings", pflag.ContinueOnError)
	config.RegisterFlags(settings)
	f.AddFlag(settings.Lookup("output-dir"))
	f.StringVar(&o.configPath, "config", "", configFlagUsage)
	f.BoolP("help", "h", false, "Help for "+name)
	return cmd
}

// engagementQuery is what one query over a single engagement adds to the steps they share:
// reading its stored state through one view, rebuilding the model, cleaning and printing.
type engagementQuery interface {
	// parse checks what the command was given, other than -e, before the state is read, and
	// adds what is wrong to probs, which already holds every other problem.
	parse(args []string, probs *clierr.Problems)
	// answer builds the answer from the model. It runs again for each attempt of the view,
	// so it keeps nothing from an earlier one.
	answer(m *query.Model) queryAnswer
}

// engagementQueries makes the query for each command that takes an engagement.
var engagementQueries = map[string]func(*queryOptions) engagementQuery{
	"scope":    func(o *queryOptions) engagementQuery { return &scopeQuery{orgs: o.orgs} },
	"asset":    func(*queryOptions) engagementQuery { return &assetQuery{} },
	"findings": func(o *queryOptions) engagementQuery { return &findingsQuery{o: o} },
}

// queryAnswer is one query's result for the shared printer.
type queryAnswer struct {
	// data is the JSON data: a list or an object, never nil.
	data any
	// count is meta.count.
	count int
	// errs are the failures of single items, answered beside the others (meta.errors).
	errs []*clierr.Error
	// text writes the answer's body, after the lines every query starts with.
	text func(*textDoc)
	// final is the error returned once the answer is printed, such as PARTIAL; nil otherwise.
	final *clierr.Error
}

// queryMeta is the meta of every query over one engagement. Its keys are stable.
type queryMeta struct {
	Engagement      string        `json:"engagement"`
	Run             query.RunInfo `json:"run"`
	RecordedThrough *string       `json:"recorded_through"`
	Settings        string        `json:"settings"`
	Count           int           `json:"count"`
	Errors          []errorLine   `json:"errors"`
}

// queryEnvelope is the --json result of a query.
type queryEnvelope struct {
	Data any       `json:"data"`
	Meta queryMeta `json:"meta"`
}

// runEngagementQuery runs a query over one engagement as runExport reads one: it probes the
// directory, reports an unknown engagement as export does, opens the state read-only and builds
// the model in one view. It takes no lock, creates nothing and makes no network request.
func runEngagementQuery(ctx context.Context, inv *invocation, cmd *cobra.Command, o *queryOptions, args []string, q engagementQuery) error {
	probs := inv.problems()
	if o.engagement == "" {
		probs.Add("engagement", "", "missing -e: name the engagement to query", cmd.CommandPath()+" -e <engagement>")
	}
	settings, red := inv.loadSettings(cmd.Flags(), o.configPath, probs)
	var name string
	if o.engagement != "" {
		var err error
		if name, err = input.EngagementName(o.engagement); err != nil {
			probs.Add("engagement", o.engagement, err.Error(), "")
		}
	}
	absent, probeErr := probeEngagement(probs, settings.OutputDir, name, o.engagement)
	q.parse(args, probs) // last, so it sees every other problem
	if err := probs.Err(); err != nil {
		return err
	}
	if probeErr != nil {
		return probeErr
	}
	if absent {
		return engagementNotFound(settings.OutputDir, name, o.engagement, false)
	}
	dir := filepath.Join(settings.OutputDir, name)
	db, err := engagement.OpenReadOnly(dir)
	if err != nil {
		return err
	}
	defer db.Close() // nothing to save: it cannot write

	var meta queryMeta
	var ans queryAnswer
	err = db.View(func(r store.Reader) error {
		m, err := query.Build(r, inv.modelOptions(dir, settings))
		if err != nil {
			return err
		}
		ans = q.answer(m)
		meta = queryMeta{Engagement: name, Run: m.Run, RecordedThrough: textOrNil(m.RecordedThrough), Settings: m.Settings}
		return nil
	})
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return context.Cause(ctx) // a signal while reading: write nothing
	}
	return inv.printQuery(red, meta, ans)
}

// modelOptions are the model's options for the engagement in dir, answered from settings where it
// recorded none. A query never contacts anything, so the addresses a test's egress treats as
// public are the only part of the egress options it needs.
func (inv *invocation) modelOptions(dir string, settings config.Settings) query.Options {
	return query.Options{
		Procedures: inv.d.Procedures,
		Files:      inv.d.Files,
		Settings:   settings,
		Today:      inv.d.Clock().UTC().Format(time.DateOnly),
		Public:     func(a netip.Addr) bool { return egress.Public(a, inv.d.Egress.PublicRanges) },
		Dir:        dir,
	}
}

// printQuery writes an answer as the --json envelope or as text, every string cleaned and every
// key masked, then returns the answer's own error, if it has one.
func (inv *invocation) printQuery(red *config.Redactor, meta queryMeta, ans queryAnswer) error {
	meta.Count, meta.Errors = ans.count, make([]errorLine, len(ans.errs))
	for i, e := range ans.errs {
		meta.Errors[i] = newErrorLine(e, red)
	}
	err := inv.writeAnswer(red, queryEnvelope{Data: ans.data, Meta: meta}, func() string {
		doc := &textDoc{}
		meta.writeText(doc)
		ans.text(doc)
		return doc.String()
	})
	if err != nil {
		return err
	}
	if ans.final != nil {
		return ans.final
	}
	return nil
}

// writeAnswer writes env as one line of JSON under --json, otherwise the text text returns, every
// string cleaned and every key masked.
func (inv *invocation) writeAnswer(red *config.Redactor, env any, text func() string) error {
	var out []byte
	if inv.sh.json {
		var buf bytes.Buffer
		if err := lineEncoder(&buf).Encode(env); err != nil {
			return err
		}
		var err error
		if out, err = cleanJSON(buf.Bytes(), red); err != nil {
			return err
		}
	} else {
		out = []byte(cleanLines(text(), red))
	}
	if _, err := inv.d.Stdout.Write(out); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

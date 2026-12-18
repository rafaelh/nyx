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
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// queryOptions holds the flags the engagement query commands share or add.
type queryOptions struct {
	engagement, configPath, minSeverity, asset string
	since, format                              string
	orgs                                       []string
	categories, excludeCategories              []string
	types, excludeTypes                        []string
	contactable, ungrouped, includeAcked       bool
	// json is whether --json was given, which some formats cannot be written as.
	json bool
}

// newQueryCommands builds the read-only commands that answer questions about an engagement from
// its stored state: list, scope, asset, findings and changes.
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
				f.StringArrayVar(&o.categories, "category", nil, "Only findings in this category (repeatable); nyx help findings lists them")
				f.StringArrayVar(&o.excludeCategories, "exclude-category", nil, "Leave out findings in this category (repeatable)")
				f.StringArrayVar(&o.types, "type", nil, "Only findings of this type (repeatable), such as dmarc-missing")
				f.StringArrayVar(&o.excludeTypes, "exclude-type", nil, "Leave out findings of this type (repeatable)")
				f.BoolVar(&o.includeAcked, "include-acknowledged", false, "Also list the findings a note acknowledges, which are left out by default")
				f.BoolVar(&o.ungrouped, "ungrouped", false, "One line per finding, with its notes and each asset's class and contact; --json always lists every finding")
				f.StringVar(&o.format, "format", formatText, "How to write the findings, as a `format`: text, or record (a Markdown vulnerability record for each group, or each finding with --ungrouped)")
			}),
		newQueryCommand(inv, "changes", "changes -e <engagement> [--since <run|date>] [flags]", "List what is new, returned or gone across an engagement's runs",
			func(f *pflag.FlagSet, o *queryOptions) {
				f.StringVar(&o.since, "since", "", "Combine the runs after this run number, or those started on or after this date (YYYY-MM-DD, UTC); the default is the last run")
			}),
	}
}

// queryExamples gives each query command its example; the first line passes --json.
var queryExamples = map[string]string{
	"list":     "  nyx recon list --json",
	"scope":    "  nyx recon scope -e example.com www.example.com 203.0.113.7 --json",
	"asset":    "  nyx recon asset -e example.com www.example.com --json",
	"findings": "  nyx recon findings -e example.com --min-severity medium --json",
	"changes":  "  nyx recon changes -e example.com --since 2026-11-01 --json",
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
			o.json = inv.sh.json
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
	addEngagementSettingsFlags(f, &o.configPath, name)
	return cmd
}

// addEngagementSettingsFlags adds the flags that end every command reading an engagement:
// --output-dir, --config and -h, whose usage names the command.
func addEngagementSettingsFlags(f *pflag.FlagSet, configPath *string, name string) {
	settings := pflag.NewFlagSet("settings", pflag.ContinueOnError)
	config.RegisterFlags(settings)
	f.AddFlag(settings.Lookup("output-dir"))
	f.StringVar(configPath, "config", "", configFlagUsage)
	f.BoolP("help", "h", false, "Help for "+name)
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
	"changes":  func(o *queryOptions) engagementQuery { return &changesQuery{given: o.since} },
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
	// bare leaves the lines every query's text starts with out of the text, which is then a
	// document of its own, such as Markdown.
	bare bool
}

// queryMeta is the meta of every query over one engagement. Its keys are stable.
type queryMeta struct {
	Engagement      string           `json:"engagement"`
	Run             query.RunInfo    `json:"run"`
	Files           *query.FilesInfo `json:"files"`
	RecordedThrough *string          `json:"recorded_through"`
	Settings        string           `json:"settings"`
	Count           int              `json:"count"`
	Errors          []errorLine      `json:"errors"`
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
	eng, err := resolveEngagement(inv, cmd, o.engagement, o.configPath, "missing -e: name the engagement to query",
		func(probs *clierr.Problems) { q.parse(args, probs) })
	if err != nil {
		return err
	}
	db, err := engagement.OpenReadOnly(eng.dir)
	if err != nil {
		return err
	}
	defer db.Close() // nothing to save: it cannot write

	// The notes are read once, outside the view: notes.md is replaced by an atomic rename, so a
	// read sees the old file or the new one and takes no lock.
	_, readsNotes := q.(notesReader)
	var noteFile notes.File
	var noteErr error
	if readsNotes {
		noteFile, noteErr = notes.Read(eng.dir)
	}

	var meta queryMeta
	var ans queryAnswer
	err = db.View(func(r store.Reader) error {
		if sr, ok := q.(stateReader); ok {
			if err := sr.read(r); err != nil {
				return err
			}
		}
		opts := inv.modelOptions(eng.dir, eng.settings)
		opts.Notes = noteFile
		m, err := query.Build(r, opts)
		if err != nil {
			return err
		}
		if ar, ok := q.(answerReader); ok {
			if ans, err = ar.readAnswer(m, r); err != nil {
				return err
			}
		} else {
			ans = q.answer(m)
		}
		meta = queryMeta{Engagement: eng.name, Run: m.Run, Files: m.Output, RecordedThrough: textOrNil(m.RecordedThrough), Settings: m.Settings}
		return nil
	})
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return context.Cause(ctx) // a signal while reading: write nothing
	}
	if readsNotes {
		addNotesProblems(&ans, eng.name, noteFile, noteErr)
	}
	return inv.printQuery(eng.red, meta, ans)
}

// resolvedEngagement is the engagement a command reads, with the settings it was given.
type resolvedEngagement struct {
	settings  config.Settings
	red       *config.Redactor
	name, dir string
}

// resolveEngagement checks the -e a command that reads one engagement was given, loads the
// settings and probes the engagement's directory, then lets parse add the command's own problems,
// last, so that it sees every other one; missing is the problem when no -e was given. It reports
// the problems together, then a directory the probe could not read, then an unknown engagement.
func resolveEngagement(inv *invocation, cmd *cobra.Command, given, configPath, missing string, parse func(*clierr.Problems)) (resolvedEngagement, error) {
	probs := inv.problems()
	if given == "" {
		probs.Add("engagement", "", missing, cmd.CommandPath()+" -e <engagement>")
	}
	settings, red := inv.loadSettings(cmd.Flags(), configPath, probs)
	var name string
	if given != "" {
		var err error
		if name, err = input.EngagementName(given); err != nil {
			probs.Add("engagement", given, err.Error(), "")
		}
	}
	absent, probeErr := probeEngagement(probs, settings.OutputDir, name, given)
	parse(probs)
	if err := probs.Err(); err != nil {
		return resolvedEngagement{}, err
	}
	if probeErr != nil {
		return resolvedEngagement{}, probeErr
	}
	if absent {
		return resolvedEngagement{}, engagementNotFound(settings.OutputDir, name, given, false)
	}
	return resolvedEngagement{settings: settings, red: red, name: name, dir: filepath.Join(settings.OutputDir, name)}, nil
}

// stateReader is a query that reads more of the stored state than the model holds. read runs in
// each attempt of the view, before answer, and an error it returns ends the command unprinted.
type stateReader interface{ read(r store.Reader) error }

// answerReader is a query whose answer reads more of the stored state than the model holds, such
// as the requests behind a finding. readAnswer runs in place of answer, in the same attempt of the
// view, and an error it returns ends the command unprinted.
type answerReader interface {
	readAnswer(m *query.Model, r store.Reader) (queryAnswer, error)
}

// notesReader is a query that shows the notes of an engagement: its answer is the readable notes,
// and a problem in notes.md makes it partial. A query that is not one never reads notes.md.
type notesReader interface{ readsNotes() }

// addNotesProblems adds each problem in notes.md, the file as read with the error that read
// gave, to the answer's errors, as INVALID_INPUT naming its line; a notes.md that cannot be read
// at all is one entry. The answer ends PARTIAL unless it already ends in an error.
func addNotesProblems(ans *queryAnswer, engagement string, f notes.File, readErr error) {
	if readErr == nil && len(f.Problems) == 0 {
		return
	}
	hint := "nyx recon notes list -e " + engagement + " shows every problem"
	code := clierr.InvalidInput
	var msgs []string
	for _, p := range f.Problems {
		msgs = append(msgs, p.Error())
	}
	if len(msgs) == 0 {
		code, msgs = clierr.Unexpected, []string{readErr.Error()}
	}
	for _, msg := range msgs {
		ans.errs = append(ans.errs, &clierr.Error{Code: code, Message: msg, Hint: hint})
	}
	if ans.final != nil {
		return
	}
	ans.final = &clierr.Error{Code: clierr.Partial, Hint: hint,
		Message: fmt.Sprintf("the answer is complete except for notes.md, which has %s: %s", layout.Count(len(msgs), "problem", "problems"), msgs[0])}
	for _, msg := range msgs {
		ans.final.Targets = append(ans.final.Targets, clierr.Target{Input: "notes.md", Message: msg, Code: code})
	}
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
		if !ans.bare {
			meta.writeText(doc)
		}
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

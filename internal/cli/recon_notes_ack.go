package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// ackListed is how many findings the text of ack and unack names one by one; more are counted.
const ackListed = 10

// ackSelectHelp says how ack and unack choose the findings they change.
const ackSelectHelp = "Name one finding by the value nyx recon findings --ungrouped gives as its note value, \"<category> <asset>\",\n" +
	"quoted, with or without the word finding before it. Or choose the current findings with the filters\n" +
	"nyx recon findings takes: --category, --type, --asset, --min-severity and their --exclude- forms; at least\n" +
	"one that keeps findings is needed. A note is about a category and an asset, so it covers every finding of\n" +
	"that category on that asset."

// ackOptions holds the flags of ack and unack.
type ackOptions struct {
	queryOptions
	status, reason string
}

// newNotesAckCommand builds nyx recon notes ack, or nyx recon notes unack when unack is true.
func newNotesAckCommand(inv *invocation, unack bool) *cobra.Command {
	o := &ackOptions{}
	cmd := &cobra.Command{
		Use:   "ack -e <engagement> [<finding value>] [flags]",
		Short: "Acknowledge findings, so that nyx recon findings and nyx view leave them out",
		Long: "ack writes \"status: <status>\" as the first line of the note on each finding it chooses, creating the note\n" +
			"when there is none, and keeps the rest of the note's text. The status is accepted, in-progress or\n" +
			"false-positive. With --reason it adds the reason after the note's text, unless the note already says it.\n" +
			"nyx recon findings and nyx view leave out the findings whose note starts with a status line; nyx recon\n" +
			"findings --include-acknowledged and the a key of nyx view show them. Notes are kept in notes.md, so an\n" +
			"acknowledgement lasts through later runs. A status line written by hand, or in nyx view, works as well.\n\n" +
			ackSelectHelp,
		Example: "  nyx recon notes ack -e example.com --type origin-exposure --status in-progress --reason \"CDN lockdown under way\" --json\n" +
			"  nyx recon notes ack -e example.com \"ports 203.0.113.7:3389\" --status accepted",
		Args: cobra.ArbitraryArgs,
		RunE: func(c *cobra.Command, args []string) error {
			return inv.start(c, runNotesAck(c.Context(), inv, c, o, unack, args))
		},
	}
	if unack {
		cmd.Use = "unack -e <engagement> [<finding value>] [flags]"
		cmd.Short = "Remove the acknowledgement of findings, so that nyx recon findings and nyx view show them"
		cmd.Long = "unack removes the \"status:\" line from the note on each finding it chooses and keeps the rest of the\n" +
			"note's text. A note that held only the status line is deleted.\n\n" + ackSelectHelp
		cmd.Example = "  nyx recon notes unack -e example.com --type origin-exposure --json"
	}
	f := cmd.Flags()
	f.SortFlags = false
	f.StringVarP(&o.engagement, "engagement", "e", "", "Engagement name (required)")
	if !unack {
		f.StringVar(&o.status, "status", string(notes.Accepted), "The status: accepted, in-progress or false-positive")
		f.StringVar(&o.reason, "reason", "", "Text to add to each note, such as why or a ticket")
	}
	f.StringVar(&o.minSeverity, "min-severity", "", "Only findings at or above this severity")
	f.StringVar(&o.asset, "asset", "", "Only the findings that the asset view shows for this asset")
	f.StringArrayVar(&o.categories, "category", nil, "Only findings in this category (repeatable)")
	f.StringArrayVar(&o.excludeCategories, "exclude-category", nil, "Leave out findings in this category (repeatable)")
	f.StringArrayVar(&o.types, "type", nil, "Only findings of this type (repeatable), such as origin-exposure")
	f.StringArrayVar(&o.excludeTypes, "exclude-type", nil, "Leave out findings of this type (repeatable)")
	addEngagementSettingsFlags(f, &o.configPath, cmd.Name())
	return cmd
}

// ackStatuses are the statuses ack writes, as --status takes them.
func ackStatuses() []string {
	out := make([]string, len(notes.Statuses))
	for i, s := range notes.Statuses {
		out[i] = string(s)
	}
	return out
}

// ackTarget is what ack or unack was asked to change: one finding's value, or the findings the
// filters choose, and the text ack writes.
type ackTarget struct {
	value  notes.Value // the zero Value when the filters choose
	asset  *query.Item
	status notes.Status
	reason string
}

// parseAckArgs checks what ack or unack was given, adding each problem to probs.
func parseAckArgs(o *ackOptions, unack bool, args []string, probs *clierr.Problems) ackTarget {
	verb := "ack"
	if unack {
		verb = "unack"
	}
	hint := "nyx recon notes " + verb + " --help"
	var t ackTarget
	if !unack {
		s, ok := notes.ParseStatus(o.status)
		if !ok {
			probs.Add("status", o.status, fmt.Sprintf("%q is not a status", o.status), "the statuses are accepted, in-progress and false-positive")
		}
		t.status = s
		if o.reason != "" {
			reason, err := cleanNoteText(o.reason)
			if err != nil {
				probs.Add("reason", "", err.Error(), "give the reason as text, or leave --reason out")
			}
			t.reason = reason
		}
	}
	t.asset = parseFindingFilters(&o.queryOptions, hint, probs)
	filtered := len(o.categories) > 0 || len(o.types) > 0 || o.asset != "" || o.minSeverity != ""
	if len(args) == 2 && strings.EqualFold(args[0], notes.Finding.String()) {
		args = args[1:]
	}
	switch {
	case len(args) > 1:
		probs.Add("argument", args[1], "give one finding value, quoted", hint)
	case len(args) == 1 && filtered:
		probs.Add("argument", args[0], "give a finding value or filters, not both", hint)
	case len(args) == 1:
		v, err := notes.NewValue(notes.Finding, args[0])
		if err != nil {
			probs.Add("value", args[0], fmt.Sprintf("%q is not a valid finding: %v", args[0], err),
				"nyx recon findings -e <engagement> --ungrouped gives each finding's note value")
		}
		t.value = v
	case !filtered:
		probs.Add("argument", "", "choose the findings: give a finding value, or --category, --type, --asset or --min-severity", hint)
	}
	return t
}

// ackedFinding is one finding's value and what ack or unack did to its note.
type ackedFinding struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Action string `json:"action"`
}

// ackData is the data of ack and unack.
type ackData struct {
	// Status is the status ack wrote; nil for unack.
	Status   *string        `json:"status"`
	Findings []ackedFinding `json:"findings"`
	// NoValue counts the findings the filters chose that name no asset a note can be about.
	NoValue int `json:"without_note_value"`
}

// ackMeta is the meta of ack and unack.
type ackMeta struct {
	Engagement string `json:"engagement"`
	Count      int    `json:"count"`
}

// ackActions are what an edit did, as ack and unack say it.
var ackActions = map[notes.Outcome]string{
	notes.Created:   "created",
	notes.Replaced:  "updated",
	notes.Unchanged: "unchanged",
	notes.Deleted:   "deleted",
	notes.Absent:    "none",
}

// runNotesAck runs ack or unack: it chooses the findings, then changes the note on each in one
// write.
func runNotesAck(ctx context.Context, inv *invocation, cmd *cobra.Command, o *ackOptions, unack bool, args []string) error {
	var t ackTarget
	eng, err := resolveEngagement(inv, cmd, o.engagement, o.configPath, "missing -e: name the engagement whose findings to acknowledge",
		func(probs *clierr.Problems) { t = parseAckArgs(o, unack, args, probs) })
	if err != nil {
		return err
	}
	values := []notes.Value{t.value}
	noValue := 0
	if t.value.Kind == 0 {
		if values, noValue, err = chosenFindings(eng, inv, o, t.asset); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	text := func(cur string, _ bool) string {
		if unack {
			return notes.WithStatus(cur, "")
		}
		return notes.WithParagraph(notes.WithStatus(cur, t.status), t.reason)
	}
	edits := make([]notes.Edit, len(values))
	for i, v := range values {
		edits[i] = notes.Edit{Value: v, Text: text}
	}
	now := inv.d.Clock().In(inv.d.Location).Truncate(time.Second)
	outcomes, err := notes.EditAll(ctx, eng.dir, now, edits)
	if err != nil {
		return notesWriteError(ctx, err, noteTarget{}, eng.name)
	}
	data := ackData{Findings: make([]ackedFinding, len(values)), NoValue: noValue}
	if !unack {
		s := string(t.status)
		data.Status = &s
	}
	for i, v := range values {
		data.Findings[i] = ackedFinding{Kind: v.Kind.String(), Value: v.Text, Action: ackActions[outcomes[i]]}
	}
	return inv.writeAnswer(eng.red, notesEnvelope[ackData, ackMeta]{data, ackMeta{Engagement: eng.name, Count: len(values)}},
		func() string { return ackText(data, unack) })
}

// chosenFindings are the distinct note values of the current findings of the engagement that o's
// filters choose, acknowledged or not, in the order nyx recon findings lists them, and how many of
// those findings have none.
func chosenFindings(eng resolvedEngagement, inv *invocation, o *ackOptions, asset *query.Item) ([]notes.Value, int, error) {
	db, err := engagement.OpenReadOnly(eng.dir)
	if err != nil {
		return nil, 0, err
	}
	defer db.Close() // nothing to save: it cannot write
	var values []notes.Value
	noValue := 0
	err = db.View(func(r store.Reader) error {
		values, noValue = nil, 0
		m, err := query.Build(r, inv.modelOptions(eng.dir, eng.settings))
		if err != nil {
			return err
		}
		fo := findingsOptions(&o.queryOptions, asset)
		fo.IncludeAcknowledged = true
		list := m.Findings(fo)
		seen := map[notes.Key]bool{}
		for _, group := range [][]query.Finding{list.Findings, list.StorageUnattributed} {
			for _, f := range group {
				if f.NoteValue == nil {
					noValue++
					continue
				}
				v := notes.Value{Kind: notes.Finding, Text: f.NoteValue.Value}
				if k, ok := v.Key(); ok && !seen[k] {
					seen[k] = true
					values = append(values, v)
				}
			}
		}
		return nil
	})
	return values, noValue, err
}

// ackText is the text answer of ack or unack: what it did, by how many notes, and the findings by
// value when there are few.
func ackText(data ackData, unack bool) string {
	var d textDoc
	n := len(data.Findings)
	switch {
	case n == 0:
		d.line("No current finding matches, so nothing changed.")
	case unack:
		d.line("Removed the acknowledgement of %d %s.", n, plural(n, "finding value", "finding values"))
	default:
		d.line("Acknowledged %d %s as %s.", n, plural(n, "finding value", "finding values"), *data.Status)
	}
	counts := map[string]int{}
	for _, f := range data.Findings {
		counts[f.Action]++
	}
	var parts []string
	for _, a := range []string{"created", "updated", "deleted", "unchanged", "none"} {
		if counts[a] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[a], a))
		}
	}
	if len(parts) > 0 {
		d.line("Notes: %s.", strings.Join(parts, ", "))
	}
	if data.NoValue > 0 {
		d.line("%d matching %s no asset a note can be about, so %s left as %s.", data.NoValue,
			plural(data.NoValue, "finding names", "findings name"), plural(data.NoValue, "it was", "they were"),
			plural(data.NoValue, "it is", "they are"))
	}
	if n > 0 && n <= ackListed {
		d.blank()
		for _, f := range data.Findings {
			d.line("  %s %s (%s)", f.Kind, f.Value, f.Action)
		}
	}
	return d.String()
}

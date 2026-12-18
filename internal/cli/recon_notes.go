package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// notesDashAdvice is what the notes verbs add to an unknown flag.
const notesDashAdvice = "put -- before the text, or pipe it on stdin"

// maxNoteStdin is the most text a note write reads from stdin.
const maxNoteStdin = 1 << 20

// notesValueHelp says how a note's kind and value are given; the group and each verb show it.
const notesValueHelp = "The kind is one of hostname, IP, IP:port, URL, finding, technology, ASN or netblock, in any case.\n" +
	"The value is one argument, as nyx recon asset and nyx recon findings show it: a finding's is\n" +
	"\"<category> <asset>\", quoted, and a technology's is its name, or name:version."

// notesTextHelp says how the text of add and replace is given.
const notesTextHelp = "The text is one more argument, quoted, or stdin when there is none, up to 1 MiB. Text that starts\n" +
	"with - is read as flags: put -- before it, or pipe it on stdin."

// newNotesCommand builds nyx recon notes: the group of the verbs that list, add to, replace and
// delete the notes of an engagement.
func newNotesCommand(inv *invocation) *cobra.Command {
	group := &cobra.Command{
		Use:   "notes <verb> [flags]",
		Short: "List, add to, replace and delete the notes on an engagement's values",
		Long: "notes lists the notes kept in an engagement's notes.md, and adds to, replaces and deletes the note on one\n" +
			"value, as nyx view does. A note is about one hostname, address, IP:port, URL, finding, technology, ASN or\n" +
			"netblock. add puts new text after what the note already says, so it keeps the text of other people and\n" +
			"agents; replace and delete discard it. A note shows in nyx view, nyx recon asset and nyx recon findings.\n" +
			"ack and unack set and remove the status line that acknowledges findings, which hides them by default.\n" +
			"\n" + notesValueHelp,
		Example: "  nyx recon notes list -e example.com --json\n" +
			"  nyx recon notes add -e example.com ip 203.0.113.7 \"RDP is open to the internet\" --json",
		Args: cobra.ArbitraryArgs,
		// A group that cannot run would print its help and exit 0 on a verb it does not have.
		RunE: func(c *cobra.Command, args []string) error {
			if err := inv.problems().Err(); err != nil {
				return inv.start(c, err)
			}
			return inv.start(c, notesGroupError(args))
		},
	}
	group.Flags().BoolP("help", "h", false, "Help for notes")
	for _, v := range notesVerbs {
		group.AddCommand(newNotesVerb(inv, v))
	}
	group.AddCommand(newNotesAckCommand(inv, false), newNotesAckCommand(inv, true))
	return group
}

// notesGroupError is the error of nyx recon notes with no verb, or with one it does not have.
func notesGroupError(args []string) *clierr.Error {
	e := &clierr.Error{Code: clierr.InvalidInput, Hint: "nyx recon notes --help"}
	names := make([]string, 0, len(notesVerbs)+2)
	for _, v := range notesVerbs {
		names = append(names, v.name)
	}
	names = append(names, "ack", "unack")
	verbs := strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
	if len(args) == 0 {
		e.Message = "nyx recon notes needs a verb: " + verbs
		return e
	}
	e.Message = fmt.Sprintf("unknown verb %q: nyx recon notes takes %s", args[0], verbs)
	e.Input = map[string][]string{"verb": {args[0]}}
	return e
}

// notesOptions holds the flags the notes verbs share.
type notesOptions struct{ engagement, configPath string }

// notesVerb is one verb of nyx recon notes: how its help says it is called, what it does and its
// examples, and what it writes.
type notesVerb struct {
	name, use, short, long, example string
	op                              notes.Op // the change a verb that writes makes
	takesText                       bool     // the verb writes text, from an argument or stdin
}

// notesVerbs are the verbs of nyx recon notes, in the order the help lists them.
var notesVerbs = []notesVerb{
	{"list", "list -e <engagement> [<kind> <value>] [flags]", "List the notes of an engagement, or the note on one value",
		"list gives every note of the engagement with its kind, value, time of change and text, most recently changed\n" +
			"first, as nyx view's Notes tab does. With a kind and a value it gives the note on that value, if there\n" +
			"is one. An entry of a kind nyx does not know is listed as unknown, with no text. A value with no note gives\n" +
			"an empty list. When notes.md has a problem, the notes that can be read are listed, with each problem.\n\n" +
			notesValueHelp,
		"  nyx recon notes list -e example.com --json\n" +
			"  nyx recon notes list -e example.com ip 203.0.113.7 --json", 0, false},
	{"add", "add -e <engagement> <kind> <value> [text] [flags]", "Add text to the note on a value, creating the note if there is none",
		"add puts the text after the note's text, separated by a blank line, and leaves what the note already says as it\n" +
			"is. With no note it creates one. The value need not appear in the results. The text is stored as nyx view\n" +
			"stores it: line endings become line breaks, a tab becomes four spaces, and other control characters are dropped.\n\n" +
			notesValueHelp + "\n\n" + notesTextHelp,
		"  nyx recon notes add -e example.com ip 203.0.113.7 \"RDP is open to the internet\" --json\n" +
			"  nyx recon notes add -e example.com --json technology nginx:1.25 -- \"- end of life\"", notes.Append, true},
	{"replace", "replace -e <engagement> <kind> <value> [text] [flags]", "Replace the text of the note on a value, creating the note if there is none",
		"replace discards the note's text and keeps the new text in its place. With no note it creates one. Text the\n" +
			"note already has writes nothing. Use add to keep what others wrote.\n\n" +
			notesValueHelp + "\n\n" + notesTextHelp,
		"  nyx recon notes replace -e example.com ip 203.0.113.7 \"RDP is closed now\" --json", notes.Replace, true},
	{"delete", "delete -e <engagement> <kind> <value> [flags]", "Delete the note on a value",
		"delete removes the note on the value. A value with no note succeeds and says there was none; nothing is written.\n\n" +
			notesValueHelp,
		"  nyx recon notes delete -e example.com ip 203.0.113.7 --json", notes.Delete, false},
}

// newNotesVerb builds one verb of nyx recon notes.
func newNotesVerb(inv *invocation, v notesVerb) *cobra.Command {
	o := &notesOptions{}
	cmd := &cobra.Command{
		Use:     v.use,
		Short:   v.short,
		Long:    v.long,
		Example: v.example,
		Args:    cobra.ArbitraryArgs,
		RunE: func(c *cobra.Command, args []string) error {
			return inv.start(c, runNotes(c.Context(), inv, c, o, v, args))
		},
	}
	if v.takesText {
		cmd.Annotations = map[string]string{annotationParseAdvice: notesDashAdvice}
	}
	f := cmd.Flags()
	f.SortFlags = false
	f.StringVarP(&o.engagement, "engagement", "e", "", "Engagement name (required)")
	addEngagementSettingsFlags(f, &o.configPath, v.name)
	return cmd
}

// noteTarget is the value a notes verb is about and the text it writes.
type noteTarget struct {
	kind  notes.Kind
	value notes.Value // the zero Value for a list of every note
	// mustExist is set for a URL that nyx would not write as a new note, which only a note that
	// is already there can be written to; why says what is wrong with it.
	mustExist bool
	why       error
	// text is the cleaned text to write; stdin is set when there was none and it is to be read.
	text  string
	stdin bool
}

// runNotes runs one verb. It checks the arguments and the engagement as the queries do, together,
// before it reads stdin, the state of the notes file or anything else.
func runNotes(ctx context.Context, inv *invocation, cmd *cobra.Command, o *notesOptions, v notesVerb, args []string) error {
	var target noteTarget
	eng, err := resolveEngagement(inv, cmd, o.engagement, o.configPath, "missing -e: name the engagement whose notes to use",
		func(probs *clierr.Problems) { target = parseNoteArgs(inv, v, args, probs) })
	if err != nil {
		return err
	}
	if v.name == "list" {
		return runNotesList(ctx, inv, eng.red, eng.name, eng.dir, target)
	}
	if target.stdin {
		text, err := readNoteStdin(ctx, inv.d.Stdin)
		if err != nil {
			return err
		}
		if target.text, err = cleanNoteText(text); err != nil {
			return err
		}
	}
	return runNotesWrite(ctx, inv, eng.red, eng.name, eng.dir, v, target)
}

// parseNoteArgs checks the arguments of verb, adding each problem to probs: the kind and value, and
// the text, which add and replace take as one more argument, else from stdin.
func parseNoteArgs(inv *invocation, v notesVerb, args []string, probs *clierr.Problems) noteTarget {
	var t noteTarget
	if v.name == "list" {
		switch len(args) {
		case 0:
		case 2:
			parseNoteValue(&t, v, args[0], args[1], probs)
		default:
			probs.Add("argument", "", "give a kind and a value, or neither to list every note",
				"nyx recon notes list -e <engagement> [<kind> <value>]")
		}
		return t
	}
	usage, missing := "nyx recon notes "+v.name+" -e <engagement> <kind> <value>", "give the kind and the value of the note"
	if v.takesText {
		usage, missing = usage+" [text]", missing+", then its text"
	}
	if len(args) < 2 {
		probs.Add("argument", "", missing, usage)
		return t
	}
	parseNoteValue(&t, v, args[0], args[1], probs)
	texts := args[2:]
	if !v.takesText {
		if len(texts) > 0 {
			probs.Add("argument", texts[0], v.name+" takes no text", usage)
		}
		return t
	}
	verb := v.name
	switch {
	case len(texts) > 1:
		probs.Add("text", texts[1], "more than one text argument", "quote the text as one argument")
	case len(texts) == 1:
		var err error
		if t.text, err = cleanNoteText(texts[0]); err != nil {
			probs.Add("text", "", err.Error(), "give the text to "+verb)
		}
	case inv.d.StdinIsTTY():
		probs.Add("text", "", "no text to "+verb, "give the text as an argument or on stdin")
	default:
		t.stdin = true
	}
	return t
}

// parseNoteValue sets the kind and value of t from the words, or adds what is wrong with them to
// probs. A URL that nyx would not write, but whose text has a key, is kept as it is to find and
// to delete a note a person wrote, and to write to one that already exists.
func parseNoteValue(t *noteTarget, v notesVerb, kindWord, value string, probs *clierr.Problems) {
	kind, ok := notes.ParseKind(kindWord)
	if !ok {
		probs.Add("kind", kindWord, fmt.Sprintf("%q is not a kind of note", kindWord),
			"the kinds are hostname, IP, IP:port, URL, finding, technology, ASN and netblock")
		return
	}
	t.kind = kind
	val, err := notes.NewValue(kind, value)
	if err == nil {
		t.value = val
		return
	}
	if lenient, ok := existingURL(kind, value); ok {
		t.value = lenient
		t.mustExist = v.takesText
		t.why = fmt.Errorf("%q is not a valid %s: %w", value, kind, err)
		return
	}
	probs.Add("value", value, fmt.Sprintf("%q is not a valid %s: %v", value, kind, err), "nyx recon notes --help shows how each kind is written")
}

// existingURL is the URL value for text that nyx would not write as a new note, but that the
// viewer can key, as a note written by hand may be about.
func existingURL(kind notes.Kind, text string) (notes.Value, bool) {
	v := notes.Value{Kind: kind, Text: strings.TrimSpace(text)}
	if kind != notes.URL || strings.ContainsAny(text, "\r\n") || !utf8.ValidString(text) || sanitize.Text(text) != text {
		return notes.Value{}, false
	}
	_, ok := v.Key()
	return v, ok
}

// cleanNoteText checks that raw is valid UTF-8, cleans it as the viewer's editor cleans a paste,
// and refuses what is empty once cleaned.
func cleanNoteText(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", &clierr.Error{Code: clierr.InvalidInput, Message: "the text is not valid UTF-8",
			Hint: "give the text as UTF-8"}
	}
	text := sanitize.Paste(raw)
	if strings.TrimSpace(text) == "" {
		return "", &clierr.Error{Code: clierr.InvalidInput, Message: "the text is empty or only white space",
			Hint: "give the text as an argument or on stdin"}
	}
	return text, nil
}

// readNoteStdin reads the text of a note from r, at most maxNoteStdin bytes. It reads in a
// goroutine, so that a pipe left open does not hang the command when it is cancelled.
func readNoteStdin(ctx context.Context, r io.Reader) (string, error) {
	type read struct {
		data []byte
		err  error
	}
	done := make(chan read, 1)
	go func() {
		data, err := io.ReadAll(io.LimitReader(r, maxNoteStdin+1))
		done <- read{data, err}
	}()
	select {
	case got := <-done:
		switch {
		case got.err != nil:
			return "", fmt.Errorf("read stdin: %w", got.err)
		case len(got.data) > maxNoteStdin:
			return "", &clierr.Error{Code: clierr.InvalidInput, Message: "stdin holds more than 1 MiB of text",
				Hint: "give a shorter note"}
		}
		return string(got.data), nil
	case <-ctx.Done():
		return "", context.Cause(ctx) // a signal, which Execute reports
	}
}

// notesEnvelope is the --json result of a notes verb.
type notesEnvelope[D, M any] struct {
	Data D `json:"data"`
	Meta M `json:"meta"`
}

// notesListData is the data of notes list.
type notesListData struct {
	Notes []query.Note `json:"notes"`
}

// notesListMeta is the meta of notes list.
type notesListMeta struct {
	Engagement string      `json:"engagement"`
	Count      int         `json:"count"`
	Errors     []errorLine `json:"errors"`
}

// runNotesList lists the notes of the engagement in dir, or the note on one value. Problems in
// notes.md come with the notes that could be read, and end the call PARTIAL.
func runNotesList(ctx context.Context, inv *invocation, red *config.Redactor, name, dir string, t noteTarget) error {
	f, err := notes.Read(dir)
	if err != nil && len(f.Problems) == 0 {
		return err // notes.md cannot be read: there is nothing to list
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	var want notes.Key
	if t.value.Kind != 0 {
		want, _ = t.value.Key() // the value has a key: NewValue and existingURL checked it
	}
	data := notesListData{Notes: []query.Note{}}
	for _, l := range f.Ordered() {
		if t.value.Kind != 0 {
			if key, ok := l.Value.Key(); l.Unknown || !ok || key != want {
				continue
			}
		}
		data.Notes = append(data.Notes, query.NewListedNote(l))
	}
	meta := notesListMeta{Engagement: name, Count: len(data.Notes), Errors: make([]errorLine, len(f.Problems))}
	for i, p := range f.Problems {
		meta.Errors[i] = newErrorLine(&clierr.Error{Code: clierr.InvalidInput, Message: p.Error()}, red)
	}
	err = inv.writeAnswer(red, notesEnvelope[notesListData, notesListMeta]{data, meta}, func() string {
		var d textDoc
		d.line("Engagement: %s", name)
		for _, p := range f.Problems {
			d.line("Problem: %s", p.Error())
		}
		d.blank()
		switch {
		case len(data.Notes) > 0:
			for i, n := range data.Notes {
				if i > 0 {
					d.blank()
				}
				writeNoteText(&d, n)
			}
		case t.value.Kind != 0:
			d.line("No note on %s %s.", t.value.Kind, t.value.Text)
		default:
			d.line("No notes.")
		}
		return d.String()
	})
	if err != nil {
		return err
	}
	if len(f.Problems) > 0 {
		return &clierr.Error{Code: clierr.Partial, Hint: "nyx recon notes list shows every problem; fix notes.md by hand",
			Message: layout.Count(len(f.Problems), "problem", "problems") + " in notes.md; the notes that could be read are listed"}
	}
	return nil
}

// writeNoteText writes a note as "<kind> <value> (changed <time>)" and its text, indented.
func writeNoteText(d *textDoc, n query.Note) {
	changed := "no time of change"
	if n.Changed != nil {
		changed = "changed " + *n.Changed
	}
	d.line("%s %s (%s)", n.Kind, n.Value, changed)
	writeNoteBody(d, "  ", n.Text)
}

// notesWriteData is the data of a notes write.
type notesWriteData struct {
	Action string      `json:"action"`
	Kind   string      `json:"kind"`
	Value  string      `json:"value"`
	Note   *query.Note `json:"note"`
}

// notesWriteMeta is the meta of a notes write.
type notesWriteMeta struct {
	Engagement string `json:"engagement"`
}

// noteActions are what a write did, as the JSON data says it and as the text sentence says it,
// with the sentence's verb phrase after "the note on <kind> <value>".
var noteActions = map[notes.Outcome]struct{ action, sentence string }{
	notes.Created:   {"created", "Created the note on %s."},
	notes.Appended:  {"appended", "Added to the note on %s."},
	notes.Replaced:  {"replaced", "Replaced the text of the note on %s."},
	notes.Unchanged: {"unchanged", "The note on %s already has that text, so nothing changed."},
	notes.Deleted:   {"deleted", "Deleted the note on %s."},
	notes.Absent:    {"none", "There was no note on %s, so nothing was deleted."},
}

// runNotesWrite makes the change a verb asks for to the notes in dir, and says what it did.
func runNotesWrite(ctx context.Context, inv *invocation, red *config.Redactor, name, dir string, v notesVerb, t noteTarget) error {
	req := notes.UpdateRequest{
		Dir: dir, Value: t.value, Op: v.op, Text: t.text,
		Now:       inv.d.Clock().In(inv.d.Location).Truncate(time.Second),
		MustExist: t.mustExist,
	}
	entry, outcome, err := notes.Update(ctx, req)
	if err != nil {
		return notesWriteError(ctx, err, t, name)
	}
	// The write is done: say so even after a signal, so that a caller does not retry an add and
	// write its text twice.
	act := noteActions[outcome]
	data := notesWriteData{Action: act.action, Kind: entry.Value.Kind.String(), Value: entry.Value.Text}
	if outcome != notes.Deleted && outcome != notes.Absent {
		n := query.NewNote(entry)
		data.Note = &n
	}
	return inv.writeAnswer(red, notesEnvelope[notesWriteData, notesWriteMeta]{data, notesWriteMeta{Engagement: name}}, func() string {
		var d textDoc
		d.line(act.sentence, data.Kind+" "+data.Value)
		if data.Note != nil {
			d.blank()
			writeNoteText(&d, *data.Note)
		}
		return d.String()
	})
}

// notesWriteError maps a failed write to the error the command returns.
func notesWriteError(ctx context.Context, err error, t noteTarget, name string) error {
	var problem notes.Problem
	switch {
	case ctx.Err() != nil:
		return context.Cause(ctx)
	case errors.Is(err, notes.ErrNoNote):
		return &clierr.Error{Code: clierr.InvalidInput, Message: t.why.Error(),
			Hint: "nyx recon notes list -e " + name + " shows the notes there are"}
	case errors.As(err, &problem):
		return &clierr.Error{Code: clierr.InvalidInput, Message: problem.Error(),
			Hint: "nyx recon notes list -e " + name + " shows every problem"}
	case errors.Is(err, notes.ErrLocked):
		return &clierr.Error{Code: clierr.Locked, Message: err.Error(), Transient: true,
			Hint: "wait a moment and run the command again"}
	}
	return err
}

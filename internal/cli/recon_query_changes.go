package cli

import (
	"errors"
	"fmt"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/query"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// changesQuery is nyx recon changes: what is new, returned or gone over a range of the
// engagement's runs, from the change log each run keeps in the state database.
type changesQuery struct {
	given string // --since as given
	since query.Since
	list  *query.ChangeList
}

const changesHint = "nyx recon changes -e <engagement> --help"

func (q *changesQuery) parse(args []string, probs *clierr.Problems) {
	if len(args) > 0 {
		probs.Add("", "", fmt.Sprintf("changes takes no arguments, got %q", args[0]), changesHint)
	}
	if q.given == "" {
		return
	}
	s, err := query.ParseSince(q.given)
	if err != nil {
		probs.Add("since", q.given, err.Error(), changesHint)
		return
	}
	q.since = s
}

// read combines the logged runs' changes. A --since run the log doesn't hold is INVALID_INPUT.
func (q *changesQuery) read(r store.Reader) error {
	runs, err := r.Runs()
	if err != nil {
		return err
	}
	list, err := query.Changes(runs, q.since, q.given)
	if unknown, ok := errors.AsType[*query.UnknownRunError](err); ok {
		return &clierr.Error{Code: clierr.InvalidInput, Message: unknown.Error(), Hint: changesHint,
			Input: map[string][]string{"since": {q.given}}}
	}
	q.list = list
	return err
}

func (q *changesQuery) answer(*query.Model) queryAnswer {
	l := q.list
	return queryAnswer{data: l, count: len(l.Changes), text: func(d *textDoc) { writeChangesText(d, l) }}
}

// writeChangesText says which runs the changes cover, then lists them under new, returned and
// gone, one per line, or says there are none.
func writeChangesText(d *textDoc, l *query.ChangeList) {
	if n := len(l.Log); n > 0 {
		first, last := l.Log[0], l.Log[n-1]
		d.line("Change log: runs %d to %d, started %s to %s", first.Run, last.Run, first.Started, last.Started)
	}
	switch n := len(l.Runs); {
	case n == 0:
	case l.Since == "":
		d.line("Changes in run %d, started %s", l.Runs[0].Run, l.Runs[0].Started)
	case n == 1:
		d.line("Changes since %s: run %d, started %s", l.Since, l.Runs[0].Run, l.Runs[0].Started)
	default:
		d.line("Changes since %s: runs %d to %d, started %s to %s", l.Since, l.Runs[0].Run, l.Runs[n-1].Run, l.Runs[0].Started, l.Runs[n-1].Started)
	}
	if l.Note != "" {
		d.line("Note: %s.", l.Note)
	}
	d.blank()
	if len(l.Changes) == 0 {
		d.line("No changes.")
		d.blank()
		return
	}
	for _, change := range []string{output.ChangeNew, output.ChangeReturned, output.ChangeGone} {
		var rows []query.NetChange
		for _, c := range l.Changes {
			if c.Change == change {
				rows = append(rows, c)
			}
		}
		if len(rows) == 0 {
			continue
		}
		d.line("%s (%d)", change, len(rows))
		for _, c := range rows {
			line := "  " + c.Kind + ": " + c.Key
			if c.Scope != "" {
				line += " (" + c.Scope + ")"
			}
			if c.Severity != "" {
				line += ", " + c.Severity
			}
			d.line("%s", line)
		}
		d.blank()
	}
}

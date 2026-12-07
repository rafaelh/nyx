package cli

import (
	"fmt"
	"strings"

	"github.com/rafaelh/nyx/internal/recon/query"
)

// textDoc builds the text of a query: plain lines, which printQuery cleans as a whole.
type textDoc struct{ strings.Builder }

// line writes one line.
func (d *textDoc) line(format string, args ...any) {
	fmt.Fprintf(d, format, args...)
	d.WriteByte('\n')
}

// blank ends a block with an empty line.
func (d *textDoc) blank() { d.WriteByte('\n') }

// runStatusText says how a run's status reads in text: the last run's, with its times.
func runStatusText(r query.RunInfo) string {
	var status string
	switch r.Status {
	case query.StatusInProgress:
		status = "in progress"
	case query.StatusCompleted:
		status = "completed"
	case query.StatusDidNotFinish:
		status = "did not finish"
	default:
		status = "unknown"
	}
	var times []string
	if r.Started != nil {
		times = append(times, "started "+*r.Started)
	}
	if r.Ended != nil {
		times = append(times, "ended "+*r.Ended)
	} else if r.Started != nil && r.Status != query.StatusInProgress {
		times = append(times, "end not recorded")
	}
	if len(times) == 0 {
		return status
	}
	return status + " (" + strings.Join(times, ", ") + ")"
}

// writeText states, at the head of a query's text, which engagement it answers for, when the data
// was recorded and where the settings behind a verdict came from.
func (m queryMeta) writeText(d *textDoc) {
	d.line("Engagement: %s", m.Engagement)
	d.line("Last run: %s", runStatusText(m.Run))
	switch m.Run.Status {
	case query.StatusInProgress:
		d.line("A run is in progress, so what follows can change as it records more.")
	case query.StatusDidNotFinish:
		d.line("The last run did not finish, so what follows may be incomplete.")
	}
	if m.RecordedThrough != nil {
		d.line("Recorded through: %s", *m.RecordedThrough)
	} else {
		d.line("Recorded through: nothing is recorded")
	}
	if m.Settings == query.SettingsRecorded {
		d.line("Contact settings: recorded by the last run")
	} else {
		d.line("Contact settings: current, because the engagement recorded none")
	}
	d.blank()
}

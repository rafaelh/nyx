package cli

import (
	"fmt"
	"strings"

	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
)

// proceduresHeading is the heading of the procedures topic.
const proceduresHeading = "Procedures in run order:"

// proceduresFooter explains procedure controls after the table.
const proceduresFooter = `Contact and passive mode:
  With --passive, nyx skips procedures marked target. Third-party procedures may
  query external sources or the configured DNS resolvers (public by default).
  Procedures marked none work offline from stored results.

API keys:
  Set keys.<KEY> in the config file. Parentheses mark an optional key. If a
  required key is missing, nyx reports not-configured or omits the procedure if
  its source has no free plan. With keys.github empty, nyx tries gh's sign-in.

Repeat runs:
  A plain re-run continues an interrupted run. After a completed run, eligible
  procedures refresh their results. Procedures with a key listed keep today's
  completed jobs. Procedures in no_refresh keep all completed jobs. By default
  this includes archived-pages.

  Use --resume to do only new or unfinished work across the engagement.

  Use --redo <procedure> to repeat all jobs for one procedure.

  Use --skip <procedure> to turn a procedure off for this run. A star (*) marks
  a required procedure that other procedures depend on for safe contact.`

// proceduresHelp lists procedures in registry order, their contacts, keys and purpose, followed by
// --passive, --redo and --skip behaviour.
func proceduresHelp(s layout.Stream, procedures []run.Procedure) string {
	return renderHelp(proceduresBlocks(procedures), s)
}

// procedureRow is a row of the procedures table.
type procedureRow struct{ name, contact, key, does string }

// procedureRows preserves registry execution order in help.
func procedureRows(procedures []run.Procedure) []procedureRow {
	var rows []procedureRow
	for _, s := range procedures {
		r := procedureRow{name: s.Name(), contact: contactLabel(s.Contact())}
		if isRequired(s) {
			r.name += "*"
		}
		d := s.Describe()
		r.key, r.does = d.Key, d.Does
		if d.KeyOptional {
			r.key = "(" + d.Key + ")"
		}
		rows = append(rows, r)
	}
	return rows
}

// contactLabel is the CONTACT column's text for a procedure's contact.
func contactLabel(c run.Contact) string {
	switch c {
	case run.Target:
		return "target"
	case run.None:
		return "none"
	case run.ThirdParty:
	}
	return "third party"
}

// proceduresBlocks assembles the procedures topic's heading, table and footer.
func proceduresBlocks(procedures []run.Procedure) []helpBlock {
	rows := procedureRows(procedures)
	var b helpBuilder
	b.heading(proceduresHeading)
	b.blocks = append(b.blocks, helpBlock{kind: blockTable, lines: plainProceduresTable(rows),
		table: func(s layout.Stream) layout.Table { return proceduresTable(s, rows) }})
	b.blank()
	b.free(proceduresFooter, nil)
	return b.blocks
}

// plainProceduresTable pads columns to their widest cell for non-terminal output.
func plainProceduresTable(rows []procedureRow) []string {
	all := append([]procedureRow{{"PROCEDURE", "CONTACT", "KEY", "WHAT IT DOES"}}, rows...)
	var wName, wContact, wKey int
	for _, r := range all {
		wName, wContact, wKey = max(wName, len(r.name)), max(wContact, len(r.contact)), max(wKey, len(r.key))
	}
	lines := make([]string, len(all))
	for i, r := range all {
		line := fmt.Sprintf("  %-*s  %-*s  %-*s  %s", wName, r.name, wContact, r.contact, wKey, r.key, r.does)
		lines[i] = strings.TrimRight(line, " ")
	}
	return lines
}

// proceduresTable colours procedure names as information, third-party and no contact as success,
// target contact as warning and key names as muted.
func proceduresTable(s layout.Stream, rows []procedureRow) layout.Table {
	text := func(entry string) func(string) string {
		return func(x string) string { return s.Depth.Text(palette.Semantic, entry, x) }
	}
	t := layout.Table{
		Indent:   2,
		Bordered: true,
		Columns: []layout.Column{{Header: "PROCEDURE"}, {Header: "CONTACT"}, {Header: "KEY"},
			{Header: "WHAT IT DOES", Wrap: layout.Spaces, Shrink: 1}},
	}
	for _, r := range rows {
		contact := text("success")
		if r.contact == "target" {
			contact = text("warning")
		}
		t.Rows = append(t.Rows, []layout.Cell{
			{{Text: r.name, Style: text("info")}},
			{{Text: r.contact, Style: contact}},
			{{Text: r.key, Style: text("muted")}},
			layout.Plain(r.does),
		})
	}
	return t
}

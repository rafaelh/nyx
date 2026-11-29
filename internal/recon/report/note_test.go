package report_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/recon/report"
)

// noteEvent is a note as the runner emits one: a name and a line of text.
func noteEvent(name, text string) report.Event {
	return ev("note", map[string]any{"name": name, "text": text})
}

// A note prints one INFO line holding its text, and --quiet's Warn level hides it.
func TestConsoleNote_InfoLine(t *testing.T) {
	t.Parallel()
	const text = "github: using the gh sign-in for github.com"
	for _, min := range []report.Level{report.Debug, report.Info} {
		c := plain(min)
		c.Emit(noteEvent("github", text))
		lines := strings.Split(strings.TrimRight(c.log.String(), "\n"), "\n")
		if len(lines) != 1 || !strings.HasPrefix(lines[0], "12:00:00 | INFO  | ") || !strings.Contains(lines[0], text) {
			t.Errorf("min %d: note printed %q, want one INFO line holding %q", min, c.log.String(), text)
		}
	}
	c := plain(report.Warn)
	c.Emit(noteEvent("github", text))
	if c.log.Len() != 0 {
		t.Errorf("at Warn (--quiet) a note printed %q, want nothing", c.log.String())
	}
}

// A note's text is sanitised and masked like any other event's.
func TestConsoleNote_SanitisedAndRedacted(t *testing.T) {
	t.Parallel()
	c := &cons{}
	c.Console = report.NewConsole(report.ConsoleOptions{Log: &c.log, LogStream: plainStream(), Min: report.Info, Clock: clk,
		Redactor: config.NewRedactor("SEKRETTOKEN")})
	c.Emit(noteEvent("github", "gh did \x1b[31mnot\x1b[0m hand over SEKRETTOKEN"))
	got := c.log.String()
	if strings.Contains(got, "\x1b") || strings.Contains(got, "SEKRETTOKEN") || !strings.Contains(got, "gh did not hand over") {
		t.Errorf("note printed %q, want it sanitised and the key masked", got)
	}
}

// The envelope's warnings keep only warnings, so a note never reaches meta.warnings.
func TestWarnings_DropNotes(t *testing.T) {
	t.Parallel()
	var w report.Warnings
	w.Emit(noteEvent("github", "github: set keys.github, or run gh auth login to use gh's sign-in"))
	w.Emit(report.Event{Type: "note", Fields: map[string]any{"message": "a note with a message field"}})
	w.Emit(report.Event{Type: "warning", Fields: map[string]any{"message": "kept"}})
	if got := strings.Join(w.List(), ","); got != "kept" {
		t.Errorf("warnings = %q, want only the warning", got)
	}
}

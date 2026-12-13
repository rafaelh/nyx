package docs_test

import (
	"os"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// Notes can be written from the command line as well as in nyx view, so the help, the docs and
// CONTEXT.md no longer say they are written only in the viewer.

// notesVerbCommands are the commands that list, add to, replace and delete notes.
var notesVerbCommands = []string{"nyx recon notes list", "nyx recon notes add", "nyx recon notes replace", "nyx recon notes delete"}

// nyx view's help says notes can also be written with nyx recon notes: one sentence names the
// command and writing or adding.
func TestNotesDocs_ViewHelpNamesTheNotesCommands(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	if code := h.Run("view", "--help"); code != 0 {
		t.Fatalf("nyx view --help: exit %d, stderr %q", code, h.Stderr.String())
	}
	help := h.Stdout.String()
	if !strings.Contains(flatWords(help), "nyx recon notes") {
		t.Errorf("nyx view --help does not name nyx recon notes:\n%s", help)
		return
	}
	if docUnit(help, "nyx recon notes", "writ") == "" && docUnit(help, "nyx recon notes", "add") == "" {
		t.Errorf("no sentence of nyx view --help says notes can also be written with nyx recon notes:\n%s", help)
	}
}

// CONTEXT.md's Note entry names nyx recon notes beside nyx view.
func TestNotesDocs_ContextNoteEntryNamesTheNotesCommands(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(fixture.RepoPath(t, "CONTEXT.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	start := strings.Index(text, "- **Note**")
	if start < 0 {
		t.Fatal("CONTEXT.md has no Note entry")
	}
	entry := text[start:]
	for _, end := range []string{"\n- **", "\n\n", "\n#"} {
		if i := strings.Index(entry[1:], end); i >= 0 {
			entry = entry[:i+1]
		}
	}
	flat := flatWords(entry)
	if !strings.Contains(flat, "nyx view") || !strings.Contains(flat, "nyx recon notes") {
		t.Errorf("CONTEXT.md's Note entry does not name both nyx view and nyx recon notes:\n%s", entry)
	}
}

// docs/output.md's Notes section has a part on notes from the command line, naming nyx recon notes.
func TestNotesDocs_OutputNotesSectionCoversTheCommandLine(t *testing.T) {
	t.Parallel()
	section := dnsDocsSection(t, "output.md", "Notes")
	if !strings.Contains(flatWords(section), "nyx recon notes") {
		t.Errorf("docs/output.md's Notes section does not name nyx recon notes:\n%s", section)
	}
}

// docs/output.md's "Querying an engagement" section lists the notes commands; says the writes take
// a short lock and write notes.md; gives the exit for a problem in notes.md; and names the envelope
// fields notes and note_value, saying they differ from the recon envelope's procedure notes and the
// verdict's note.
func TestNotesDocs_QueryingSectionCoversNotes(t *testing.T) {
	t.Parallel()
	section := dnsDocsSection(t, "output.md", "Querying an engagement")
	flat := flatWords(section)
	for _, c := range notesVerbCommands {
		if !strings.Contains(flat, c) {
			t.Errorf("the Querying an engagement section does not name %s", c)
		}
	}
	for _, field := range []string{"`notes`", "`note_value`"} {
		if !strings.Contains(section, field) {
			t.Errorf("the Querying an engagement section does not name the field %s", field)
		}
	}
	checkUnits(t, "Querying an engagement", section, []relayCheck{
		{What: "that the notes writes take a short lock and write notes.md, unlike the queries",
			Match: relayWords("lock", "notes.md", "writ")},
		{What: "what a problem in notes.md gives", Match: relayWords("notes.md", "problem|line|cannot be read|can't be read|unreadable|read cleanly")},
		{What: "that the `notes` field is not the recon envelope's procedure notes",
			Match: relayWords("`notes`", "procedure", "differ|not |n't|unlike|other than|distinct|separate")},
		{What: "how the new fields relate to the verdict's `note`",
			Match: relayWords("verdict", "`note`", "`notes`|`note_value`")},
	})
}

// docs/architecture.md says viewer/notes is written by the CLI as well as the viewer.
func TestNotesDocs_ArchitectureSaysTheCLIWritesNotes(t *testing.T) {
	t.Parallel()
	page := docPage(t, "architecture.md")
	checkUnits(t, "architecture", page, []relayCheck{
		{What: "that the CLI writes notes through viewer/notes as the viewer does",
			Match: relayWords("notes", "nyx recon notes|the cli|cli's|`cli`| cli |command line", "writ|save|add")},
	})
}

package cli_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/testkit"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// Help uses terminal colour/layout only when appropriate. NO_COLOR keeps layout; JSON uses
// plain output. Separate goldens pin non-terminal text.
func TestHelp_Colour(t *testing.T) {
	t.Parallel()
	d := palette.TrueColor
	heading := func(s string) string { return d.BoldText(palette.Semantic, "info", s) }
	muted := func(s string) string { return d.Text(palette.Semantic, "muted", s) }

	// The root help is coloured by the same rules, and differs from the plain help only in colour
	// and layout.
	plainRoot := clitest.New(t, clitest.DefaultProcedureList()...) // the procedures helpOn's harness has
	if code := plainRoot.Run("--help"); code != 0 {
		t.Fatalf("--help: exit %d, stderr %q", code, plainRoot.Stderr.String())
	}
	rootPlain, rootColoured := plainRoot.Stdout.String(), helpOn(t, d, 300, "--help")
	if strings.Contains(rootPlain, "\x1b") || !strings.Contains(rootColoured, "\x1b") {
		t.Errorf("root help colour:\n%s", rootColoured)
	}
	if !slices.Equal(strings.Fields(fixture.StripSGR(rootColoured)), strings.Fields(rootPlain)) {
		t.Error("the coloured root help differs from the plain root help in more than colour and layout")
	}

	plain, coloured := clitest.HelpOff(t, "recon", "--help"), helpOn(t, d, 300, "recon", "--help")
	if strings.Contains(plain, "\x1b") {
		t.Error("help to a pipe is coloured")
	}
	for _, want := range []string{heading("Flags:"), heading("Configuration:"), heading("Examples:"), heading("Usage:"),
		d.Text(palette.Semantic, "info", "--passive"), muted(" (e.g.: 37,53,79-81,443)"), "line " + muted("(# comments allowed)"),
		"name " + muted("(repeatable)"), muted(" string")} {
		if !strings.Contains(coloured, want) {
			t.Errorf("coloured help lacks %q", want)
		}
	}
	// An example's nyx call is in the example colour, and its indent and label are not.
	example := func(s string) string { return d.Text(palette.Semantic, "example", s) }
	for _, want := range []string{"\n  " + example("nyx recon example.com --json --timeout 30m") + "\n"} {
		if !strings.Contains(coloured, want) {
			t.Errorf("recon --help lacks the coloured example %q", want)
		}
	}
	// Removing styles preserves help content apart from width-dependent paragraph reflow.
	words := func(s string) []string { return strings.Fields(fixture.StripSGR(s)) }
	if !slices.Equal(words(coloured), strings.Fields(plain)) {
		t.Error("coloured help differs from the plain help in more than colour and layout")
	}

	// Findings help uses severity badges.
	if got := helpOn(t, d, 80, "help", "findings"); !strings.Contains(got, d.Value(palette.Severity, "high")) {
		t.Errorf("findings topic severities are not badges:\n%s", got)
	}
	if got := clitest.HelpOff(t, "help", "findings"); strings.Contains(got, "\x1b") {
		t.Error("findings topic to a pipe is coloured")
	}
	if got := helpOn(t, d, 80, "--help", "--json"); strings.Contains(got, "\x1b") {
		t.Error("help under --json is coloured")
	}
	if got := helpOn(t, d, 300, "recon", "export", "--help"); !strings.Contains(got, d.Bold("Kinds accepted by --kind:")) || !strings.Contains(got, "this kind "+muted("(repeatable)")+";") {
		t.Errorf("export help is not coloured:\n%s", got)
	}
	if got := helpOn(t, palette.None, 300, "recon", "--help"); strings.Contains(got, "\x1b") || strings.Join(strings.Fields(got), " ") != strings.Join(strings.Fields(plain), " ") {
		t.Error("help under NO_COLOR differs from the plain help in more than layout")
	}
}

// First-positional help acts as --help after subcommands/flag values, but stays literal after
// other arguments or --.
func TestHelp_HelpWord(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ args, same []string }{
		{[]string{"recon", "help"}, []string{"help", "recon"}},
		{[]string{"recon", "export", "help"}, []string{"help", "recon", "export"}},
		{[]string{"recon", "help", "export"}, []string{"help", "recon", "export"}},
		{[]string{"recon", "-e", "help", "help"}, []string{"help", "recon"}},
		{[]string{"cve", "help"}, []string{"help", "cve"}},
		{[]string{"ip", "--json", "help"}, []string{"help", "ip"}},
		{[]string{"help", "help"}, []string{"help"}},
	} {
		if got, want := clitest.HelpOff(t, tc.args...), clitest.HelpOff(t, tc.same...); got != want {
			t.Errorf("%v is not the help of %v:\n%s", tc.args, tc.same, got)
		}
	}
	for _, args := range [][]string{{"recon", "--", "help"}, {"ip", "--", "help"}, {"recon", "example.com", "help"}} {
		h := clitest.New(t, testkit.Noop())
		if code := h.Run(args...); code != 2 || strings.Contains(h.Stdout.String(), "Usage:") {
			t.Errorf("%v: exit %d, stdout %q, want a usage error", args, code, h.Stdout.String())
		}
	}
}

// The procedures topic follows registry order and marks required procedures; recon help omits the
// full list.
// The records of the names below the roots are a third-party procedure of their own, run after
// names are learned and before the PTR lookups; the roots' procedure asks MX too.
func TestHelp_ProceduresTopicRecords(t *testing.T) {
	t.Parallel()
	topic := clitest.New(t, clitest.DefaultProcedureList()...).ProceduresHelp()
	recs := clitest.ProcedureRow(topic, "dnsrecords")
	const recsDoes = "NS, MX and TXT records of each name below the roots, and the names and third parties they show"
	if !strings.Contains(recs, "  third party  ") || !strings.HasSuffix(strings.TrimSpace(recs), recsDoes) {
		t.Errorf("dnsrecords row = %q, want a third-party procedure that does %q", recs, recsDoes)
	}
	if at := strings.Index(topic, recs); recs == "" || at < strings.Index(topic, clitest.ProcedureRow(topic, "learned-names")) ||
		at > strings.Index(topic, clitest.ProcedureRow(topic, "rdns")) {
		t.Errorf("dnsrecords is not listed between learned-names and rdns:\n%s", topic)
	}
	if root := clitest.ProcedureRow(topic, "dnsroot"); !strings.Contains(root, "MX") || !strings.Contains(root, "records of each root, and the third parties they show") {
		t.Errorf("dnsroot row = %q, want MX among the records of each root", root)
	}
}

func TestHelp_ProceduresTopic(t *testing.T) {
	t.Parallel()
	procedures := clitest.DefaultProcedureList()
	h := clitest.New(t, procedures...)
	topic := h.ProceduresHelp()
	last := -1
	for _, s := range procedures {
		row := clitest.ProcedureRow(topic, s.Name())
		if row == "" {
			t.Errorf("%s is not listed", s.Name())
			continue
		}
		if at := strings.Index(topic, row); at < last {
			t.Errorf("%s is out of run order", s.Name())
		} else {
			last = at
		}
		contact := map[run.Contact]string{run.ThirdParty: "third party", run.Target: "target", run.None: "none"}[s.Contact()]
		f := strings.Fields(strings.Replace(row, contact, "", 1))
		if !strings.Contains(row, "  "+contact+"  ") || len(f) < 3 {
			t.Errorf("%s: row %q lacks its contact (%s) or what it does", s.Name(), row, contact)
		}
		if d := s.Describe(); d.Does == "" || d.KeyOptional && d.Key == "" {
			t.Errorf("%s: description %+v lacks what it does, or is optional about no key", s.Name(), d)
		}
		unskippable := slices.Contains([]string{"resolve", "wildcard", "ipowner", "providerranges"}, s.Name())
		if starred := strings.HasPrefix(strings.TrimSpace(row), s.Name()+"*"); starred != unskippable {
			t.Errorf("%s: marked * = %v, want %v", s.Name(), starred, unskippable)
		}
	}
	for _, want := range []string{"--passive", "--redo", "--skip", "keys.<KEY>"} {
		if !strings.Contains(topic, want) {
			t.Errorf("help procedures lacks %q", want)
		}
	}

	if code := h.Recon("--help"); code != 0 {
		t.Fatal(h.Stderr.String())
	}
	help := h.Stdout.String()
	if strings.Contains(help, "Procedures accepted by --redo") || strings.Contains(help, "sensitive-paths, ports") {
		t.Error("--help still lists the procedures")
	}
	if !strings.Contains(help, "see nyx help procedures") {
		t.Error("recon --help does not point to nyx help procedures")
	}
	if code := h.Run("--help"); code != 0 || !strings.Contains(h.Stdout.String(), "nyx help procedures") {
		t.Error("the root help does not list nyx help procedures")
	}

	// Terminal procedures tables warn-colour target contact; detailed layout is tested
	// separately.
	clitest.ColourAt(t, h, palette.TrueColor)
	coloured := h.ProceduresHelp()
	if !strings.Contains(coloured, palette.TrueColor.Text(palette.Semantic, "warning", "target")) {
		t.Errorf("target contact is not coloured:\n%s", coloured)
	}
	for _, s := range procedures {
		if !strings.Contains(fixture.StripSGR(coloured), s.Name()) {
			t.Errorf("%s is missing from the coloured topic", s.Name())
		}
	}
}

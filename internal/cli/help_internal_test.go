package cli

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// rootWith simulates registering a new command.
func rootWith(t *testing.T) *cobra.Command {
	t.Helper()
	inv := newInvocation(withDefaults(Deps{Procedures: nil}), nil)
	root := newRoot(inv)
	extra := &cobra.Command{
		Use:     "kev <id>... [flags]",
		Short:   "Look up known exploited vulnerabilities",
		Example: "  nyx kev CVE-2021-44228 --json\n  nyx kev CVE-2021-44228 CVE-2014-0160 --json",
		Annotations: map[string]string{
			annotationValues: "Fields accepted by --fields: id, score, summary",
		},
		RunE: func(*cobra.Command, []string) error { return nil },
	}
	extra.Flags().Bool("all", false, "Walk every page")
	extra.Flags().String("fields", "", "Fields to return")
	root.AddCommand(extra)
	return root
}

// Command-tree additions automatically appear in help and pre-scan classification without a
// parallel registry. The root help gives a new command one line, with its summary; its usage,
// examples and flags are in its own help only.
func TestRootHelp_CommandAddedLater(t *testing.T) {
	t.Parallel()
	root := rootWith(t)
	help := rootHelp(root, layout.Stream{})
	var lines []string
	for l := range strings.SplitSeq(help, "\n") {
		if strings.Contains(l, "kev") {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "Look up known exploited vulnerabilities") {
		t.Errorf("the root help's lines for kev are %q, want one with its summary:\n%s", lines, help)
	}
	for _, not := range []string{"[flags]", "Example:", "Examples:", "CVE-2021-44228", "--all", "Walk every page", "--fields", "Fields accepted by"} {
		if strings.Contains(help, not) {
			t.Errorf("the root help has %q, which belongs in the command's own help:\n%s", not, help)
		}
	}
	var kev *cobra.Command
	for _, c := range root.Commands() {
		if c.Name() == "kev" {
			kev = c
		}
	}
	own := commandHelp(kev, layout.Stream{})
	for _, want := range []string{
		"nyx kev <id>... [flags]", "  nyx kev CVE-2021-44228 --json\n", "  nyx kev CVE-2021-44228 CVE-2014-0160 --json\n",
		"--all", "Walk every page", "--fields",
	} {
		if !strings.Contains(own, want) {
			t.Errorf("kev's own help lacks %q:\n%s", want, own)
		}
	}

	// The pre-scan knows it as a command, and its flag as no recon flag.
	if sc := classify([]string{"kev", "CVE-1"}, root); sc.err != nil || sc.help || sc.version {
		t.Errorf("kev: %+v", sc)
	}
	if sc := classify([]string{"--all", "CVE-1"}, root); sc.err == nil || sc.err.Message != "no command given" {
		t.Errorf("--all with no command: %+v", sc.err)
	}
	if sc := classify([]string{"--all", "kev", "CVE-1"}, root); sc.err == nil || sc.err.Hint != "nyx kev --all CVE-1" {
		t.Errorf("--all before kev: %+v", sc.err)
	}
	// Shared flags need a dotted legacy positional value to imply old recon syntax;
	// otherwise the invocation is ambiguous.
	for _, c := range root.Commands() {
		if c.Name() == "kev" || c.Name() == "recon" {
			c.Flags().Bool("both", false, "")
		}
	}
	if sc := classify([]string{"--both", "x.com"}, root); sc.err == nil || sc.err.Hint != "nyx recon --both x.com" {
		t.Errorf("--both x.com: %+v", sc.err)
	}
	if sc := classify([]string{"--both", "CVE-1"}, root); sc.err == nil || sc.err.Message != "no command given" || sc.err.Hint != "nyx --help" {
		t.Errorf("--both CVE-1: %+v", sc.err)
	}
}

// The root help gives every command and help topic of the tree one line, with its summary: each
// summary is on exactly one line, which names the command. Only completion, which setup's help
// points to, is left out.
func TestRootHelp_OneLinePerCommandAndTopic(t *testing.T) {
	t.Parallel()
	inv := newInvocation(withDefaults(DefaultDeps()), nil)
	root := newRoot(inv)
	lines := strings.Split(rootHelp(root, layout.Stream{}), "\n")
	listed := 0
	for _, c := range root.Commands() {
		if c.Hidden || c.Annotations[annotationNotInRoot] != "" {
			continue
		}
		listed++
		if strings.TrimSpace(c.Short) == "" {
			t.Errorf("%s has no summary for the root help", c.Name())
			continue
		}
		var with []string
		for _, l := range lines {
			if strings.Contains(l, c.Short) {
				with = append(with, l)
			}
		}
		if len(with) != 1 || !slices.Contains(strings.Fields(strings.Replace(with[0], c.Short, "", 1)), c.Name()) {
			t.Errorf("%s: the lines with its summary are %q, want one that names it", c.Name(), with)
		}
	}
	if listed < 9 {
		t.Errorf("only %d commands and topics are listed", listed)
	}
}

// terminalAt is a terminal stream of depth d that is cols wide.
func terminalAt(d palette.Depth, cols int) layout.Stream {
	return layout.Stream{Terminal: true, Depth: d, Width: func() int { return cols }}
}

// screens are every help screen's blocks: the root help, each command's own help and the topics.
func screens(t *testing.T) map[string][]helpBlock {
	t.Helper()
	inv := newInvocation(withDefaults(DefaultDeps()), nil)
	root := newRoot(inv)
	out := map[string][]helpBlock{
		"root":             rootHelpBlocks(root),
		"findings":         findingsBlocks(),
		"procedures":       proceduresBlocks(inv.d.Procedures),
		"threat-data":      guideBlocks(threatDataSections),
		"passive-boundary": guideBlocks(passiveBoundarySections),
		"socks5":           guideBlocks(socks5Sections),
	}
	for _, c := range runnable(root) {
		out[c.CommandPath()] = commandHelpBlocks(c)
	}
	if len(out) < 6 {
		t.Fatalf("only %d screens", len(out))
	}
	return out
}

// Help wraps within 80 cells except deliberately unbroken usage/examples.
func TestHelp_EveryScreenFitsEighty(t *testing.T) {
	t.Parallel()
	for _, d := range []palette.Depth{palette.None, palette.TrueColor} {
		s := terminalAt(d, 80)
		for name, blocks := range screens(t) {
			for _, b := range blocks {
				got := layoutBlock(b, s)
				switch b.kind {
				case blockUsage, blockExample:
					if want := plainHelp([]helpBlock{b}); fixture.StripSGR(got) != want {
						t.Errorf("%s: a %d block was laid out as %q, want %q", name, b.kind, got, want)
					}
					continue
				case blockHeading, blockFlags, blockCommands, blockValues, blockParagraph, blockTable, blockBlank:
				}
				for l := range strings.SplitSeq(strings.TrimSuffix(got, "\n"), "\n") {
					if w := layout.Measure(l); w > 80 {
						t.Errorf("%s (depth %d): a line of block kind %d is %d cells wide: %q", name, d, b.kind, w, fixture.StripSGR(l))
					}
				}
			}
		}
	}
}

// Protected tokens may exceed width; unrelated lines must still fit.
func TestHelp_ProtectedWordRunsPast(t *testing.T) {
	t.Parallel()
	const url = "https://example.com/a/path/that/is/much/longer/than/the/width/of/the/terminal/it/is/written/to/index.html"
	blocks := freeBlocks("The details are at "+url+" and nowhere else, so this paragraph wraps around the address.", nil)
	got := strings.Split(strings.TrimSuffix(layoutBlock(blocks[0], terminalAt(palette.None, 80)), "\n"), "\n")
	over := 0
	for _, l := range got {
		if layout.Measure(l) > 80 {
			over++
			if strings.TrimSpace(l) != url {
				t.Errorf("a line past the width holds more than the address: %q", l)
			}
		}
	}
	if over != 1 || !strings.Contains(strings.Join(got, "\n"), url) {
		t.Errorf("want one line past the width holding the whole address:\n%s", strings.Join(got, "\n"))
	}
}

// A heading that wraps keeps the heading style on each line.
func TestHelp_WrappedHeadingStyle(t *testing.T) {
	t.Parallel()
	const title = "A heading long enough to wrap onto a second line at the minimum terminal width:"
	stream := terminalAt(palette.TrueColor, layout.MinWidth)
	got := layoutBlock(helpBlock{kind: blockHeading, lines: []string{title}}, stream)
	lines := textLines(got)
	if len(lines) < 2 || strings.Join(strings.Fields(fixture.StripSGR(got)), " ") != title {
		t.Fatalf("wrapped heading = %q", got)
	}
	for _, line := range lines {
		if line != stream.Depth.BoldText(palette.Semantic, "info", fixture.StripSGR(line)) || layout.Measure(line) > stream.Cols() {
			t.Errorf("heading line has the wrong style or width: %q", line)
		}
	}
}

// Free-text block parsing preserves paragraph, heading, indentation and labelled-value
// boundaries.
func TestFreeBlocks(t *testing.T) {
	t.Parallel()
	text := "Intro line one\nintro line two\n\nSection:\n  indented one\n  indented two\n    deeper\nFields accepted by --x: a, b\n\n\nEnd"
	type blk struct {
		kind  blockKind
		lines []string
	}
	var got []blk
	for _, b := range freeBlocks(text, map[string]bool{"Fields accepted by --x: a, b": true}) {
		got = append(got, blk{b.kind, b.lines})
	}
	want := []blk{
		{blockParagraph, []string{"Intro line one", "intro line two"}},
		{blockBlank, []string{""}},
		{blockHeading, []string{"Section:"}},
		{blockParagraph, []string{"  indented one", "  indented two"}},
		{blockParagraph, []string{"    deeper"}},
		{blockValues, []string{"Fields accepted by --x: a, b"}},
		{blockBlank, []string{""}},
		{blockBlank, []string{""}},
		{blockParagraph, []string{"End"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("blocks\n got %v\nwant %v", got, want)
	}
	// Blocks written off a terminal are the lines they were made from.
	if plain := plainHelp(freeBlocks(text, nil)); plain != text+"\n" {
		t.Errorf("plain join %q, want %q", plain, text+"\n")
	}
}

// Setup's tab-completion line names the startup file of a shell nyx completion supports, and is
// empty for any other.
func TestCompletionHint_FollowsTheShell(t *testing.T) {
	t.Parallel()
	for shell, want := range map[string]string{
		"/bin/zsh": "source <(nyx completion zsh) to ~/.zshrc", "/opt/homebrew/bin/bash": "source <(nyx completion bash) to ~/.bashrc",
		"/usr/bin/fish": "", "": "",
	} {
		got := completionHint(config.Env{"SHELL=" + shell})
		if want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("SHELL=%s: %q, want one with %q", shell, got, want)
		}
	}
}

// runnable walks work-performing commands parent-first, omitting help/topics.
func runnable(root *cobra.Command) []*cobra.Command {
	var out []*cobra.Command
	for _, c := range descendants(root) {
		if c.Runnable() && !c.Hidden && c.Name() != "help" {
			out = append(out, c)
		}
	}
	return out
}

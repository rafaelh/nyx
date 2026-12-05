package cli

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/viewer"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// newViewCommand builds the full-screen results viewer command.
func newViewCommand(inv *invocation) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "view [directory]",
		Short: "Read the files nyx recon wrote, as tables in a full-screen viewer",
		Long: "view opens a full-screen, read-only viewer on the output files of a nyx recon run: one tab each for the scope,\n" +
			"hosts, web services, services, third parties, findings and changes, and one for any other CSV or text file in\n" +
			"the directory. Each file is a table of aligned, coloured columns; enter on a heading folds the file, and enter\n" +
			"on a row shows all of its non-empty columns, and y copies the selected line through the terminal's clipboard\n" +
			"sequence (OSC 52). Press ? for every key.\n" +
			"\n" +
			"The directory is the one argument, and is the current directory when you give none. It is opened when it\n" +
			"holds .nyx/state.db or any of the output files; otherwise its immediate subdirectories (one level) are looked\n" +
			"at, and the viewer opens on the one that holds results, or first shows a list to choose from when several do.\n" +
			"It reads only the .csv and .txt files directly in that directory: when it opens, when you press r, and when\n" +
			"their sizes or times change, which it checks every two seconds while the terminal has focus. It changes\n" +
			"nothing, takes no lock, contacts no network, and does not read the config file, so it can be left open while\n" +
			"nyx recon is running. It needs a terminal on stdin and stdout; without one, use nyx recon export for\n" +
			"JSON lines. With --json an error is written as the JSON error, and that is the only effect. The files are\n" +
			"described in docs/output.md in nyx's repository.",
		Example: "  nyx view\n" +
			"  nyx view ./output/acme",
		Args: cobra.ArbitraryArgs,
		RunE: func(c *cobra.Command, positional []string) error {
			return inv.start(c, runView(c.Context(), inv, positional))
		},
	}
	f := cmd.Flags()
	f.SortFlags = false
	f.BoolP("help", "h", false, "Help for view")
	return cmd
}

// runView checks the arguments, then the terminal, then finds the results before it starts the
// viewer. It reads no config file and opens no engagement.
func runView(ctx context.Context, inv *invocation, positional []string) error {
	d := inv.d
	if err := inv.problems().Err(); err != nil {
		return err
	}
	if len(positional) > 1 {
		return &clierr.Error{Code: clierr.InvalidInput, Message: "nyx view takes at most one directory",
			Hint: "nyx view --help", Input: map[string][]string{"argument": positional}}
	}
	if !d.StdinIsTTY() || !inv.st.out.Terminal {
		return &clierr.Error{Code: clierr.InvalidInput,
			Message: "nyx view needs a terminal for stdin and stdout",
			Hint:    "read the output files directly, or use nyx recon export for JSON lines"}
	}
	dir := "."
	if len(positional) == 1 {
		dir = positional[0]
	}
	if !filepath.IsAbs(dir) {
		// Resolve paths from the same working directory as the rest of nyx.
		cwd, err := d.Getwd()
		if err != nil {
			return &clierr.Error{Code: clierr.NotFound, Message: "cannot find the current directory: " + err.Error(),
				Hint: "give the directory that holds the results of nyx recon"}
		}
		dir = filepath.Join(cwd, dir)
	}
	found, err := results.Find(dir)
	if err != nil {
		input := dir
		if nf, ok := errors.AsType[*results.NotFoundError](err); ok {
			input = nf.Dir // the absolute directory
		}
		return &clierr.Error{Code: clierr.NotFound, Message: err.Error(),
			Hint:  "run nyx recon, or give the directory that holds its results",
			Input: map[string][]string{"directory": {input}}}
	}
	scr := inv.fullScreen()
	return viewer.Run(ctx, found, viewer.Options{
		In: d.Stdin, Out: inv.rawOut, Env: d.Env, Depth: inv.st.out.Depth, Width: scr.Width, Height: scr.Height,
		OnProgram: scr.OnProgram,
		Stamp:     results.Stamp,
		Now:       func() time.Time { return d.Clock().In(d.Location) },
	})
}

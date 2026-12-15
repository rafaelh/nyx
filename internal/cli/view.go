package cli

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// newViewCommand builds the full-screen results viewer command.
func newViewCommand(inv *invocation) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "view [directory]",
		Short: "Read the files nyx recon wrote, as tables in a full-screen viewer",
		Long: "view opens a full-screen viewer on the output files of a nyx recon run: one tab each for the scope,\n" +
			"hosts, web services, services, third parties, findings and changes, and one for any other CSV or text file in\n" +
			"the directory. Each file is a table of aligned, coloured columns; enter on a heading folds the file, and enter\n" +
			"on a row shows all of its non-empty columns, and y copies the selected line through the terminal's clipboard\n" +
			"sequence (OSC 52). + starts a note on the value the selection names, or opens its note. Press ? for every key.\n" +
			"\n" +
			"The viewer writes only one file, notes.md in the engagement folder, which holds the notes you write with +,\n" +
			"kept beside the results as plain Markdown that you can also edit by hand. The first save creates it, and\n" +
			"nyx recon never changes it. nyx recon notes lists notes and adds, replaces and deletes them from the\n" +
			"command line, so an agent can write notes that show here too. A note also shows on every row that shows\n" +
			"its value, such as the URLs of a noted host and the ports of a noted address, and / finds a row by the\n" +
			"text of its notes. A finding whose note starts with a line such as status: accepted is acknowledged: the\n" +
			"Findings tab leaves it out, and a shows it (nyx recon notes ack writes the line). The Notes tab, last of\n" +
			"all, lists every note with its kind, value, time of change and text, flags a note that no row of the\n" +
			"results shows, and shows while notes.md holds an entry or cannot be read cleanly; enter on a note there\n" +
			"opens it.\n" +
			"\n" +
			"The directory is the one argument, and is the current directory when you give none. It is opened when it\n" +
			"holds .nyx/state.db or any of the output files; otherwise its immediate subdirectories (one level) are looked\n" +
			"at, and the viewer opens on the one that holds results, or first shows a list to choose from when several do.\n" +
			"It reads the .csv and .txt files directly in that directory, and notes.md: when it opens, when you press r,\n" +
			"and when their sizes or times change, which it checks every two seconds while the terminal has focus. It\n" +
			"contacts no network, opens no state database and does not read the config file, so it can be left open while\n" +
			"nyx recon is running, and notes can be saved then too. S, or Setup at the right of the tabs, switches to nyx\n" +
			"setup in the same window, which reads the config file then; V there switches back. It needs a terminal on\n" +
			"stdin and stdout; without one, use nyx recon export for JSON lines. With --json an error is written as the\n" +
			"JSON error, and that is the only effect. The files are described in docs/output.md in nyx's repository.",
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
	first := viewer.New(ctx, found, inv.viewerOptions())
	return inv.runScreens(ctx, first, func() (screen.Screen, error) {
		path := config.DefaultConfigPath(d.Env)
		if path == "" {
			return nil, errors.New("no config file path: neither XDG_CONFIG_HOME nor HOME is set")
		}
		return openSetup(ctx, inv, path)
	})
}

// viewerOptions are the viewer's options beside nyx setup.
func (inv *invocation) viewerOptions() viewer.Options {
	d := inv.d
	return viewer.Options{
		Options: inv.fullScreen(),
		Stamp:   results.Stamp,
		Now:     func() time.Time { return d.Clock().In(d.Location) },
		Switch:  true,
	}
}

// runScreens runs first on the terminal beside the screen open opens when it is asked for: nyx
// setup and nyx view, either way round, so that each keeps its state while the other is shown.
func (inv *invocation) runScreens(ctx context.Context, first screen.Screen, open func() (screen.Screen, error)) error {
	sw := screen.NewSwitcher(first, open)
	defer sw.Stop()
	return screen.Run(ctx, sw, inv.fullScreen())
}

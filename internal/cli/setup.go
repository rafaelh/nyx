package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/ghauth"
	"github.com/rafaelh/nyx/internal/setup"
	"github.com/rafaelh/nyx/internal/setup/configedit"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/viewer"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// setupOptions are the flags of nyx setup.
type setupOptions struct {
	configPath       string
	updateThreatData bool
}

// newSetupCommand builds the interactive config editor command.
func newSetupCommand(inv *invocation) *cobra.Command {
	o := &setupOptions{}
	cmd := &cobra.Command{
		Use:   "setup [flags]",
		Short: "Store API keys and common settings in the config file, and test the keys",
		Long: "setup opens a full-screen editor for the config file: your API keys (each can be tested without being\n" +
			"saved), the output directory, the DNS resolvers and the common settings, the procedures to skip and those\n" +
			"a plain re-run does not refresh (no_refresh), and a tab for the threat data nyx checks addresses against.\n" +
			"dns.resolvers is entered on one line, its addresses (IP or IP:port, port 53 by default) separated by\n" +
			"commas, and saved as a list. Edits to the config file are held until you save. It needs a terminal and\n" +
			"takes no arguments. The config file is where every setting and key nyx uses is kept. A key test reads the\n" +
			"relay (egress.socks5 and its credentials), the dns settings and the sources settings from the config file\n" +
			"as saved. V, or View at the right of the tabs, switches to nyx view in the same window, on the results in\n" +
			"the current directory or else in output_dir as saved; S there switches back.\n" +
			"\n" +
			"nyx can update itself, which is off unless self_update is true. As the editor or nyx view opens, it then looks\n" +
			"for a newer release, once a run, in the background. The releases are those of the GitHub repository\n" +
			"self_update_repo names as OWNER/NAME, " + config.DefaultSelfUpdateRepo + " unless set; name a fork to follow its releases, and only a\n" +
			"repository you trust, as nyx runs what it installs. It asks\n" +
			"api.github.com for the latest release, sending no key or token, and when that is newer it downloads the\n" +
			"build for this platform from github.com, checks it against the release's SHA256SUMS and replaces the nyx\n" +
			"executable (a symlink's target), then asks you to restart nyx. When it can't, it says why and gives the\n" +
			"release's page, to update by hand. It goes through the relay when one is set. It looks only from a release\n" +
			"build (version vX.Y.Z), and never while either setting or the relay, dns or sources settings can't be read; a\n" +
			"change to either setting takes effect the next time setup or view opens.\n" +
			"The new file is owned by the user who ran nyx, a hard link to the old file keeps the old version, and a make\n" +
			"build of a clean tagged checkout is replaced by the release's build.\n" +
			"\n" +
			"setup --update-threat-data is its one use without the editor (u on the Threat data tab runs the same update): it\n" +
			"downloads Spamhaus's DROP lists and ipapi.is's abuse lists, needs no terminal, reads the config file only for the\n" +
			"relay (egress.socks5 and its credentials), the dns settings and the sources settings, and exits. It writes the\n" +
			"downloaded copy, and nothing else, to the threat-data directory beside the default config file: spamhaus.jsonl and\n" +
			"ipapi.json, each with a state file and a lock file. Its exit codes are 0 when no source failed, 7 when one did, 1\n" +
			"when both did, 2 when there is nowhere to keep the data or the config file can't be used for the relay, the dns\n" +
			"settings or the sources settings, and 130, 143 or 129 on a signal.\n" +
			"\n" +
			"For tab completion of nyx's commands, flags and their values, add source <(nyx completion zsh) to ~/.zshrc\n" +
			"(after compinit) or source <(nyx completion bash) to ~/.bashrc (with the bash-completion package); see\n" +
			"nyx completion --help.",
		Example: "  nyx setup\n" +
			"  nyx setup --config ./nyx.yaml\n" +
			"  nyx setup --update-threat-data",
		Args: cobra.ArbitraryArgs,
		RunE: func(c *cobra.Command, positional []string) error {
			return inv.start(c, runSetup(c.Context(), inv, positional, o))
		},
	}
	f := cmd.Flags()
	f.SortFlags = false
	f.StringVar(&o.configPath, "config", "", configFlagUsage)
	f.BoolVar(&o.updateThreatData, updateThreatDataFlag, false,
		"Update the threat data (Spamhaus's DROP lists and ipapi.is's abuse lists) and exit, with no editor and no terminal; the config file is read only for the relay, the dns settings and the sources settings")
	f.BoolP("help", "h", false, "Help for setup")
	return cmd
}

// secrets tracks every key setup has seen and rebuilds the failure redactor when new values
// arrive.
type secrets struct {
	mu     sync.Mutex
	inv    *invocation
	values []string
}

func (s *secrets) add(vs ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.values)
	for _, v := range vs {
		if !slices.Contains(s.values, v) {
			s.values = append(s.values, v)
		}
	}
	if len(s.values) > n || n == 0 {
		// keyRedactor masks longest values first, so a typed prefix cannot expose the
		// rest of the key.
		s.inv.fw.setRedactor(keyRedactor(s.values))
	}
}

// setupBackend adds credential testing to configedit's file backend.
type setupBackend struct {
	*configedit.Store
	threatKeeper        // shared client options for credential tests and threat-list updates
	completion   string // the Settings tab's tab-completion line, from completionHint

	ghToken func(context.Context, config.Env) ghauth.Result // Deps.GHToken, run with threatKeeper's env
	seen    *secrets                                        // takes gh's token before GHSignIn returns
}

// GHSignIn asks gh for its github.com token, registers the token for redaction and, with test,
// tests it with the one request a key test of github sends. The token never reaches the model.
//
// It does not run gh while the saved file sets a relay, or while its relay setting can't be read:
// gh's own traffic can't go through the relay, and gh would send it directly.
func (b setupBackend) GHSignIn(ctx context.Context, test bool) (setup.GHState, *setup.TestResult) {
	relay, err := b.loadRelay()
	if err != nil || relay.Set() {
		return setup.GHState{State: setup.GHRelay, RelayInvalid: err != nil}, nil
	}
	got := b.ghToken(ctx, b.env)
	switch got.State {
	case ghauth.Missing:
		return setup.GHState{State: setup.GHMissing}, nil
	case ghauth.SignedOut:
		return setup.GHState{State: setup.GHSignedOut}, nil
	case ghauth.Failed:
		return setup.GHState{State: setup.GHFailed, Problem: got.Problem}, nil
	case ghauth.SignedIn:
	}
	token := got.Token.Reveal() // ghauth hands over only a token with no blank in it
	b.seen.add(token)           // before any request, so nothing the request reports can show it
	state := setup.GHState{State: setup.GHSignedIn}
	if !test {
		return state, nil
	}
	network, err := b.loadNetwork()
	if err != nil {
		return state, &setup.TestResult{Status: setup.TestUnknown, Reason: networkProblem(b.configPath, err)}
	}
	// The file is read again here, so a relay saved since the read above may carry the test: its
	// credentials are registered before any request, as Test does.
	b.seen.add(config.Settings{Relay: network.Relay}.KeyValues()...)
	res := testKey(ctx, b.egress, "github", got.Token, network)
	res.Reason = config.NewRedactor(token).Redact(res.Reason)
	return state, &res
}

// Return only save reasons here; the editor displays the path separately.
func (b setupBackend) Save(snap setup.Snapshot, edits setup.Edits) (setup.Snapshot, error) {
	snap, err := b.Store.Save(snap, edits)
	return snap, saveReason(err)
}

func (b setupBackend) Overwrite(edits setup.Edits) (setup.Snapshot, error) {
	snap, err := b.Store.Overwrite(edits)
	return snap, saveReason(err)
}

func saveReason(err error) error {
	if se, ok := errors.AsType[*configedit.SaveError](err); ok {
		return errors.New(se.Reason())
	}
	return err
}

// Test uses the relay, dns and sources settings as saved in the file now. While they can't be read or are
// invalid, it sends nothing and says so.
func (b setupBackend) Test(ctx context.Context, source string, key config.Secret) setup.TestResult {
	network, err := b.loadNetwork()
	if err != nil {
		return setup.TestResult{Status: setup.TestUnknown, Reason: networkProblem(b.configPath, err)}
	}
	b.seen.add(config.Settings{Relay: network.Relay}.KeyValues()...) // before any request, so nothing the request reports can show it
	return testKey(ctx, b.egress, source, key, network)
}

// runSetup validates arguments, config path, terminal and editable file before starting the UI.
// --update-threat-data branches after argument validation and skips editor-specific checks.
func runSetup(ctx context.Context, inv *invocation, positional []string, o *setupOptions) error {
	d := inv.d
	if err := inv.problems().Err(); err != nil {
		return err
	}
	if len(positional) > 0 {
		return &clierr.Error{Code: clierr.InvalidInput, Message: "nyx setup takes no arguments",
			Hint: "nyx setup --help", Input: map[string][]string{"argument": positional}}
	}
	if o.updateThreatData {
		return runThreatUpdate(ctx, inv, o.configPath)
	}
	path := cmp.Or(o.configPath, config.DefaultConfigPath(d.Env))
	if path == "" {
		return &clierr.Error{Code: clierr.InvalidInput, Message: "no config file path: neither XDG_CONFIG_HOME nor HOME is set",
			Hint: "pass --config <file>", Input: map[string][]string{"config": {""}}}
	}
	abs := path
	if !filepath.IsAbs(path) {
		// Resolve paths from the same working directory as the editor.
		if cwd, err := d.Getwd(); err == nil {
			abs = filepath.Join(cwd, path)
		}
	}
	if !d.StdinIsTTY() || !inv.st.out.Terminal {
		return &clierr.Error{Code: clierr.InvalidInput,
			Message: fmt.Sprintf("nyx setup needs a terminal for stdin and stdout, to edit %s", abs),
			Hint:    fmt.Sprintf("edit %s by hand", abs),
			Input:   map[string][]string{"config": {abs}}}
	}

	first, err := openSetup(ctx, inv, abs)
	if err != nil {
		return err
	}
	// setup may create the file, so the update reads it as the default file is read: as no
	// settings while it doesn't exist.
	return inv.runScreens(ctx, first, func() (screen.Screen, error) { return openViewFromSetup(ctx, inv, abs) },
		inv.selfUpdate(abs, false))
}

// openSetup opens the editor on the config file at abs, as nyx setup's screen beside nyx view.
// An invalid file is reported as nyx setup reports it.
func openSetup(ctx context.Context, inv *invocation, abs string) (screen.Screen, error) {
	d := inv.d
	names, required := procedureNames(d.Procedures), requiredProcedures(d.Procedures)
	store := configedit.NewStore(configedit.StoreOptions{
		Path: abs, Env: d.Env,
		Sources: setupSources(d.Procedures), Procedures: setupProcedures(d.Procedures),
		SkipEntry:      func(name string) string { msg, _ := skipProblem(name, "", names, required); return msg },
		NoRefreshEntry: func(name string) string { return noRefreshProblem(name, names) },
		Getwd:          d.Getwd, NoFsync: d.NoFsync,
	})
	// Register all stored keys for redaction before any failure, including unknown sources
	// that setup does not display.
	seen := &secrets{inv: inv}
	held, _ := config.Load(nil, abs, d.Env) // include usable keys for redaction even when validation fails
	seen.add(held.KeyValues()...)
	keeper := newThreatKeeper(d)
	keeper.configPath = abs // the relay is read from the file as saved, which need not exist
	backend := setupBackend{
		Store: store, threatKeeper: keeper, completion: completionHint(d.Env),
		ghToken: d.GHToken, seen: seen,
	}
	m, err := setup.New(ctx, backend, setup.Options{
		Options:  inv.fullScreen(),
		Now:      func() time.Time { return d.Clock().In(d.Location) },
		OnSecret: func(v string) { seen.add(v) },
	})
	if fe, ok := errors.AsType[*setup.FileError](err); ok {
		return nil, &clierr.Error{Code: clierr.InvalidInput,
			Message: fmt.Sprintf("cannot edit %s: %s", fe.Path, strings.Join(fe.Problems, "; ")),
			Hint:    "fix the file by hand, or pass --config <file> to edit another",
			Input:   map[string][]string{"config": {fe.Path}}}
	}
	return m, err
}

// openViewFromSetup opens the viewer for V in nyx setup, on the results in the directory nyx
// setup runs from, or else in the output_dir the config file at abs saves.
func openViewFromSetup(ctx context.Context, inv *invocation, abs string) (screen.Screen, error) {
	cwd, err := inv.d.Getwd()
	var dirs []string
	if err == nil {
		dirs = append(dirs, cwd)
	}
	if s, err := config.Load(nil, abs, inv.d.Env); err == nil {
		out := s.OutputDir
		if !filepath.IsAbs(out) && cwd != "" {
			out = filepath.Join(cwd, out)
		}
		if !slices.Contains(dirs, out) {
			dirs = append(dirs, out)
		}
	}
	for _, dir := range dirs {
		if found, err := results.Find(dir); err == nil {
			return viewer.New(ctx, found, inv.viewerOptions()), nil
		}
	}
	return nil, fmt.Errorf("no nyx recon results in %s; give nyx view the directory that holds them", strings.Join(dirs, " or "))
}

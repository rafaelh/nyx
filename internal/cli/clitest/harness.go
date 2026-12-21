// Package clitest runs nyx commands in-process with isolated configuration, streams and loopback fixtures.
package clitest

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/ghauth"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/threatdata"
	"github.com/rafaelh/nyx/internal/threatdata/abusive"
	"github.com/rafaelh/nyx/internal/threatdata/spamhaus"
	tdt "github.com/rafaelh/nyx/internal/threatdata/threatdatatest"
)

// Harness drives cli.Execute in-process with fakes.
type Harness struct {
	T                        *testing.T
	OutputDir                string
	Procedures               []run.Procedure
	Files                    []output.File  // nil means the default files
	Signals                  chan os.Signal // nil means the run takes no signals
	StdoutTTY                bool
	StderrTTY                bool
	StdoutWidth, StderrWidth int // the terminal width each stream reports; 0 means none
	Loc                      *time.Location
	Egress                   egress.Options
	Now                      time.Time
	Version                  string
	Env                      map[string]string // the environment cli.Execute sees; see SetEnv
	file                     map[string]any    // what set has put in the default config file
	Stdin                    io.Reader         // nil means an empty one
	StdinTTY                 bool              // whether stdin is a terminal, as nyx setup asks
	Width, Height            int               // the window size nyx setup draws in; 0 means none
	CWD                      string            // the working directory nyx reports; "" means the process's
	GetwdPanicAfter          int               // when positive, the call of Getwd after this many panics, to force a panic in nyx setup
	GetwdCalls               atomic.Int32
	// Test threat data can replace either source, leaving the other empty. threatBuiltIn
	// overrides both; no override uses real embedded data.
	Abusive       *abusive.Snapshot
	Drop          *spamhaus.Lists
	ThreatBuiltIn *threatdata.BuiltIn
	GH            *FakeGH // nil means gh is not on the PATH; see UseGH
	// Executable is the path self-update replaces, as cli.Deps.Executable gives it. Nil means
	// nyx never updates itself.
	Executable func() (string, error)

	Stdout, Stderr bytes.Buffer
	// Screen, when set, takes the command's stdout as it is written, for a test that reads it
	// while the command runs; Stdout gets a copy of all it holds once the command ends.
	Screen *Screen
	rec    recorder // the events of the last call, as cli.Deps.Events delivers them

	dbMu sync.Mutex
	dbs  map[string]*sql.DB // state databases opened by OpenDB, by path

	Canaries *egresstest.Canaries
}

func New(t *testing.T, procedures ...run.Procedure) *Harness {
	t.Helper()
	// The run sees only this environment, never the process's, so a developer's shell cannot
	// change a result and tests can run in parallel.
	cfgHome := t.TempDir()
	env := map[string]string{"TERM": "xterm", "XDG_CONFIG_HOME": cfgHome, "HOME": cfgHome}
	// Create a default config to suppress setup hints except in tests explicitly exercising
	// them.
	if err := os.MkdirAll(filepath.Join(cfgHome, "nyx"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgHome, "nyx", "config.yaml"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h := &Harness{T: t, OutputDir: t.TempDir(), Procedures: procedures, Now: time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC), Loc: time.UTC, Env: env}

	h.Canaries = egresstest.NewCanaries(t)
	h.Egress = egress.Options{
		ResolverAddrs:  []string{h.Canaries.Resolver},
		DNSTimeout:     time.Second,
		ConnectTimeout: time.Second,
		BannerWait:     50 * time.Millisecond,
		HTTPTimeout:    3 * time.Second,
		PublicRanges:   egresstest.DocumentationRanges,
		// No port is intercepted: an invalid port fails the control check's dial at once.
		ControlDial: func(int) string { return "127.0.0.1:99999" },
	}
	return h
}

func (h *Harness) Deps() cli.Deps {
	var ghToken func(context.Context, config.Env) ghauth.Result
	if h.GH != nil {
		ghToken = h.GH.lookup
	}
	return cli.Deps{
		GHToken:       ghToken,
		Procedures:    h.Procedures,
		Files:         h.Files,
		Egress:        h.Egress,
		Stdout:        h.stdout(),
		Stderr:        &h.Stderr,
		StdoutIsTTY:   func() bool { return h.StdoutTTY },
		StderrIsTTY:   func() bool { return h.StderrTTY },
		StdoutWidth:   func() int { return h.StdoutWidth },
		StderrWidth:   func() int { return h.StderrWidth },
		Location:      h.Loc,
		Clock:         func() time.Time { return h.Now },
		Version:       h.Version,
		Signals:       h.Signals,
		Env:           h.environ(),
		NoFsync:       true,
		Events:        &h.rec,
		Stdin:         h.Stdin,
		StdinIsTTY:    func() bool { return h.StdinTTY },
		WindowSize:    func() (int, int) { return h.Width, h.Height },
		Getwd:         h.getwd,
		ThreatBuiltIn: h.builtInThreat(),
		Executable:    h.Executable,
	}
}

// builtInThreat dates unspecified empty lists yesterday so they are neither stale nor newer
// than test downloads.
func (h *Harness) builtInThreat() *threatdata.BuiltIn {
	if h.ThreatBuiltIn != nil {
		return h.ThreatBuiltIn
	}
	if h.Abusive == nil && h.Drop == nil {
		return nil
	}
	day := h.Now.Add(-24 * time.Hour)
	b := &threatdata.BuiltIn{Ipapi: *tdt.AbSnapshotOn(day.Format(time.DateOnly), day.Format(time.DateOnly), nil, nil),
		Spamhaus: *tdt.DropListsAt(h.T, day, nil, nil)}
	if h.Abusive != nil {
		b.Ipapi = *h.Abusive
	}
	if h.Drop != nil {
		b.Spamhaus = *h.Drop
	}
	return b
}

func (h *Harness) getwd() (string, error) {
	if n := h.GetwdCalls.Add(1); h.GetwdPanicAfter > 0 && int(n) > h.GetwdPanicAfter {
		panic("forced panic in Getwd")
	}
	if h.CWD != "" {
		return h.CWD, nil
	}
	return os.Getwd()
}

// Recon runs nyx recon with --output-dir pointing at the temp dir.
func (h *Harness) Recon(args ...string) int {
	return h.ReconContext(context.Background(), args...)
}

func (h *Harness) ReconContext(ctx context.Context, args ...string) int {
	h.T.Helper()
	return h.RunContext(ctx, append([]string{"recon", "--output-dir", h.OutputDir}, args...)...)
}

// Run runs nyx with exactly args, for the tests of the command tree
// itself: no command and no --output-dir are added.
func (h *Harness) Run(args ...string) int {
	h.T.Helper()
	return h.RunContext(context.Background(), args...)
}

func (h *Harness) RunContext(ctx context.Context, args ...string) int {
	h.T.Helper()
	h.ResetOutput()
	code := cli.Execute(ctx, args, h.Deps())
	if h.Screen != nil {
		h.Stdout.WriteString(h.Screen.String())
	}
	return code
}

// stdout is where the command's stdout goes: Screen when it is set, and Stdout otherwise.
func (h *Harness) stdout() io.Writer {
	if h.Screen != nil {
		return h.Screen
	}
	return &h.Stdout
}

// Screen is a command's stdout, safe to read while the command writes to it.
type Screen struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *Screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *Screen) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// ResetOutput starts a fresh capture for a call to cli.Execute.
func (h *Harness) ResetOutput() {
	h.Stdout.Reset()
	h.Stderr.Reset()
	h.rec.reset()
}

// Untouched fails if the call created anything under the output directory or
// reached a network canary.
func (h *Harness) Untouched() {
	h.T.Helper()
	if entries, err := os.ReadDir(h.OutputDir); err != nil {
		h.T.Errorf("cannot check the output directory: %v", err)
	} else if len(entries) != 0 {
		h.T.Errorf("the call created %d entries in the output directory", len(entries))
	}
	if h.Network() != 0 {
		h.T.Error("the call made network contact")
	}
}

func (h *Harness) Network() int32 {
	return h.Canaries.Hits()
}

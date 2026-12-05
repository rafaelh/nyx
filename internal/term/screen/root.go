package screen

import (
	"context"
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime/debug"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// Model is the model a Root runs.
type Model interface {
	// Init returns the command to start with, or nil.
	Init() tea.Cmd
	// Update handles a message and returns the next command, or nil.
	Update(msg tea.Msg) tea.Cmd
	// View is the frame and the cursor, or nil for none.
	View() (string, *tea.Cursor)
	// Scrub is applied to a recovered panic's text and stack.
	Scrub(s string) string
	// Status is what the terminal shows outside the frame, asked for after each message and
	// with each frame.
	Status() Status
}

// spinMsg asks the Root to redraw a busy frame.
type spinMsg struct{}

// panicMsg carries recovered panic text and a stack. Keeping text rather than the original
// value prevents later formatting from exposing a secret differently.
type panicMsg struct {
	text  string
	stack []byte
}

// Safe turns a panic in cmd into a message that the Root's Update panics with again, inside its
// recovery, since Bubble Tea's own catcher is turned off. The commands of a tea.Batch or
// tea.Sequence that cmd returns are made safe too, as Bubble Tea runs them without passing
// their message through Update.
func Safe(cmd tea.Cmd) tea.Cmd {
	if cmd == nil {
		return nil
	}
	return func() (msg tea.Msg) {
		defer func() {
			if r := recover(); r != nil {
				msg = panicMsg{text: fmt.Sprint(r), stack: debug.Stack()}
			}
		}()
		return safeCmds(cmd())
	}
}

// cmdType is the type of a tea.Cmd.
var cmdType = reflect.TypeFor[tea.Cmd]()

// safeCmds is msg with each command made safe when msg is a list of commands for Bubble Tea to
// run, such as a tea.BatchMsg or the unexported message of tea.Sequence, and msg otherwise.
func safeCmds(msg tea.Msg) tea.Msg {
	v := reflect.ValueOf(msg)
	if !v.IsValid() || v.Kind() != reflect.Slice || v.Type().Elem() != cmdType {
		return msg
	}
	out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
	for i := range v.Len() {
		c, _ := reflect.TypeAssert[tea.Cmd](v.Index(i))
		out.Index(i).Set(reflect.ValueOf(Safe(c)))
	}
	return out.Interface()
}

// guard lets the root's panic handling stop the Program.
type guard struct {
	// kill ends the Program and restores the terminal; nil until the Program exists.
	kill func()
	// panicErr is the first panic the root recovered.
	panicErr *clierr.PanicError
}

// Root runs a Model so that a panic in it, or in a command it returns, stops the Program,
// restores the terminal and is returned through Run.
type Root struct {
	nativeSelection bool
	width           int
	// spinning is a spinMsg on its way, so that a busy model has one redraw pending at a time.
	spinning bool
	m        Model
	g        *guard
}

// NewRoot is a Root that runs m.
func NewRoot(m Model) *Root { return &Root{m: m, g: &guard{}} }

// Err is the first panic the root recovered, or nil.
func (r *Root) Err() *clierr.PanicError { return r.g.panicErr }

// ScrubbedPanic is a panic's text and stack as a *clierr.PanicError, each passed through scrub.
// A nil scrub changes nothing, for a panic before there is a model to scrub with. A scrub that
// panics leaves neither, since the text it was given may hold a secret.
func ScrubbedPanic(scrub func(string) string, text string, stack []byte) (pe *clierr.PanicError) {
	if scrub != nil {
		defer func() {
			if recover() != nil {
				pe = &clierr.PanicError{Value: "panic while scrubbing a panic"}
			}
		}()
		text, stack = scrub(text), []byte(scrub(string(stack)))
	}
	return &clierr.PanicError{Value: text, Stack: stack}
}

// fail scrubs panic details through the model and stops the Program.
func (r *Root) fail(text string, stack []byte) {
	if r.g.panicErr == nil {
		var scrub func(string) string
		if r.m != nil {
			scrub = r.m.Scrub
		}
		r.g.panicErr = ScrubbedPanic(scrub, text, stack)
	}
	if r.g.kill != nil {
		r.g.kill()
	}
}

// caught handles a recovered panic from a deferred wrapper.
func (r *Root) caught(v any) {
	if pm, ok := v.(panicMsg); ok {
		r.fail(pm.text, pm.stack)
		return
	}
	r.fail(fmt.Sprint(v), debug.Stack())
}

// Init implements tea.Model: it is the model's Init, made safe, and a redraw when the model starts
// busy.
func (r *Root) Init() (cmd tea.Cmd) {
	defer func() {
		if v := recover(); v != nil {
			r.caught(v)
			cmd = tea.Quit
		}
	}()
	return tea.Batch(Safe(r.m.Init()), r.spin())
}

// spin is a redraw after spinEvery while the model is busy and none is pending, or nil.
func (r *Root) spin() tea.Cmd {
	if r.spinning || !r.m.Status().Busy {
		return nil
	}
	r.spinning = true
	return tea.Tick(spinEvery, func(time.Time) tea.Msg { return spinMsg{} })
}

// Update implements tea.Model.
func (r *Root) Update(msg tea.Msg) (next tea.Model, cmd tea.Cmd) {
	defer func() {
		if v := recover(); v != nil {
			r.caught(v)
			next, cmd = r, tea.Quit
		}
	}()
	if pm, ok := msg.(panicMsg); ok {
		panic(pm)
	}
	switch event := msg.(type) {
	case spinMsg:
		// The frame is drawn again after every message; this one only asks for that.
		r.spinning = false
		return r, r.spin()
	case tea.WindowSizeMsg:
		r.width = event.Width
	case tea.KeyPressMsg:
		if event.Code == tea.KeyF2 && event.Mod == 0 {
			r.nativeSelection = !r.nativeSelection
			return r, nil
		}
	case tea.MouseMsg:
		if r.nativeSelection {
			return r, nil
		}
	}
	return r, tea.Batch(Safe(r.m.Update(msg)), r.spin())
}

// View implements tea.Model.
func (r *Root) View() (v tea.View) {
	defer func() {
		if p := recover(); p != nil {
			r.caught(p)
			v = tea.NewView("")
			v.AltScreen = true
		}
	}()
	content, cursor := r.m.View()
	st := r.m.Status()
	v = tea.NewView(content)
	v.AltScreen = true
	v.Cursor = cursor
	v.ReportFocus = true
	v.WindowTitle = sanitize.Squash(st.Title)
	if st.Progress {
		v.ProgressBar = tea.NewProgressBar(tea.ProgressBarIndeterminate, 0)
	}
	switch {
	case r.nativeSelection:
		const hint = "Drag to select text. F2 resumes mouse controls."
		if i := strings.LastIndexByte(content, '\n'); i >= 0 && r.width >= len(hint) {
			v.Content = content[:i+1] + hint
		}
	case st.Motion:
		v.MouseMode = tea.MouseModeAllMotion
	default:
		v.MouseMode = tea.MouseModeCellMotion
	}
	return v
}

// pushTitle and popTitle save the terminal's window title on its title stack and restore it
// (XTWINOPS 22 and 23).
const (
	pushTitle = "\x1b[22;0t"
	popTitle  = "\x1b[23;0t"
)

// Options are the terminal a Program runs on.
type Options struct {
	In  io.Reader // the terminal's input
	Out io.Writer // the terminal's output; nil leaves Bubble Tea's default
	Env []string  // the environment the Program reads TERM and the like from; nil leaves the default
	// Depth is the colour depth nyx detected for stdout.
	Depth palette.Depth
	// Width and Height, when both are positive, are the window size to start with.
	Width, Height int
	// OnProgram receives a thread-safe kill, which stops the Program and restores the
	// terminal, before the Program starts.
	OnProgram func(kill func())
}

// Run runs m on the terminal o describes, until it quits or ctx ends. A recovered panic is
// returned first, as a *clierr.PanicError.
func Run(ctx context.Context, m Model, o Options) error {
	opts := []tea.ProgramOption{
		tea.WithInput(o.In),
		tea.WithContext(ctx),
		tea.WithoutSignalHandler(),
		tea.WithoutCatchPanics(),
		tea.WithColorProfile(Profile(o.Depth)),
	}
	if o.Out != nil {
		opts = append(opts, tea.WithOutput(o.Out))
	}
	if o.Env != nil {
		opts = append(opts, tea.WithEnvironment(o.Env))
	}
	if o.Width > 0 && o.Height > 0 {
		opts = append(opts, tea.WithWindowSize(o.Width, o.Height))
	}
	r := NewRoot(m)
	p := tea.NewProgram(r, opts...)
	r.g.kill = p.Kill
	if o.OnProgram != nil {
		o.OnProgram(p.Kill)
	}
	// Bubble Tea clears a title it set when it stops. Terminals with a title stack get the
	// title from before the Program back; others ignore both sequences.
	out := o.Out
	if out == nil {
		out = os.Stdout
	}
	_, _ = io.WriteString(out, pushTitle)
	_, err := p.Run()
	_, _ = io.WriteString(out, popTitle)
	if pe := r.Err(); pe != nil {
		return pe
	}
	return err
}

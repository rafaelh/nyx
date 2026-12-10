package screen

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/term/palette"
)

// hidden is text a fake model's Scrub masks, standing in for setup's keys.
const hidden = "Hk4TqW9zLm2Rx7Ns"

// fakeModel is a Model whose behaviour each test sets.
type fakeModel struct {
	mu      sync.Mutex
	initFn  func() tea.Cmd
	view    string
	cursor  *tea.Cursor
	updates []tea.Msg
	update  func(tea.Msg) tea.Cmd
	status  Status
}

func (f *fakeModel) Init() tea.Cmd {
	if f.initFn != nil {
		return f.initFn()
	}
	return nil
}

func (f *fakeModel) Update(msg tea.Msg) tea.Cmd {
	f.mu.Lock()
	f.updates = append(f.updates, msg)
	fn := f.update
	f.mu.Unlock()
	if fn != nil {
		return fn(msg)
	}
	return nil
}

func (f *fakeModel) View() (string, *tea.Cursor) {
	return f.view, f.cursor
}

func (f *fakeModel) Status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

// setStatus makes Status give st.
func (f *fakeModel) setStatus(st Status) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = st
}

// Scrub masks hidden, as setup masks its keys.
func (f *fakeModel) Scrub(s string) string { return strings.ReplaceAll(s, hidden, "[masked]") }

// received is every message Update was given.
func (f *fakeModel) received() []tea.Msg {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]tea.Msg(nil), f.updates...)
}

// leakyModel panics in View with text and a stack that both name hidden's stand-in.
type leakyModel struct{ fakeModel }

func (l *leakyModel) View() (string, *tea.Cursor) { panic("drawing with " + hidden) }

// Scrub masks hidden and the type's own name, which the stack holds.
func (l *leakyModel) Scrub(s string) string {
	return strings.ReplaceAll(l.fakeModel.Scrub(s), "leakyModel", "[masked]")
}

// isQuit reports whether cmd is tea.Quit.
func isQuit(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	_, ok := cmd().(tea.QuitMsg)
	return ok
}

func TestRoot_APanicInViewIsRecovered(t *testing.T) {
	t.Parallel()
	killed := false
	r := &Root{kill: func() { killed = true }} // exercise panic recovery before a model exists
	v := r.View()
	if r.panicErr == nil || !killed {
		t.Fatalf("panic %v killed %v", r.panicErr, killed)
	}
	if !v.AltScreen || v.Content != "" {
		t.Errorf("the view after a panic is %q, alt screen %v; want empty, on the alternate screen", v.Content, v.AltScreen)
	}
}

func TestRoot_APanicsTextAndStackAreScrubbed(t *testing.T) {
	t.Parallel()
	killed := false
	r := &Root{m: &leakyModel{}, kill: func() { killed = true }}
	_ = r.View()
	pe := r.panicErr
	if pe == nil || !killed {
		t.Fatalf("panic %v killed %v", pe, killed)
	}
	text := pe.Error() + " " + string(pe.Stack)
	if strings.Contains(text, hidden) || strings.Contains(text, "leakyModel") {
		t.Errorf("the panic is not scrubbed:\n%s", text)
	}
	if !strings.Contains(pe.Error(), "drawing with [masked]") {
		t.Errorf("the panic's own text is lost: %v", pe)
	}
	if !strings.Contains(string(pe.Stack), "[masked]") {
		t.Errorf("the panic's stack is not kept, scrubbed:\n%s", pe.Stack)
	}
}

func TestSafe_ACommandsPanicBecomesAMessageThatRepanicsInUpdate(t *testing.T) {
	t.Parallel()
	cmd := safe(func() tea.Msg { panic("inside the command " + hidden) })
	if cmd == nil {
		t.Fatal("safe dropped the command")
	}
	msg := cmd()
	if msg == nil {
		t.Fatal("the command's panic gave no message")
	}
	m := &fakeModel{}
	r := &Root{m: m}
	next, quit := r.Update(msg)
	if r.panicErr == nil || !strings.Contains(r.panicErr.Error(), "inside the command") {
		t.Fatalf("panic = %v", r.panicErr)
	}
	if strings.Contains(r.panicErr.Error(), hidden) {
		t.Errorf("the command's panic is not scrubbed: %v", r.panicErr)
	}
	if next != r || !isQuit(quit) {
		t.Errorf("Update after a panic returned %v and a command that is not tea.Quit", next)
	}
	if got := m.received(); len(got) != 0 {
		t.Errorf("the model was given the panic's message: %v", got)
	}
	if safe(nil) != nil {
		t.Error("safe(nil) is not nil")
	}
}

func TestSafe_ACommandThatDoesNotPanicGivesItsMessage(t *testing.T) {
	t.Parallel()
	type done struct{ n int }
	cmd := safe(func() tea.Msg { return done{7} })
	if cmd == nil {
		t.Fatal("safe dropped the command")
	}
	if got := cmd(); got != (done{7}) {
		t.Errorf("the command gave %v, want done{7}", got)
	}
}

func TestSafe_ACommandInABatchOrSequenceIsMadeSafe(t *testing.T) {
	t.Parallel()
	boom := func() tea.Msg { panic("inside the batch") }
	calm := func() tea.Msg { return "calm" }
	for name, group := range map[string]tea.Cmd{
		"batch":    tea.Batch(calm, boom),
		"sequence": tea.Sequence(calm, boom),
		"nested":   tea.Batch(calm, tea.Sequence(calm, boom)),
	} {
		var panics int
		var run func(msg tea.Msg)
		run = func(msg tea.Msg) {
			if _, ok := msg.(panicMsg); ok {
				panics++
				return
			}
			v := reflect.ValueOf(msg)
			if v.Kind() != reflect.Slice {
				return
			}
			for i := range v.Len() {
				if c, _ := reflect.TypeAssert[tea.Cmd](v.Index(i)); c != nil {
					run(c())
				}
			}
		}
		run(safe(group)())
		if panics != 1 {
			t.Errorf("%s: %d commands gave a panic message, want 1", name, panics)
		}
	}
}

func TestRoot_ThePanicKeptIsTheFirst(t *testing.T) {
	t.Parallel()
	r := &Root{m: &fakeModel{update: func(msg tea.Msg) tea.Cmd { panic(msg) }}}
	r.Update("first")
	first := r.panicErr
	r.Update("second")
	if first == nil || r.panicErr != first || !strings.Contains(first.Error(), "first") {
		t.Errorf("panicErr = %v after two panics, want the first, %v", r.panicErr, first)
	}
}

func TestRoot_UpdateGivesTheModelEachMessageAndMakesItsCommandSafe(t *testing.T) {
	t.Parallel()
	m := &fakeModel{update: func(msg tea.Msg) tea.Cmd {
		if msg == "boom" {
			return func() tea.Msg { panic("the model's command") }
		}
		return nil
	}}
	r := NewRoot(m)
	if r == nil {
		t.Fatal("NewRoot returned nil")
	}
	next, cmd := r.Update("boom")
	if next != r {
		t.Errorf("Update returned %v, want the root", next)
	}
	if got := m.received(); len(got) != 1 || got[0] != "boom" {
		t.Errorf("the model received %v, want [boom]", got)
	}
	if cmd == nil {
		t.Fatal("Update dropped the model's command")
	}
	r.Update(cmd())
	if r.panicErr == nil || !strings.Contains(r.panicErr.Error(), "the model's command") {
		t.Errorf("the command's panic did not reach the root: %v", r.panicErr)
	}
	if _, cmd := r.Update("calm"); cmd != nil {
		t.Error("a model that returns no command gets one")
	}
}

func TestRoot_InitRunsTheModelsInitSafely(t *testing.T) {
	t.Parallel()
	m := &fakeModel{initFn: func() tea.Cmd { return func() tea.Msg { panic("starting") } }}
	r := NewRoot(m)
	if r == nil {
		t.Fatal("NewRoot returned nil")
	}
	cmd := r.Init()
	if cmd == nil {
		t.Fatal("Init dropped the model's command")
	}
	r.Update(cmd())
	if r.panicErr == nil || !strings.Contains(r.panicErr.Error(), "starting") {
		t.Errorf("the panic in Init's command did not reach the root: %v", r.panicErr)
	}
	if NewRoot(&fakeModel{}).Init() != nil {
		t.Error("a model whose Init returns nothing gets a command")
	}
}

func TestRoot_ViewIsTheModelsOnTheAlternateScreen(t *testing.T) {
	t.Parallel()
	cur := tea.NewCursor(4, 2)
	r := NewRoot(&fakeModel{view: "line one\nline two", cursor: cur})
	if r == nil {
		t.Fatal("NewRoot returned nil")
	}
	v := r.View()
	if v.Content != "line one\nline two" || !v.AltScreen || v.Cursor != cur {
		t.Errorf("View = %q, alt screen %v, cursor %v; want the model's content and cursor on the alternate screen", v.Content, v.AltScreen, v.Cursor)
	}
	if r.panicErr != nil {
		t.Errorf("panicErr = %v with no panic", r.panicErr)
	}
}

// syncBuffer lets the Program write while the test reads.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// session is Run in the background, fed through a pipe.
type session struct {
	t      *testing.T
	in     *io.PipeWriter
	out    *syncBuffer
	done   chan error
	cancel context.CancelFunc
	kill   func()
}

// quitter quits on q, panics on p, and draws its text in red.
func quitter() *fakeModel {
	return &fakeModel{
		view: "\x1b[31mred text\x1b[0m from the model",
		update: func(msg tea.Msg) tea.Cmd {
			k, ok := msg.(tea.KeyPressMsg)
			switch {
			case !ok:
			case k.String() == "q":
				return tea.Quit
			case k.String() == "p":
				panic("pressed p with " + hidden)
			}
			return nil
		},
	}
}

func startRun(t *testing.T, m Model, depth palette.Depth) *session {
	t.Helper()
	pr, pw := io.Pipe()
	s := &session{t: t, in: pw, out: &syncBuffer{}, done: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	t.Cleanup(func() { cancel(); pw.Close(); pr.Close() })
	var once sync.Once
	kill := make(chan func(), 1)
	o := Options{
		In: pr, Out: s.out, Env: []string{"TERM=xterm-256color"}, Depth: depth,
		Width: 80, Height: 24,
		OnProgram: func(k func()) { once.Do(func() { kill <- k }) },
	}
	go func() { s.done <- Run(ctx, m, o) }()
	select {
	case s.kill = <-kill:
	case err := <-s.done:
		t.Fatalf("Run returned %v without calling OnProgram", err)
	case <-time.After(10 * time.Second):
		t.Fatal("OnProgram was not called")
	}
	return s
}

func (s *session) send(text string) {
	s.t.Helper()
	if _, err := io.WriteString(s.in, text); err != nil {
		s.t.Fatalf("write input: %v", err)
	}
}

func (s *session) waitOut(sub string) {
	s.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(s.out.String(), sub) {
		if time.Now().After(deadline) {
			s.t.Fatalf("timed out waiting for %q in the output:\n%q", sub, s.out.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (s *session) result() error {
	s.t.Helper()
	select {
	case err := <-s.done:
		return err
	case <-time.After(10 * time.Second):
		s.t.Fatalf("Run did not return; output:\n%q", s.out.String())
		return nil
	}
}

func TestRun_AQuitEndsTheProgramAndLeavesTheAlternateScreen(t *testing.T) {
	t.Parallel()
	s := startRun(t, quitter(), palette.TrueColor)
	s.waitOut("from the model")
	s.send("q")
	if err := s.result(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	out := s.out.String()
	if !strings.Contains(out, "\x1b[?1049h") || !strings.Contains(out, "\x1b[?1049l") {
		t.Errorf("the alternate screen is not entered and left:\n%q", out)
	}
}

func TestProfile_MapsEachDepthToTheProgramsProfile(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		d    palette.Depth
		want colorprofile.Profile
	}{
		{palette.None, colorprofile.Ascii},
		{palette.Color16, colorprofile.ANSI},
		{palette.Color256, colorprofile.ANSI256},
		{palette.TrueColor, colorprofile.TrueColor},
	} {
		if got := profile(tt.d); got != tt.want {
			t.Errorf("profile(%d) = %v, want %v", tt.d, got, tt.want)
		}
	}
}

func TestRun_TheDepthSetsTheColourProfile(t *testing.T) {
	t.Parallel()
	plain := startRun(t, quitter(), palette.None)
	plain.waitOut("from the model")
	plain.send("q")
	if err := plain.result(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out := plain.out.String(); strings.Contains(out, "31m") {
		t.Errorf("at no colour, the model's red is drawn:\n%q", out)
	}
	colour := startRun(t, quitter(), palette.Color16)
	colour.waitOut("from the model")
	colour.send("q")
	if err := colour.result(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out := colour.out.String(); !strings.Contains(out, "31m") {
		t.Errorf("at 16 colours, the model's red is not drawn:\n%q", out)
	}
}

func TestRun_APanicIsReturnedScrubbedWithTheTerminalRestored(t *testing.T) {
	t.Parallel()
	s := startRun(t, quitter(), palette.None)
	s.waitOut("from the model")
	s.send("p")
	err := s.result()
	pe, ok := errors.AsType[*clierr.PanicError](err)
	if !ok {
		t.Fatalf("Run returned %v, want a *clierr.PanicError", err)
	}
	if !strings.Contains(err.Error(), "pressed p with [masked]") || strings.Contains(err.Error()+string(pe.Stack), hidden) {
		t.Errorf("the panic is not returned scrubbed: %v", err)
	}
	out := s.out.String()
	if i := strings.LastIndex(out, "\x1b[?1049"); i < 0 || !strings.HasPrefix(out[i:], "\x1b[?1049l") {
		t.Errorf("the alternate screen was not left after the panic:\n%q", out)
	}
}

func TestRun_AContextCancelEndsTheProgramWithTheContextError(t *testing.T) {
	t.Parallel()
	s := startRun(t, quitter(), palette.None)
	s.waitOut("from the model")
	s.cancel()
	if err := s.result(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v, want an error wrapping context.Canceled", err)
	}
	if !strings.Contains(s.out.String(), "\x1b[?1049l") {
		t.Error("the alternate screen was not left")
	}
}

func TestRun_OnProgramGivesAKillThatRestoresTheTerminal(t *testing.T) {
	t.Parallel()
	s := startRun(t, quitter(), palette.None)
	s.waitOut("from the model")
	go s.kill()
	if err := s.result(); !errors.Is(err, tea.ErrProgramKilled) {
		t.Errorf("Run returned %v, want ErrProgramKilled", err)
	}
	if !strings.Contains(s.out.String(), "\x1b[?1049l") {
		t.Error("the alternate screen was not left")
	}
}

func TestRun_TheWindowSizeReachesTheModel(t *testing.T) {
	t.Parallel()
	m := quitter()
	s := startRun(t, m, palette.None)
	s.waitOut("from the model")
	s.send("q")
	if err := s.result(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, msg := range m.received() {
		if ws, ok := msg.(tea.WindowSizeMsg); ok && ws.Width == 80 && ws.Height == 24 {
			return
		}
	}
	t.Errorf("the model was not given the 80×24 window size: %v", m.received())
}

// A model's Status.Motion asks for every mouse movement in place of drags only.
func TestRootMotion(t *testing.T) {
	t.Parallel()
	m := &fakeModel{view: "body"}
	r := NewRoot(m)
	m.setStatus(Status{Motion: true})
	if got := r.View().MouseMode; got != tea.MouseModeAllMotion {
		t.Errorf("MouseMode = %v with Motion, want all motion", got)
	}
	m.setStatus(Status{})
	if got := r.View().MouseMode; got != tea.MouseModeCellMotion {
		t.Errorf("MouseMode = %v without Motion, want cell motion", got)
	}
}

func TestRootNativeSelection(t *testing.T) {
	t.Parallel()
	m := &fakeModel{view: "body\nfooter"}
	r := NewRoot(m)
	r.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	if r.View().MouseMode != tea.MouseModeCellMotion {
		t.Fatal("mouse disabled at startup")
	}
	toggle := tea.KeyPressMsg{Code: tea.KeyF2}
	click := tea.MouseClickMsg{Button: tea.MouseLeft}
	r.Update(toggle)
	r.Update(click)
	if v := r.View(); v.MouseMode != tea.MouseModeNone || !strings.Contains(v.Content, "F2 resumes") {
		t.Fatalf("selection view = %+v", v)
	}
	if len(m.received()) != 1 {
		t.Fatal("selection input reached model")
	}
	r.Update(toggle)
	r.Update(click)
	if v := r.View(); v.MouseMode != tea.MouseModeCellMotion || v.Content != m.view || len(m.received()) != 2 {
		t.Fatal("mouse controls did not resume")
	}
}

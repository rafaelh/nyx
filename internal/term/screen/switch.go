package screen

import (
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
)

// Screen is a Model with work of its own, such as a request under way, to stop when the Program
// ends.
type Screen interface {
	Model
	// Stop cancels the screen's work. It may be called more than once.
	Stop()
}

// Unsaved is a Screen that holds work that quitting would lose.
type Unsaved interface {
	// Unsaved reports whether there is such work.
	Unsaved() bool
}

// SwitchMsg asks the Switcher a screen runs under to show its other screen.
type SwitchMsg struct{}

// Switch is the command a screen returns to show the other screen.
func Switch() tea.Msg { return SwitchMsg{} }

// QuitMsg asks the Switcher a screen runs under to end the Program. When the screen not shown has
// unsaved work, the Switcher shows it instead and passes the QuitMsg on, for it to ask about that
// work.
type QuitMsg struct{}

// Quit is the command a screen under a Switcher returns to quit.
func Quit() tea.Msg { return QuitMsg{} }

// SwitchFailedMsg tells the screen shown that its other screen could not be opened.
type SwitchFailedMsg struct{ Err error }

// BannerMsg gives every screen under a Switcher a message to draw on its rule row, such as news
// of an update. Each screen draws the last one it was given until the Program ends, and the
// Switcher gives the last one to a screen it opens later.
type BannerMsg struct{ Banner Line }

// Switcher runs two screens in one Program, showing one at a time, so that each keeps its state
// while the other is shown. The second is opened when it is first asked for. Keys, the mouse,
// pastes and focus go to the screen shown; the window's size goes to both, and so does any other
// message, which only the screen whose command sent it knows. The window's size and the last
// BannerMsg are also given to the second screen when it opens.
type Switcher struct {
	screens    [2]Screen
	open       func() (Screen, error)
	background tea.Cmd
	shown      int
	size       *tea.WindowSizeMsg
	banner     *BannerMsg // the last, for a screen opened after it
	blurred    bool
}

// NewSwitcher shows first, and opens the other screen with open when it is asked for. background,
// when not nil, is a command Init starts beside first's, such as one that waits for a BannerMsg.
func NewSwitcher(first Screen, open func() (Screen, error), background tea.Cmd) *Switcher {
	return &Switcher{screens: [2]Screen{first}, open: open, background: background}
}

func (s *Switcher) cur() Screen { return s.screens[s.shown] }

// Init implements Model.
func (s *Switcher) Init() tea.Cmd { return tea.Batch(s.cur().Init(), s.background) }

// Update implements Model.
func (s *Switcher) Update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case SwitchMsg:
		return s.toggle()
	case QuitMsg:
		other := s.screens[1-s.shown]
		if u, ok := other.(Unsaved); ok && u.Unsaved() {
			return tea.Batch(s.toggle(), other.Update(msg))
		}
		return tea.Quit
	case tea.WindowSizeMsg:
		s.size = &msg
		return s.all(msg)
	case BannerMsg:
		s.banner = &msg
		return s.all(msg)
	case tea.FocusMsg:
		s.blurred = false
		return s.cur().Update(msg)
	case tea.BlurMsg:
		s.blurred = true
		return s.cur().Update(msg)
	case tea.KeyMsg, tea.MouseMsg, tea.PasteMsg, tea.PasteStartMsg, tea.PasteEndMsg:
		return s.cur().Update(msg)
	}
	return s.all(msg)
}

// all passes msg to each screen that is open.
func (s *Switcher) all(msg tea.Msg) tea.Cmd {
	var cmds []tea.Cmd
	for _, sc := range s.screens {
		if sc != nil {
			cmds = append(cmds, sc.Update(msg))
		}
	}
	return tea.Batch(cmds...)
}

// toggle shows the other screen, opening it the first time. The screen left loses focus, and the
// one shown gains it unless the terminal has lost it. A screen that cannot be opened is reported to
// the screen shown, which stays.
func (s *Switcher) toggle() tea.Cmd {
	var cmds []tea.Cmd
	next := 1 - s.shown
	if s.screens[next] == nil {
		sc, err := s.open()
		if err != nil {
			return s.cur().Update(SwitchFailedMsg{Err: err})
		}
		s.screens[next] = sc
		cmds = append(cmds, sc.Init())
		if s.size != nil {
			cmds = append(cmds, sc.Update(*s.size))
		}
		if s.banner != nil {
			cmds = append(cmds, sc.Update(*s.banner))
		}
	}
	cmds = append(cmds, s.cur().Update(tea.BlurMsg{}))
	s.shown = next
	if !s.blurred {
		cmds = append(cmds, s.cur().Update(tea.FocusMsg{}))
	}
	return tea.Batch(cmds...)
}

// View implements Model.
func (s *Switcher) View() (string, *tea.Cursor) { return s.cur().View() }

// Scrub implements Model: it is each open screen's Scrub in turn.
func (s *Switcher) Scrub(text string) string {
	for _, sc := range s.screens {
		if sc != nil {
			text = sc.Scrub(text)
		}
	}
	return text
}

// Status implements Model: the status of the screen shown.
func (s *Switcher) Status() Status { return s.cur().Status() }

// Stop stops each screen that is open.
func (s *Switcher) Stop() {
	for _, sc := range s.screens {
		if sc != nil {
			sc.Stop()
		}
	}
}

// SwitchButton is the tab row's last item, at its right: the key that shows the other screen,
// then that screen's name, as the footer gives a key and what it does.
func SwitchButton(d palette.Depth, key, name string) Line {
	return Line{Paint(d, RoleKey, key), Plain(" "), Paint(d, RoleNameDim, name)}
}

// WithButton is the tab row l with button at its right end, after end, which RightAlign would put
// there alone, and the column the button starts at. A row too narrow for the button has end
// alone, and the column is -1.
func WithButton(l Line, end layout.Span, button Line, w int) (Line, int) {
	if len(button) == 0 {
		return RightAlign(l, end, w), -1
	}
	right := button
	if end.Text != "" {
		right = append(Line{end, Plain("  ")}, button...)
	}
	gap := w - l.Width() - right.Width()
	if gap < 1 {
		return RightAlign(l, end, w), -1
	}
	return append(append(l, Plain(strings.Repeat(" ", gap))), right...), w - button.Width()
}

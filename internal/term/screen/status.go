package screen

import "time"

// Status is what a Model shows outside its frame.
type Status struct {
	// Title is the terminal window's title while the Program runs. "" sets none, and clears a
	// title set before it.
	Title string
	// Busy is work under way that the frame draws a Spinner for. The Root redraws the frame every
	// spinEvery while it is busy, so that the spinner turns.
	Busy bool
	// Progress shows the terminal's indeterminate progress indicator, for work the user waits on.
	// Terminals without one ignore it.
	Progress bool
	// Motion asks the terminal to report every mouse movement, not only drags, so that a move
	// can dismiss a passing message. It is off otherwise, as each report redraws the frame.
	Motion bool
}

// spinEvery is how often a busy frame is redrawn and its Spinner turns.
const spinEvery = 100 * time.Millisecond

// spinFrames are the Spinner's frames, in order, each one cell wide.
var spinFrames = [...]string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// Spinner is the spinner's frame at now. Each redraw of a busy frame finds it turned on, and a
// fixed clock always draws the same frame.
func Spinner(now time.Time) string {
	n := int64(len(spinFrames))
	return spinFrames[(now.UnixMilli()/spinEvery.Milliseconds()%n+n)%n]
}

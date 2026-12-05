package screen

// Move is where the movement key s takes a selection at index at, in a list that a page key moves
// page indexes at a time. The index is clamped to 0 through last, and so is at itself when s is
// not a movement key, which ok reports. It is 0 when last is negative, for an empty list.
func Move(s string, at, last, page int) (to int, ok bool) {
	ok = true
	switch s {
	case "down", "j":
		at++
	case "up", "k":
		at--
	case "pgdown":
		at += page
	case "pgup":
		at -= page
	case "home":
		at = 0
	case "end":
		at = last
	default:
		ok = false
	}
	return max(0, min(at, last)), ok
}

// Page is how many lines a page key moves in a body of room lines: one fewer, so a line stays in
// view, and at least one.
func Page(room int) int { return max(room-1, 1) }

// Scroll is the top line of a body of room lines over n lines, kept in range and moved only as
// far as it must to show line at. A negative at is no line to show.
func Scroll(top, at, n, room int) int {
	top = max(0, min(top, n-room))
	switch {
	case at < 0:
	case at < top:
		top = at
	case at >= top+room:
		top = at - room + 1
	}
	return top
}

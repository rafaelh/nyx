package screen

import (
	"fmt"
	"strings"
	"unicode"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// bullet masks each typed key rune.
const bullet = "•"

// Field preserves typed or pasted runes in a one-line buffer. Secrets display as bullets;
// ordinary text passes through sanitize.Line for display.
type Field struct {
	buf    []rune
	cur    int
	secret bool
}

// NewField returns a field holding text, with the cursor at its end.
func NewField(secret bool, text string) *Field {
	f := &Field{secret: secret, buf: []rune(text)}
	f.cur = len(f.buf)
	return f
}

// Text returns the input runes as they were typed.
func (f *Field) Text() string { return string(f.buf) }

// Insert puts s at the cursor.
func (f *Field) Insert(s string) {
	in := []rune(s)
	f.buf = append(f.buf[:f.cur], append(in, f.buf[f.cur:]...)...)
	f.cur += len(in)
}

// Press handles recognised editing keys and reports whether it consumed the key.
func (f *Field) Press(name string) bool {
	switch name {
	case "left":
		f.cur = max(f.cur-1, 0)
	case "right":
		f.cur = min(f.cur+1, len(f.buf))
	case "home", "ctrl+a":
		f.cur = 0
	case "end", "ctrl+e":
		f.cur = len(f.buf)
	case "backspace":
		if f.cur > 0 {
			f.buf = append(f.buf[:f.cur-1], f.buf[f.cur:]...)
			f.cur--
		}
	case "delete":
		if f.cur < len(f.buf) {
			f.buf = append(f.buf[:f.cur], f.buf[f.cur+1:]...)
		}
	case "ctrl+u":
		f.buf, f.cur = nil, 0
	default:
		return false
	}
	return true
}

// Format hides field text because the buffer may contain a secret.
func (f Field) Format(s fmt.State, _ rune) {
	fmt.Fprintf(s, "field{%d runes}", len(f.buf))
}

// cell describes one displayed rune.
type cell struct {
	s string
	w int
}

// cells measures displayed input runes.
func (f *Field) cells() []cell {
	out := make([]cell, len(f.buf))
	for i, r := range f.buf {
		s := bullet
		if !f.secret {
			s = sanitize.Line(string(r))
		}
		out[i] = cell{s, layout.Measure(s)}
	}
	return out
}

// View scrolls text to keep the cursor visible within width cells, returning the cursor's cell
// offset.
func (f *Field) View(width int) (string, int) {
	cells := f.cells()
	// One cell stays free after the text for the cursor.
	room := max(width-1, 1)
	start, before := 0, cellWidth(cells[:f.cur])
	for start < f.cur && before > room-1 {
		before -= cells[start].w
		start++
	}
	var sb strings.Builder
	used, cursor := 0, 0
	for i := start; i < len(cells); i++ {
		if i == f.cur {
			cursor = used
		}
		if used+cells[i].w > room {
			break
		}
		sb.WriteString(cells[i].s)
		used += cells[i].w
	}
	if f.cur >= len(cells) {
		cursor = used
	}
	return sb.String(), cursor
}

func cellWidth(cs []cell) int {
	w := 0
	for _, c := range cs {
		w += c.w
	}
	return w
}

// Key inserts the text of a printable key, or handles an editing key, and reports whether it took
// the key.
func (f *Field) Key(k tea.KeyPressMsg) bool {
	if text := typedText(k); text != "" {
		f.Insert(text)
		return true
	}
	return f.Press(k.String())
}

// typedText separates entered text from editing commands: the text of a printable key pressed
// with no ctrl or alt, or "" for any other key.
func typedText(k tea.KeyPressMsg) string {
	key := k.Key()
	if key.Mod&(tea.ModCtrl|tea.ModAlt) != 0 || key.Text == "" {
		return ""
	}
	if strings.ContainsFunc(key.Text, unicode.IsControl) {
		return ""
	}
	return key.Text
}

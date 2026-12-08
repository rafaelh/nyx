package screen_test

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
)

// press gives the area each named key, failing when it does not take one.
func press(t *testing.T, a *screen.Area, keys ...string) {
	t.Helper()
	for _, k := range keys {
		if !a.Key(screentest.Key(k)) {
			t.Errorf("the area did not take %q", k)
		}
	}
}

// wantText fails when the area's text is not want.
func wantText(t *testing.T, a *screen.Area, want string) {
	t.Helper()
	if got := a.Text(); got != want {
		t.Errorf("text = %q, want %q", got, want)
	}
}

// wantCursor fails when the cursor is not at cell x of row y.
func wantCursor(t *testing.T, a *screen.Area, x, y int) {
	t.Helper()
	if gx, gy := a.Cursor(); gx != x || gy != y {
		t.Errorf("cursor = (%d, %d), want (%d, %d)", gx, gy, x, y)
	}
}

// drawnRows is the area's rows with trailing blanks trimmed. It fails when there are not height
// rows or a row is wider than width.
func drawnRows(t *testing.T, a *screen.Area, width, height int) []string {
	t.Helper()
	got := a.Draw()
	if len(got) != height {
		t.Errorf("drew %d rows, want %d: %q", len(got), height, got)
	}
	out := make([]string, len(got))
	for i, r := range got {
		if w := layout.Measure(r); w > width {
			t.Errorf("row %d is %d cells wide, more than %d: %q", i, w, width, r)
		}
		out[i] = strings.TrimRight(r, " ")
	}
	return out
}

// wantRows fails unless the area draws want and then blank rows, to height rows of width cells.
func wantRows(t *testing.T, a *screen.Area, width, height int, want ...string) {
	t.Helper()
	got := drawnRows(t, a, width, height)
	for i := range max(len(got), len(want)) {
		w, g := "", ""
		if i < len(want) {
			w = want[i]
		}
		if i < len(got) {
			g = got[i]
		}
		if g != w {
			t.Errorf("row %d = %q, want %q (rows %q)", i, g, w, got)
		}
	}
}

// cursorRow is the drawn row the cursor is on. It fails when the cursor is outside the area.
func cursorRow(t *testing.T, a *screen.Area, width, height int) string {
	t.Helper()
	rows := drawnRows(t, a, width, height)
	x, y := a.Cursor()
	if x < 0 || x >= width || y < 0 || y >= height {
		t.Fatalf("cursor (%d, %d) is outside the %d×%d area", x, y, width, height)
	}
	if y >= len(rows) {
		t.Fatalf("cursor row %d is not among the %d rows drawn", y, len(rows))
	}
	return rows[y]
}

func TestArea_TypedKeysAndEnterEditAndBackspaceJoinsLines(t *testing.T) {
	t.Parallel()
	a := screen.NewArea("", 20, 5)
	press(t, a, "a", "b", "enter", "c")
	wantText(t, a, "ab\nc")
	wantCursor(t, a, 1, 1)
	wantRows(t, a, 20, 5, "ab", "c")

	press(t, a, "backspace")
	wantText(t, a, "ab\n")
	wantCursor(t, a, 0, 1)
	press(t, a, "backspace") // removes the line break
	wantText(t, a, "ab")
	wantCursor(t, a, 2, 0)

	press(t, a, "S", "q", "space", "enter", "enter", "d")
	wantText(t, a, "abSq \n\nd")
	wantCursor(t, a, 1, 2)
	// Back over d and the line break, onto the empty line, then join it to the line above.
	press(t, a, "left", "left")
	wantCursor(t, a, 0, 1)
	press(t, a, "backspace")
	wantText(t, a, "abSq \nd")
	wantCursor(t, a, 5, 0)
}

func TestArea_DeleteRemovesTheCharacterAfterTheCursorAndJoinsLines(t *testing.T) {
	t.Parallel()
	a := screen.NewArea("ab\ncd", 20, 5)
	press(t, a, "home")
	wantCursor(t, a, 0, 1)
	press(t, a, "left") // to the end of the line above
	wantCursor(t, a, 2, 0)
	press(t, a, "delete") // removes the line break
	wantText(t, a, "abcd")
	wantCursor(t, a, 2, 0)
	press(t, a, "delete")
	wantText(t, a, "abd")
	press(t, a, "end", "delete") // nothing after the cursor
	wantText(t, a, "abd")
	press(t, a, "home", "backspace") // nothing before the cursor
	wantText(t, a, "abd")
	wantCursor(t, a, 0, 0)
}

func TestArea_HomeEndAndCtrlAEGoToTheStartAndEndOfALine(t *testing.T) {
	t.Parallel()
	a := screen.NewArea("one\ntwo\nthree", 20, 5)
	press(t, a, "up", "home")
	wantCursor(t, a, 0, 1)
	press(t, a, ">", "end")
	wantCursor(t, a, 4, 1)
	press(t, a, "<")
	wantText(t, a, "one\n>two<\nthree")

	press(t, a, "down", "ctrl+a")
	wantCursor(t, a, 0, 2)
	press(t, a, "[", "ctrl+e")
	wantCursor(t, a, 6, 2)
	press(t, a, "]")
	wantText(t, a, "one\n>two<\n[three]")
}

func TestArea_KeysTheViewerHandlesAreNotTaken(t *testing.T) {
	t.Parallel()
	a := screen.NewArea("note", 20, 5)
	for _, k := range []string{"esc", "ctrl+s", "ctrl+c"} {
		if a.Key(screentest.Key(k)) {
			t.Errorf("the area took %q", k)
		}
	}
	wantText(t, a, "note")
	wantCursor(t, a, 4, 0)
}

func TestArea_LongTextWrapsAtTheWidth(t *testing.T) {
	t.Parallel()
	a := screen.NewArea("abcdefghij", 4, 5)
	wantRows(t, a, 4, 5, "abcd", "efgh", "ij")
	wantCursor(t, a, 2, 2)
	wantText(t, a, "abcdefghij")

	// A line break starts a new row whatever room is left on the one before.
	a.SetText("ab\ncdefgh")
	wantRows(t, a, 4, 5, "ab", "cdef", "gh")
	wantCursor(t, a, 2, 2)
}

func TestArea_UpAndDownMoveByWrappedLine(t *testing.T) {
	t.Parallel()
	a := screen.NewArea("ab\nabcdefghij", 4, 5)
	wantRows(t, a, 4, 5, "ab", "abcd", "efgh", "ij")
	wantCursor(t, a, 2, 3)

	// Up from the last wrapped row of a line goes to the row above it in the same line.
	press(t, a, "up")
	wantCursor(t, a, 2, 2)
	press(t, a, "X")
	wantText(t, a, "ab\nabcdefXghij")
	wantCursor(t, a, 3, 2)

	press(t, a, "up")
	wantCursor(t, a, 3, 1)
	// Up onto a shorter line stays within it.
	press(t, a, "up")
	if _, y := a.Cursor(); y != 0 {
		t.Errorf("cursor row = %d after moving up to the first line, want 0", y)
	}
	press(t, a, "Z")
	wantText(t, a, "abZ\nabcdefXghij")
	wantCursor(t, a, 3, 0)

	press(t, a, "down")
	wantCursor(t, a, 3, 1)
	press(t, a, "down")
	wantCursor(t, a, 3, 2)
	press(t, a, "-")
	wantText(t, a, "abZ\nabcdefX-ghij")
}

func TestArea_AWideRuneOrACombiningMarkIsNeverSplitAcrossRows(t *testing.T) {
	t.Parallel()
	const family = "\U0001F468\u200d\U0001F469\u200d\U0001F467" // one emoji, two cells
	for _, c := range []struct {
		text  string
		width int
		rows  []string
		x, y  int
	}{
		{"日本語", 5, []string{"日本", "語"}, 2, 1},
		{"日本語", 3, []string{"日", "本", "語"}, 2, 2},
		{"abe\u0301cd", 3, []string{"abe\u0301", "cd"}, 2, 1},
		{"a" + family + "b", 3, []string{"a" + family, "b"}, 1, 1},
	} {
		t.Run(strconv.Quote(c.text)+" at "+strconv.Itoa(c.width), func(t *testing.T) {
			t.Parallel()
			a := screen.NewArea(c.text, c.width, 4)
			wantRows(t, a, c.width, 4, c.rows...)
			wantCursor(t, a, c.x, c.y)
		})
	}

	// The cursor counts the cells a wide rune takes.
	a := screen.NewArea("日本語", 10, 1)
	wantCursor(t, a, 6, 0)
	press(t, a, "left")
	wantCursor(t, a, 4, 0)
}

func TestArea_ScrollsToKeepTheCursorInView(t *testing.T) {
	t.Parallel()
	a := screen.NewArea("1\n2\n3\n4\n5\n6", 10, 3)
	if row := cursorRow(t, a, 10, 3); row != "6" {
		t.Errorf("cursor is on %q, want the last line 6", row)
	}
	if _, y := a.Cursor(); a.Top()+y != 5 {
		t.Errorf("top %d and cursor row %d do not put the cursor on wrapped row 5", a.Top(), y)
	}

	press(t, a, "up", "up", "up", "up", "up")
	wantRows(t, a, 10, 3, "1", "2", "3")
	wantCursor(t, a, 1, 0)
	if a.Top() != 0 {
		t.Errorf("top = %d at the first line, want 0", a.Top())
	}

	press(t, a, "down", "down", "down")
	if row := cursorRow(t, a, 10, 3); row != "4" {
		t.Errorf("cursor is on %q after moving down to the fourth line, want 4", row)
	}

	// The rows of one long line scroll too.
	a = screen.NewArea("abcdefghijk", 4, 2)
	if row := cursorRow(t, a, 4, 2); row != "ijk" {
		t.Errorf("cursor is on %q, want the last wrapped row ijk", row)
	}
	press(t, a, "up", "up")
	if row := cursorRow(t, a, 4, 2); row != "abcd" {
		t.Errorf("cursor is on %q after moving up two rows, want abcd", row)
	}
}

func TestArea_TheCursorIsAlwaysInsideTheArea(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"", "abcd", "abcdefgh", "abcd\n", "日本語日本語", "ab\n\n\n\ncd"} {
		a := screen.NewArea(text, 4, 2)
		for _, k := range []string{"", "home", "up", "end", "down", "enter", "backspace", "left"} {
			if k != "" {
				press(t, a, k)
			}
			x, y := a.Cursor()
			if x < 0 || x >= 4 || y < 0 || y >= 2 {
				t.Errorf("%q after %q: cursor (%d, %d) is outside the 4×2 area", text, k, x, y)
			}
		}
	}
}

func TestArea_PasteKeepsLineBreaksAndDropsControlCharacters(t *testing.T) {
	t.Parallel()
	a := screen.NewArea("", 20, 5)
	a.Paste("a\r\nb\rc\td\x1be\x07f\x00\x7fg\nh")
	if got := a.Text(); !regexp.MustCompile(`^a\nb\nc +defg\nh$`).MatchString(got) {
		t.Errorf("text = %q, want a, b, c then spaces then defg, and h on their own lines", got)
	}
	rows := drawnRows(t, a, 20, 5)
	if len(rows) == 5 && (rows[0] != "a" || rows[1] != "b" || rows[3] != "h") {
		t.Errorf("rows = %q, want the pasted lines on their own rows", rows)
	}
	for _, r := range a.Draw() {
		if strings.ContainsAny(r, "\t\r\x1b\x07\x00\x7f") {
			t.Errorf("drawn row holds a control character: %q", r)
		}
	}
	if _, y := a.Cursor(); y != 3 {
		t.Errorf("cursor row = %d after the paste, want 3, at its end", y)
	}
}

func TestArea_PasteInsertsAtTheCursor(t *testing.T) {
	t.Parallel()
	a := screen.NewArea("xy", 20, 5)
	press(t, a, "left")
	a.Paste("1\r\n2")
	wantText(t, a, "x1\n2y")
	wantCursor(t, a, 1, 1)
	press(t, a, "!")
	wantText(t, a, "x1\n2!y")
}

func TestArea_SetTextReplacesTheTextWithTheCursorAtItsEnd(t *testing.T) {
	t.Parallel()
	a := screen.NewArea("old", 10, 3)
	wantText(t, a, "old")
	wantCursor(t, a, 3, 0)
	a.SetText("one\ntwo")
	wantText(t, a, "one\ntwo")
	wantRows(t, a, 10, 3, "one", "two")
	wantCursor(t, a, 3, 1)
	press(t, a, "!")
	wantText(t, a, "one\ntwo!")
}

func TestArea_ResizingRewrapsAndKeepsTheText(t *testing.T) {
	t.Parallel()
	a := screen.NewArea("abcdefghij", 4, 5)
	a.SetSize(20, 3)
	wantText(t, a, "abcdefghij")
	wantRows(t, a, 20, 3, "abcdefghij")
	wantCursor(t, a, 10, 0)

	a.SetSize(4, 2)
	wantText(t, a, "abcdefghij")
	if row := cursorRow(t, a, 4, 2); row != "ij" {
		t.Errorf("cursor is on %q after narrowing, want ij", row)
	}
	if x, _ := a.Cursor(); x != 2 {
		t.Errorf("cursor cell = %d after narrowing, want 2", x)
	}
}

func TestArea_TheWheelScrollsTheRowsAndKeepsTheCursorAmongThem(t *testing.T) {
	t.Parallel()
	a := screen.NewArea("0\n1\n2\n3\n4\n5\n6\n7\n8\n9", 10, 3)
	before := a.Top()
	a.Scroll(-3)
	if a.Top() != before-3 {
		t.Errorf("top = %d after scrolling up 3 from %d", a.Top(), before)
	}
	rows := drawnRows(t, a, 10, 3)
	if len(rows) > 0 && rows[0] != strconv.Itoa(a.Top()) {
		t.Errorf("first row = %q, want line %d at the top", rows[0], a.Top())
	}
	cursorRow(t, a, 10, 3)

	a.Scroll(-100)
	if a.Top() != 0 {
		t.Errorf("top = %d after scrolling past the start, want 0", a.Top())
	}
	wantRows(t, a, 10, 3, "0", "1", "2")
	cursorRow(t, a, 10, 3)

	a.Scroll(100)
	rows = drawnRows(t, a, 10, 3)
	if top := a.Top(); top <= 0 || top > 7 {
		t.Errorf("top = %d after scrolling past the end, want 1 to 7", top)
	}
	if !strings.Contains(strings.Join(rows, "\n"), "9") {
		t.Errorf("rows = %q after scrolling past the end, want the last line shown", rows)
	}
	// Typing goes where the cursor is drawn.
	_, y := a.Cursor()
	row := cursorRow(t, a, 10, 3)
	press(t, a, "!")
	if got := drawnRows(t, a, 10, 3); y < len(got) && got[y] == row {
		t.Errorf("row %d is still %q after typing at the cursor", y, row)
	}
}

func TestArea_TheCursorStaysBeforeAWholeFlagWhenAnEditRepairsTheFlags(t *testing.T) {
	t.Parallel()
	const au, nz = "\U0001F1E6\U0001F1FA", "\U0001F1F3\U0001F1FF"
	a := screen.NewArea(au+nz, 10, 1)
	press(t, a, "home")
	// A lone regional indicator typed before the flags pairs with the first one's first half.
	a.Paste("\U0001F1E7")
	wantCursor(t, a, 2, 0)
	press(t, a, "x")
	wantText(t, a, "\U0001F1E7\U0001F1E6x\U0001F1FA"+nz)
}

func TestArea_PasteTurnsUnicodeSeparatorsIntoLineBreaksAndDropsBidiControls(t *testing.T) {
	t.Parallel()
	a := screen.NewArea("", 20, 5)
	a.Paste("a\u2028b\u2029c\u202ed\u2066e")
	wantText(t, a, "a\nb\ncde")
}

// tag is a style that wraps text in name's brackets, so a test sees which span drew it.
func tag(name string) func(string) string {
	return func(s string) string { return "<" + name + ">" + s + "</" + name + ">" }
}

// styledRows is each row DrawStyled draws, its spans in their styles.
func styledRows(a *screen.Area, spans []layout.Span) []string {
	var out []string
	for _, l := range a.DrawStyled(spans) {
		var b strings.Builder
		for _, s := range l {
			if s.Style == nil {
				b.WriteString(s.Text)
			} else {
				b.WriteString(s.Style(s.Text))
			}
		}
		out = append(out, b.String())
	}
	return out
}

// Each row is drawn in the styles of the spans its clusters start in, across wrapped rows and
// line breaks, with a wide rune and a cluster of runes counted by the runes they hold, and the
// text past the spans plain.
func TestArea_DrawStyledDrawsEachClusterInTheStyleOfItsSpan(t *testing.T) {
	t.Parallel()
	text := "# 日本\nab e\u0301 cdef" // é as e and a combining accent
	a := screen.NewArea(text, 4, 5)
	spans := []layout.Span{
		{Text: "# 日本", Style: tag("h")},
		{Text: "\nab"},
		{Text: ""}, // an empty span takes no cluster
		{Text: " e\u0301 c", Style: tag("i")},
		{Text: "d", Style: tag("u")},
	}
	got := styledRows(a, spans)
	want := []string{"<h># 日</h>", "<h>本</h>", "ab<i> e\u0301</i>", "<i> c</i><u>d</u>e", "f"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("rows = %q\nwant %q", got, want)
	}
	plain := drawnRows(t, a, 4, 5)
	for i, l := range a.DrawStyled(nil) {
		var b strings.Builder
		for _, s := range l {
			if s.Style != nil {
				t.Errorf("row %d: span %q styled with no spans given", i, s.Text)
			}
			b.WriteString(s.Text)
		}
		if i < len(plain) && b.String() != plain[i] {
			t.Errorf("row %d = %q, want Draw's %q", i, b.String(), plain[i])
		}
	}
}

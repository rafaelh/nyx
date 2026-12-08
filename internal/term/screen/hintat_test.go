package screen_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen"
)

// hintCase is what a click at column x should find: the hint's index and its key as drawn, or
// -1 and "" for nothing.
type hintCase struct {
	x    int
	hint int
	key  string
}

// cols are the cases for every column from lo to hi, inclusive.
func cols(lo, hi, hint int, key string) []hintCase {
	var out []hintCase
	for x := lo; x <= hi; x++ {
		out = append(out, hintCase{x, hint, key})
	}
	return out
}

// none are the cases for every column from lo to hi, inclusive, where nothing is.
func none(lo, hi int) []hintCase { return cols(lo, hi, -1, "") }

// checkHintAt checks screen.HintAt for hs drawn width wide at each case's column.
func checkHintAt(t *testing.T, hs []screen.Hint, width int, cases ...[]hintCase) {
	t.Helper()
	line := screen.Fit(screen.Hints(palette.None, hs), width)
	for _, cs := range cases {
		for _, c := range cs {
			hint, key := screen.HintAt(hs, width, c.x)
			if hint != c.hint || key != c.key {
				t.Errorf("on %q (%d wide) a click at column %d = (%d, %q), want (%d, %q)",
					line, width, c.x, hint, key, c.hint, c.key)
			}
		}
	}
}

func TestHintAt_AOneKeyHintIsClickableAcrossItsKeySpaceAndDescription(t *testing.T) {
	t.Parallel()
	// "enter Fold  z Fold files"
	hs := []screen.Hint{{Keys: "enter", Does: "Fold"}, {Keys: "z", Does: "Fold files"}}
	checkHintAt(t, hs, 80,
		none(-3, -1),
		cols(0, 9, 0, "enter"),
		none(10, 11), // the gap
		cols(12, 23, 1, "z"),
		none(24, 82), // past the last hint, and past the window
	)
}

func TestHintAt_ATwoKeyHintIsClickedByHalves(t *testing.T) {
	t.Parallel()
	// The / between the keys does nothing, and the description belongs to the last key.
	checkHintAt(t, nil, 80, none(0, 3))
	checkHintAt(t, []screen.Hint{{Keys: "[/]", Does: "Heading"}}, 80,
		cols(0, 0, 0, "["), none(1, 1), cols(2, 10, 0, "]"), none(11, 12))
	checkHintAt(t, []screen.Hint{{Keys: "q/esc", Does: "Quit"}}, 80,
		cols(0, 0, 0, "q"), none(1, 1), cols(2, 9, 0, "esc"), none(10, 11))
	// ↓ is the third column when arrows are one cell wide, and the / when they are two, so a
	// click there does nothing; the rest of "↓ Move" is ↓ in both.
	checkHintAt(t, []screen.Hint{{Keys: "↑/↓", Does: "Move"}}, 80,
		cols(0, 0, 0, "↑"), none(1, 2), cols(3, 7, 0, "↓"), none(8, 11))
}

func TestHintAt_SlashPlusAndCtrlKeysAreOnePart(t *testing.T) {
	t.Parallel()
	// "/ Filter  + Note  ctrl+s Save"
	hs := []screen.Hint{{Keys: "/", Does: "Filter"}, {Keys: "+", Does: "Note"}, {Keys: "ctrl+s", Does: "Save"}}
	checkHintAt(t, hs, 80,
		cols(0, 7, 0, "/"), none(8, 9),
		cols(10, 15, 1, "+"), none(16, 17),
		cols(18, 28, 2, "ctrl+s"), none(29, 30),
	)
}

func TestHintAt_OnlyAHintDrawnWholeCanBeClicked(t *testing.T) {
	t.Parallel()
	hs := []screen.Hint{{Keys: "a", Does: "Apple"}, {Keys: "b", Does: "Banana"}, {Keys: "c", Does: "Cherry"}}
	// "a Apple  b Banana  c Cherry" cut to 22 cells is "a Apple  b Banana  c …": b is whole, c
	// shows only its key, and the … is at column 21.
	if got := screen.Fit(screen.Hints(palette.None, hs), 22); got != "a Apple  b Banana  c …" {
		t.Fatalf("the cut line = %q", got)
	}
	checkHintAt(t, hs, 22, cols(0, 6, 0, "a"), none(7, 8), cols(9, 16, 1, "b"), none(17, 23))

	// Cut through b's description, b can't be clicked either.
	checkHintAt(t, hs, 14, cols(0, 6, 0, "a"), none(7, 15))

	// A wide rune that does not fit makes Fit stop short of width-1: "a Apple  b 日日" cut to 13
	// cells is "a Apple  b …", 12 wide, so neither b, the … nor the column after it is a key.
	wide := []screen.Hint{{Keys: "a", Does: "Apple"}, {Keys: "b", Does: "日日"}}
	line := screen.Fit(screen.Hints(palette.None, wide), 13)
	if line != "a Apple  b …" {
		t.Fatalf("the cut line = %q", line)
	}
	checkHintAt(t, wide, 13, cols(0, 6, 0, "a"), none(7, 13))
}

func TestHintAt_AmbiguousWidthArrowsActOnlyWhereBothLayoutsAgree(t *testing.T) {
	t.Parallel()
	// "↑/↓ Move  ←/→ Tabs  / Filter  s Sort". With the arrows one cell wide, the hints are at
	// 0–7, 10–17, 20–27 and 30–35; with them two cells wide, at 0–9, 12–21, 24–31 and 34–39.
	hs := []screen.Hint{{Keys: "↑/↓", Does: "Move"}, {Keys: "←/→", Does: "Tabs"}, {Keys: "/", Does: "Filter"}, {Keys: "s", Does: "Sort"}}
	checkHintAt(t, hs, 80,
		cols(0, 0, 0, "↑"),
		none(1, 2),
		cols(3, 7, 0, "↓"),
		none(8, 9),
		// ← is column 10 one way and 12–13 the other, so it is never under the same column.
		none(10, 14),
		cols(15, 17, 1, "→"),
		none(18, 23), // / Filter one way, and → Tabs or the gap the other
		cols(24, 27, 2, "/"),
		none(28, 33), // the gap or s Sort one way, and / Filter or the gap the other
		cols(34, 35, 3, "s"),
		none(36, 40), // past the line one way, and s Sort the other
	)
}

// Hints draws as it did before it shared its layout with HintAt: each key in the key role, a "/"
// or "+" between keys in the help role, a leading one in the key role.
func TestHints_KeepsItsLook(t *testing.T) {
	t.Parallel()
	hs := []screen.Hint{{Keys: "+", Does: "Note"}, {Keys: "[/]", Does: "Heading"}, {Keys: "enter", Does: "Fold"}, {Keys: "q/esc", Does: "Quit"}, {Keys: "ctrl+c", Does: "Quit"}}
	want := tc("key", "+") + " " + tc("help", "Note") + "  " +
		tc("key", "[") + tc("help", "/") + tc("key", "]") + " " + tc("help", "Heading") + "  " +
		tc("key", "enter") + " " + tc("help", "Fold") + "  " +
		tc("key", "q") + tc("help", "/") + tc("key", "esc") + " " + tc("help", "Quit") + "  " +
		tc("key", "ctrl") + tc("help", "+") + tc("key", "c") + " " + tc("help", "Quit")
	if got := drawn(screen.Hints(palette.TrueColor, hs)); got != want {
		t.Errorf("Hints at 24-bit colour =\n %q\nwant\n %q", got, want)
	}
	if got, want := screen.Hints(palette.None, hs).Width(), len("+ Note  [/] Heading  enter Fold  q/esc Quit  ctrl+c Quit"); got != want {
		t.Errorf("Hints' Width = %d, want %d", got, want)
	}
}

package screen

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
)

func TestField_EditsAtTheCursor(t *testing.T) {
	t.Parallel()
	f := NewField(false, "abc")
	f.Insert("d")
	if f.Text() != "abcd" {
		t.Fatalf("text = %q", f.Text())
	}
	f.Press("left")
	f.Press("left")
	f.Insert("X")
	if f.Text() != "abXcd" {
		t.Fatalf("text = %q", f.Text())
	}
	f.Press("backspace")
	f.Press("delete")
	if f.Text() != "abd" {
		t.Fatalf("text = %q", f.Text())
	}
	f.Press("home")
	f.Press("delete")
	if f.Text() != "bd" {
		t.Fatalf("text = %q", f.Text())
	}
	f.Press("backspace") // left boundary: no movement
	f.Press("end")
	f.Insert("é日")
	if f.Text() != "bdé日" {
		t.Fatalf("text = %q", f.Text())
	}
	f.Press("right") // right boundary: no movement
	f.Press("backspace")
	if f.Text() != "bdé" {
		t.Fatalf("text = %q", f.Text())
	}
	f.Press("ctrl+a")
	f.Insert(">")
	f.Press("ctrl+e")
	f.Insert("<")
	if f.Text() != ">bdé<" {
		t.Fatalf("text = %q", f.Text())
	}
	f.Press("ctrl+u")
	if f.Text() != "" || f.cur != 0 {
		t.Fatalf("text = %q cursor %d after clear", f.Text(), f.cur)
	}
	if f.Press("enter") || f.Press("q") {
		t.Error("the field consumed a key it does not handle")
	}
}

func TestField_StoresRunesExactlyAsTyped(t *testing.T) {
	t.Parallel()
	const raw = "a\x1b[31mb\tc\u202ed é 日本"
	f := NewField(false, "")
	f.Insert(raw)
	if f.Text() != raw {
		t.Errorf("text = %q, want %q", f.Text(), raw)
	}
	s, _ := f.View(80)
	if strings.ContainsAny(s, "\x1b\t\u202e") {
		t.Errorf("drawn text holds control characters: %q", s)
	}
}

func TestField_ASecretFieldDrawsOneBulletPerRune(t *testing.T) {
	t.Parallel()
	f := NewField(true, "")
	f.Insert("日本語🙂abc")
	s, x := f.View(80)
	if s != strings.Repeat("•", 7) || x != 7 {
		t.Errorf("view = %q cursor %d", s, x)
	}
	f.Press("left")
	if _, x := f.View(80); x != 6 {
		t.Errorf("cursor = %d after left", x)
	}
}

func TestField_AWideRuneCountsItsCellsForTheCursor(t *testing.T) {
	t.Parallel()
	f := NewField(false, "日本a")
	if _, x := f.View(80); x != 5 {
		t.Errorf("cursor = %d, want 5", x)
	}
	f.Press("left")
	f.Press("left")
	if _, x := f.View(80); x != 2 {
		t.Errorf("cursor = %d, want 2", x)
	}
}

func TestField_AnEmojiSequenceCountsTheCellsItDraws(t *testing.T) {
	t.Parallel()
	const family = "\U0001F468\u200d\U0001F469\u200d\U0001F467" // one emoji, two cells
	for _, c := range []struct {
		text string
		want int
	}{
		{family + "a", 3},
		{"\u2764\ufe0f" + "a", 3}, // a heart widened by its selector
		{"e\u0301a", 2},            // a combining accent
	} {
		f := NewField(false, c.text)
		if _, x := f.View(80); x != c.want {
			t.Errorf("%q: cursor = %d, want %d", c.text, x, c.want)
		}
	}
	// At width 4 the emoji and "ab" do not fit: the view scrolls past the whole emoji.
	f := NewField(false, family+"ab")
	if s, x := f.View(4); s != "ab" || x != 2 {
		t.Errorf("scrolled view = %q cursor %d, want \"ab\" cursor 2", s, x)
	}
}

func TestField_ALongTextScrollsToKeepTheCursorVisible(t *testing.T) {
	t.Parallel()
	for _, secret := range []bool{false, true} {
		f := NewField(secret, strings.Repeat("0123456789", 5))
		for _, pos := range []string{"end", "home", "end"} {
			f.Press(pos)
			s, x := f.View(20)
			if layout.Measure(s) > 20 {
				t.Errorf("secret=%v: drawn %d cells wide at %s", secret, layout.Measure(s), pos)
			}
			if x < 0 || x > 20 {
				t.Errorf("secret=%v: cursor %d outside 20 at %s", secret, x, pos)
			}
		}
		f.Press("home")
		for range 25 {
			f.Press("right")
		}
		if s, x := f.View(20); x < 0 || x > 20 || layout.Measure(s) > 20 {
			t.Errorf("secret=%v: cursor %d, %d wide in the middle", secret, x, layout.Measure(s))
		}
	}
}

func TestField_AFieldFormatsWithoutItsText(t *testing.T) {
	t.Parallel()
	f := NewField(true, "Hq7RzT4mWk2PbN9x")
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		noSecretIn(t, "fmt "+verb, fmt.Sprintf(verb, f), "Hq7RzT4mWk2PbN9x")
		noSecretIn(t, "fmt "+verb, fmt.Sprintf(verb, *f), "Hq7RzT4mWk2PbN9x")
	}
}

// noSecretIn fails when any five runes of secret in a row are in text.
func noSecretIn(t *testing.T, what, text, secret string) {
	t.Helper()
	r := []rune(secret)
	for i := 0; i+5 <= len(r); i++ {
		if w := string(r[i : i+5]); strings.Contains(text, w) {
			t.Errorf("%s holds %q of the secret", what, w)
			return
		}
	}
}

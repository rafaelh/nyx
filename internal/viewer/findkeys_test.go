package viewer

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
)

// findKeysFooter is footer line 1 in a viewer not opened from a chooser, with every row shown.
const findKeysFooter = "↑/↓ Move  ←/→ Tabs  / Filter  s Sort  c Current  r Re-read  ? Keys  q Quit"

// fieldFooter is the footer while the filter field is open.
const fieldFooter = "enter Apply  esc Clear  ctrl+c Quit"

// fkLine1 is footer line 1, checked to fit 80 columns uncut.
func fkLine1(t *testing.T, h *vt) string {
	t.Helper()
	l1, _ := h.footer()
	l1 = strings.TrimRight(l1, " ")
	if w := layout.Measure(l1); w > 80 || strings.Contains(l1, "…") {
		t.Errorf("footer line 1 %q is %d cells or cut", l1, w)
	}
	return l1
}

// Footer line 1 names the find keys, with c All rows while current-only is on and esc Back in a
// viewer opened from the chooser, and fits 80 columns each way.
func TestFindKeys_FooterLineOne(t *testing.T) {
	t.Parallel()
	allRows := strings.Replace(findKeysFooter, "c Current", "c All rows", 1)
	back := strings.Replace(findKeysFooter, "q Quit", "esc Back", 1)
	both := strings.Replace(back, "c Current", "c All rows", 1)

	h := open(t, curResults())
	if got := fkLine1(t, h); got != findKeysFooter {
		t.Errorf("footer line 1 = %q\nwant            %q", got, findKeysFooter)
	}
	h.press("c")
	if got := fkLine1(t, h); got != allRows {
		t.Errorf("with current-only on, footer line 1 = %q\nwant                             %q", got, allRows)
	}

	c := choose(t, abc, byNameOf(abc...))
	c.run(c.press("enter"))
	if got := fkLine1(t, c); got != back {
		t.Errorf("from the chooser, footer line 1 = %q\nwant                          %q", got, back)
	}
	c.press("c")
	if got := fkLine1(t, c); got != both {
		t.Errorf("from the chooser with current-only on, footer line 1 = %q\nwant                                               %q", got, both)
	}
}

// The field and the sort list have footers of their own.
func TestFindKeys_FieldAndSortListFooters(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {fltHosts("one.example.com", "two.example.com")}}))
	h.press("/")
	if got := fkLine1(t, h); got != fieldFooter {
		t.Errorf("with the field open, footer line 1 = %q, want %q", got, fieldFooter)
	}
	h.typeText("one")
	if got := fkLine1(t, h); got != fieldFooter {
		t.Errorf("with text in the field, footer line 1 = %q, want %q", got, fieldFooter)
	}
	h.press("enter")
	if got := fkLine1(t, h); got != findKeysFooter {
		t.Errorf("once the field closes, footer line 1 = %q, want %q", got, findKeysFooter)
	}
	h.press("s")
	if got := fkLine1(t, h); got != sortListFooter {
		t.Errorf("with the sort list open, footer line 1 = %q, want %q", got, sortListFooter)
	}
}

// The key list has a Find group naming /, c, s and r, and its esc row names the whole chain.
func TestFindKeys_TheKeyListHasTheFindGroup(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(3)}}), atSize(80, 60))
	h.press("?")
	lines := keyListText(h)
	titles := []string{"Move", "Tabs", "Fold and details", "Find", "Other"}
	find := slices.Index(lines, "Find")
	if find < 0 {
		t.Fatalf("the key list has no Find group:\n%s", strings.Join(lines, "\n"))
	}
	end := len(lines)
	for i := find + 1; i < len(lines); i++ {
		if slices.Contains(titles, lines[i]) {
			end = i
			break
		}
	}
	group := lines[find+1 : end]
	for _, key := range []string{"/", "c", "s", "r"} {
		re := regexp.MustCompile(`^` + regexp.QuoteMeta(key) + ` +\S`)
		if !slices.ContainsFunc(group, re.MatchString) {
			t.Errorf("the Find group does not list %s:\n%s", key, strings.Join(group, "\n"))
		}
	}
	esc := regexp.MustCompile(`^esc +Close a field, list or filter; go back; or quit$`)
	if !slices.ContainsFunc(lines, esc.MatchString) {
		t.Errorf("the key list has no esc row %q:\n%s", esc, strings.Join(lines, "\n"))
	}
	for _, l := range h.body() {
		if strings.Contains(l, "…") {
			t.Errorf("the key list line %q is cut at 80 columns", l)
		}
	}
}

// q and ctrl+c quit from every state, except that q typed into the field is text.
func TestFindKeys_QAndCtrlCQuitEverywhereButQInTheField(t *testing.T) {
	t.Parallel()
	res := build(tabs{"Scope": {fltHosts("one.example.com", "two.example.com")}})
	for _, state := range []struct {
		name  string
		keys  []string
		qText bool
	}{
		{"the field open", []string{"/", "o"}, true},
		{"a filter in force", []string{"/", "o", "enter"}, false},
		{"current-only on", []string{"c"}, false},
		{"the sort list open", []string{"s"}, false},
		{"a re-read under way", []string{"r"}, false},
	} {
		for _, key := range []string{"q", "ctrl+c"} {
			t.Run(state.name+" "+key, func(t *testing.T) {
				t.Parallel()
				h := open(t, res)
				for _, k := range state.keys {
					if quits(h.press(k)) {
						t.Fatalf("%s quit while setting up %s", k, state.name)
					}
				}
				got := quits(h.press(key))
				if want := key == "ctrl+c" || !state.qText; got != want {
					t.Errorf("%s with %s quits: %v, want %v", key, state.name, got, want)
				}
			})
		}
	}
}

// Choosing a sort changes the frame in the same Update, with no command.
func TestFindKeys_SortIsDoneInTheSameUpdate(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {nrwKeep("two.example.com", "one.example.com")}}))
	if h.find("two.example.com") > h.find("one.example.com") {
		t.Fatalf("the rows are not in file order:\n%s", fltBody(h))
	}
	h.press("s", "down")
	if cmd := h.press("enter"); cmd != nil {
		t.Error("choosing a sort returned a command")
	}
	mustHave(t, headingLine(h, "notes.csv"), "sorted by name ↑")
	if one, two := h.find("one.example.com"), h.find("two.example.com"); one < 0 || two < 0 || one > two {
		t.Errorf("sorted by name, one.example.com is at %d and two.example.com at %d:\n%s", one, two, fltBody(h))
	}
}

package cli

import (
	"testing"

	"github.com/rafaelh/nyx/internal/config"
)

// cleanJSON cleans every string, keys included, and keeps the order of keys and the numbers as
// they were written.
func TestCleanJSON(t *testing.T) {
	t.Parallel()
	red := config.NewRedactor("tok_1")
	raw := `{"z":"a\u001b[31mb tok_1","a":["tok_1",1.50,10000000000000000001,true,false,null,{"k tok_1\u0007":"x & <y>"}],"empty":{},"none":[]}` + "\n"
	want := `{"z":"ab ****","a":["****",1.50,10000000000000000001,true,false,null,{"k ****":"x & <y>"}],"empty":{},"none":[]}` + "\n"
	got, err := cleanJSON([]byte(raw), red)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("cleanJSON =\n%s\nwant\n%s", got, want)
	}
}

func TestCleanJSONRefusesWhatIsNotOneValue(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{``, `{"a":`, `{"a":1} {"b":2}`, `{"a" 1}`} {
		if got, err := cleanJSON([]byte(raw), config.NewRedactor()); err == nil {
			t.Errorf("cleanJSON(%q) = %q, want an error", raw, got)
		}
	}
}

// cleanLines keeps the line breaks that cleanText removes.
func TestCleanLinesKeepsLineBreaks(t *testing.T) {
	t.Parallel()
	red := config.NewRedactor("tok_1")
	got := cleanLines("one \x1b[31mtok_1\x1b[0m\r\ntwo\x07\tthree\n", red)
	if want := "one ****\ntwo three\n"; got != want {
		t.Errorf("cleanLines = %q, want %q", got, want)
	}
	if got := cleanText("a\nb", red); got != "ab" {
		t.Errorf("cleanText joined lines as %q: it is for one line", got)
	}
}

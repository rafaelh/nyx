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

// cleanJSON keeps the line breaks of a note's text: a "text" string directly inside an object
// that is an element of a "notes" array, or the value of a "note" key. It still strips controls
// and masks keys there. Every other string loses its line breaks as before, including a "text"
// key in an asset row's "row", in meta.errors, nested deeper inside a note, a string element of a
// "notes" array (the recon envelope's procedure notes) and a verdict's string "note".
func TestCleanJSONKeepsLineBreaksInNoteText(t *testing.T) {
	t.Parallel()
	red := config.NewRedactor("tok_1")
	raw := `{"data":{` +
		`"notes":[{"kind":"IP","value":"v1\nv2","changed":null,"text":"one\n\u001b[31mtwo\u001b[0m tok_1\u0007\r\nthree \u202eend"}],` +
		`"resolutions":[{"file":"f.csv","row":{"text":"r1\nr2 tok_1"},"assets":["a\nb"],"notes":[]}],` +
		`"findings":[{"note_value":{"kind":"finding","value":"ports\nx"},"notes":[{"kind":"finding","text":"f1\nf2 tok_1"}]}],` +
		`"note":{"kind":"IP","value":"n\nv","text":"n1\n\u0007n2"},` +
		`"verdict":{"note":"v1\nv2"},` +
		`"deep":{"notes":[{"inner":{"text":"d1\nd2"}}]},` +
		`"procedures":[{"notes":["p1\np2"]}],` +
		`"text":"top1\ntop2"},` +
		`"meta":{"errors":[{"error":"e1\ne2","code":"INVALID_INPUT","text":"t1\nt2"}]}}` + "\n"
	want := `{"data":{` +
		`"notes":[{"kind":"IP","value":"v1v2","changed":null,"text":"one\ntwo ****\nthree end"}],` +
		`"resolutions":[{"file":"f.csv","row":{"text":"r1r2 ****"},"assets":["ab"],"notes":[]}],` +
		`"findings":[{"note_value":{"kind":"finding","value":"portsx"},"notes":[{"kind":"finding","text":"f1\nf2 ****"}]}],` +
		`"note":{"kind":"IP","value":"nv","text":"n1\nn2"},` +
		`"verdict":{"note":"v1v2"},` +
		`"deep":{"notes":[{"inner":{"text":"d1d2"}}]},` +
		`"procedures":[{"notes":["p1p2"]}],` +
		`"text":"top1top2"},` +
		`"meta":{"errors":[{"error":"e1e2","code":"INVALID_INPUT","text":"t1t2"}]}}` + "\n"
	got, err := cleanJSON([]byte(raw), red)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("cleanJSON =\n%s\nwant\n%s", got, want)
	}
}

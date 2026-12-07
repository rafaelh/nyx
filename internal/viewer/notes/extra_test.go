package notes_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// The rest of the finding categories are keyed by their asset's kind.
func TestKey_FindingAssets(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		a, b notes.Value
		same bool
	}{
		{"takeover bucket label ignores case", v(notes.Finding, "takeover S3:Bucket"), v(notes.Finding, "takeover s3:bucket"), true},
		{"takeover bucket label is not a hostname", v(notes.Finding, "takeover s3:bucket"), v(notes.Finding, "takeover www.example.com"), false},
		{"web-posture keeps only the origin", v(notes.Finding, "web-posture https://www.example.com/a?b=1"), v(notes.Finding, "web-posture HTTPS://www.example.com:443"), true},
		{"sensitive-paths origin", v(notes.Finding, "sensitive-paths http://www.example.com:80"), v(notes.Finding, "sensitive-paths http://www.example.com"), true},
		{"origin keeps a non-default port", v(notes.Finding, "certificates https://www.example.com:8443"), v(notes.Finding, "certificates https://www.example.com"), false},
		{"email root", v(notes.Finding, "email Example.COM."), v(notes.Finding, "email example.com"), true},
		{"eol-software IP:port", v(notes.Finding, "eol-software [2001:DB8::1]:80"), v(notes.Finding, "eol-software [2001:db8::1]:80"), true},
		{"eol-software URL origin", v(notes.Finding, "eol-software https://www.example.com/"), v(notes.Finding, "eol-software HTTPS://WWW.example.com:443"), true},
		{"eol-software IP:port is not a URL", v(notes.Finding, "eol-software 192.0.2.1:80"), v(notes.Finding, "eol-software http://192.0.2.1"), false},
		{"storage keeps the path", v(notes.Finding, "storage https://b.s3.amazonaws.com/x"), v(notes.Finding, "storage https://b.s3.amazonaws.com/y"), false},
		{"storage URL case", v(notes.Finding, "storage HTTPS://B.s3.amazonaws.com/x"), v(notes.Finding, "storage https://b.s3.amazonaws.com/x"), true},
		{"category case", v(notes.Finding, "Takeover www.example.com"), v(notes.Finding, "takeover www.example.com"), true},
	} {
		ka, oka := c.a.Key()
		kb, okb := c.b.Key()
		if !oka || !okb {
			t.Errorf("%s: %s ok %v, %s ok %v; want both valid", c.name, label(c.a), oka, label(c.b), okb)
			continue
		}
		if got := ka == kb; got != c.same {
			t.Errorf("%s: %s and %s compare equal = %v, want %v", c.name, label(c.a), label(c.b), got, c.same)
		}
	}
}

// A finding whose category is unknown, or whose asset isn't one for its category, has no key, as
// has an empty value or an unknown kind.
func TestKey_FindingInvalid(t *testing.T) {
	t.Parallel()
	for _, val := range []notes.Value{
		v(notes.Finding, "quantum www.example.com"),
		v(notes.Finding, "takeover"),
		v(notes.Finding, "takeover two words"),
		v(notes.Finding, "web-posture not-a-url"),
		v(notes.Finding, "eol-software nonsense"),
		v(notes.Finding, "origin-exposure www.example.com"),
		v(notes.Finding, "origin-exposure www.example.com not-an-ip"),
		v(notes.Finding, "origin-exposure 192.0.2.1 www.example.com"),
		v(notes.Finding, "abusive-network www.example.com"),
		v(notes.Finding, "storage"),
		v(notes.URL, ""),
		v(notes.Technology, ""),
		v(notes.Technology, ":1.0"),
		v(notes.Hostname, ""),
		{},
	} {
		if _, ok := val.Key(); ok {
			t.Errorf("%s.Key() ok, want no key", label(val))
		}
	}
}

// Values and problems are worded for the viewer, and an unknown kind has no word.
func TestWording(t *testing.T) {
	t.Parallel()
	if got := v(notes.IPPort, "[2001:db8::1]:443").String(); got != "IP:port [2001:db8::1]:443" {
		t.Errorf("Value.String() = %q", got)
	}
	if got := notes.Kind(0).String() + notes.Kind(99).String(); got != "" {
		t.Errorf("an unknown Kind has the word %q, want none", got)
	}
	if got := (notes.Problem{Line: 7, Text: "bad"}).Error(); !strings.Contains(got, "7") || !strings.Contains(got, "bad") {
		t.Errorf("Problem.Error() = %q, want its line and text", got)
	}
	if got := (&notes.ConflictError{}).Error(); !strings.Contains(got, "notes.md") {
		t.Errorf("ConflictError.Error() = %q, want it to name notes.md", got)
	}
}

// A heading with no value, and a note read with a bare ASN or an unversioned form, are read as
// each kind's rules say.
func TestParse_Headings(t *testing.T) {
	t.Parallel()
	f := notes.Parse([]byte("## hostname\n\nno value\n\n## ASN 13335\n\nbare number\n\n## technology nginx:\n\nempty version\n"))
	if len(f.Problems) != 1 || f.Problems[0].Line != 1 {
		t.Errorf("problems %v, want one on line 1 for the hostname with no value", f.Problems)
	}
	if got, ok := text(f, v(notes.ASN, "AS13335")); !ok || got != "bare number" {
		t.Errorf("ASN 13335 read as %q, %v; want the note on AS13335", got, ok)
	}
	if got, ok := text(f, v(notes.Technology, "nginx")); !ok || got != "empty version" {
		t.Errorf("technology nginx: read as %q, %v; want it to be nginx with no version", got, ok)
	}
}

// A note added to a file that doesn't end in a line ending, or a blank line, follows a blank line;
// a value that can't be a heading is refused.
func TestSave_AppendsAfterAnyEnding(t *testing.T) {
	t.Parallel()
	for name, before := range map[string]string{
		"no final line ending": "# Notes\n\n## hostname b.example.com\n\nb",
		"no blank line":        "# Notes\n\n## hostname b.example.com\n\nb\n",
		"a blank line":         "# Notes\n\n## hostname b.example.com\n\nb\n\n",
		"CRLF":                 "# Notes\r\n\r\n## hostname b.example.com\r\n\r\nb\r\n",
	} {
		dir := t.TempDir()
		writeNotes(t, dir, before)
		f := save(t, notes.Request{Dir: dir, Value: hostA, Text: "a", Now: now})
		got := readNotes(t, dir)
		if !strings.HasPrefix(got, before) {
			t.Errorf("%s: the old bytes changed: %q", name, got)
		}
		if strings.Contains(got, "\n\n\n") {
			t.Errorf("%s: the new note follows more than one blank line: %q", name, got)
		}
		if p := notes.Parse([]byte(got)); len(p.Problems) != 0 || len(p.Entries) != 2 || len(f.Entries) != 2 {
			t.Errorf("%s: the saved file reads as %+v, want two notes", name, p)
		}
	}

	dir := t.TempDir()
	_, err := notes.Save(t.Context(), notes.Request{Dir: dir, Value: v(notes.Technology, "a\nb"), Text: "x", Now: now})
	if err == nil {
		t.Error("a save of a value holding a line break succeeded")
	}
	_, err = notes.Save(t.Context(), notes.Request{Dir: dir, Value: v(notes.IP, "nope"), Text: "x", Now: now})
	var p notes.Problem
	if err == nil || errors.As(err, &p) {
		t.Errorf("a save of an invalid IP: %v, want a plain error", err)
	}
	if got := listDir(t, dir); len(got) != 0 {
		t.Errorf("a refused value wrote %q", got)
	}
}

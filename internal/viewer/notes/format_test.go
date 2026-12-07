package notes_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// A note of every kind is written with its kind word, value, time and text, and reads back as
// it was saved, whatever its text holds.
func TestFormat_RoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	escaped := "Checked by hand.\n## not a heading\n\\## already escaped\n### deeper\n  ## indented\n\nlast"
	for _, c := range []struct {
		val  notes.Value
		text string
	}{
		{v(notes.Hostname, "www.example.com"), "a hostname note"},
		{v(notes.IP, "203.0.113.5"), "an IP note"},
		{v(notes.IPPort, "[2001:db8::1]:443"), "an IP:port note"},
		{v(notes.URL, "https://www.example.com/Admin?x=1"), escaped},
		{v(notes.Finding, "origin-exposure www.example.com 203.0.113.5"), "a pair finding"},
		{v(notes.Finding, "ports 203.0.113.5:443"), "a ports finding"},
		{v(notes.Technology, "nginx:1.18.0"), "with a version"},
		{v(notes.Technology, "nginx"), "with no version"},
		{v(notes.ASN, "AS13335"), "\n\nleading and trailing\n\nblank lines\n\n"},
		{v(notes.Netblock, "203.0.113.0/24"), "a netblock note"},
	} {
		save(t, notes.Request{Dir: dir, Value: c.val, Text: c.text, Now: now})
	}

	got := readNotes(t, dir)
	lines := strings.Split(got, "\n")
	for _, want := range []string{
		"## hostname www.example.com",
		"## IP 203.0.113.5",
		"## IP:port [2001:db8::1]:443",
		"## URL https://www.example.com/Admin?x=1",
		"## finding origin-exposure www.example.com 203.0.113.5",
		"## finding ports 203.0.113.5:443",
		"## technology nginx:1.18.0",
		"## technology nginx",
		"## ASN AS13335",
		"## netblock 203.0.113.0/24",
		`\## not a heading`,
		`\\## already escaped`,
		`\### deeper`,
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("notes.md has no line %q:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "\n"+nowLine+"\n"); n != 10 {
		t.Errorf("notes.md has %d lines %q, want one for each of the 10 notes:\n%s", n, nowLine, got)
	}

	f := notes.Parse([]byte(got))
	if len(f.Problems) != 0 {
		t.Errorf("reading back gave problems: %v", f.Problems)
	}
	if len(f.Entries) != 10 {
		t.Errorf("reading back gave %d entries, want 10: %+v", len(f.Entries), f.Entries)
	}
	for _, c := range []struct {
		val  notes.Value
		text string
	}{
		{v(notes.Hostname, "www.example.com"), "a hostname note"},
		{v(notes.IP, "203.0.113.5"), "an IP note"},
		{v(notes.IPPort, "[2001:db8::1]:443"), "an IP:port note"},
		{v(notes.URL, "https://www.example.com/Admin?x=1"), escaped},
		{v(notes.Finding, "origin-exposure www.example.com 203.0.113.5"), "a pair finding"},
		{v(notes.Finding, "ports 203.0.113.5:443"), "a ports finding"},
		{v(notes.Technology, "nginx:1.18.0"), "with a version"},
		{v(notes.Technology, "nginx"), "with no version"},
		{v(notes.ASN, "AS13335"), "leading and trailing\n\nblank lines"},
		{v(notes.Netblock, "203.0.113.0/24"), "a netblock note"},
	} {
		ent, ok := f.Lookup(c.val)
		if !ok {
			t.Errorf("no entry read back for %s", label(c.val))
			continue
		}
		if ent.Value != c.val || ent.Text != c.text {
			t.Errorf("read back %s with text %q, want %s with text %q", label(ent.Value), ent.Text, label(c.val), c.text)
		}
		if !ent.Changed.Equal(now.Truncate(time.Second)) {
			t.Errorf("%s changed %v, want %v", label(c.val), ent.Changed, now.Truncate(time.Second))
		}
		if _, off := ent.Changed.Zone(); off != 11*3600 {
			t.Errorf("%s changed in offset %d, want the zone it was saved in", label(c.val), off)
		}
	}
}

// handWritten is notes.md as written by hand: CRLF line endings, its own preamble, kind words in
// any case, and a note with no changed: line.
const handWritten = "# Our notes\r\n" +
	"Written by hand.\r\n" +
	"\r\n" +
	"## HOSTNAME www.example.com\r\n" +
	"\r\n" +
	"First line\r\n" +
	"second line\r\n" +
	"\r\n" +
	"## ip 192.0.2.1\r\n" +
	"changed: 2026-12-07T10:15:00+11:00\r\n" +
	"\r\n" +
	"Watched.\r\n" +
	"\r\n" +
	"## ip:PORT 192.0.2.1:443\r\n" +
	"\r\n" +
	"A port.\r\n" +
	"\r\n" +
	"## Url https://www.example.com/a\r\n" +
	"\r\n" +
	"\\## escaped\r\n"

// A hand-written file is read whatever its line endings, kind word case and missing times, and a
// save keeps its preamble and its other notes as they are.
func TestFormat_HandWritten(t *testing.T) {
	t.Parallel()
	f := notes.Parse([]byte(handWritten))
	if len(f.Problems) != 0 {
		t.Errorf("a hand-written file gave problems: %v", f.Problems)
	}
	if len(f.Entries) != 4 {
		t.Errorf("a hand-written file gave %d entries, want 4: %+v", len(f.Entries), f.Entries)
	}
	zone := time.FixedZone("", 11*3600)
	for _, c := range []struct {
		val     notes.Value
		text    string
		changed time.Time
	}{
		{v(notes.Hostname, "www.example.com"), "First line\nsecond line", time.Time{}},
		{v(notes.IP, "192.0.2.1"), "Watched.", time.Date(2026, 12, 7, 10, 15, 0, 0, zone)},
		{v(notes.IPPort, "192.0.2.1:443"), "A port.", time.Time{}},
		{v(notes.URL, "https://www.example.com/a"), "## escaped", time.Time{}},
	} {
		ent, ok := f.Lookup(c.val)
		if !ok {
			t.Errorf("no entry read for %s", label(c.val))
			continue
		}
		if ent.Text != c.text || !ent.Changed.Equal(c.changed) {
			t.Errorf("%s read as %q changed %v, want %q changed %v", label(c.val), ent.Text, ent.Changed, c.text, c.changed)
		}
	}

	dir := t.TempDir()
	writeNotes(t, dir, handWritten)
	saved := save(t, notes.Request{Dir: dir, Value: v(notes.Hostname, "api.example.com"), Text: "new", Now: now})
	if got := readNotes(t, dir); !strings.HasPrefix(got, handWritten) {
		t.Errorf("a save changed the preamble or other notes:\n got %q\nwant it to start %q", got, handWritten)
	}
	for _, val := range []notes.Value{v(notes.Hostname, "www.example.com"), v(notes.URL, "https://www.example.com/a"), v(notes.Hostname, "api.example.com")} {
		if _, ok := saved.Lookup(val); !ok {
			t.Errorf("the file returned by the save has no entry for %s", label(val))
		}
	}
}

// Each part that can't be read as notes is a problem on its line, and every other note is still
// read.
func TestFormat_Problems(t *testing.T) {
	t.Parallel()
	data := strings.Join([]string{
		"# Notes", // 1
		"",
		"## IP 999.1.1.1", // 3: not an IP
		"",
		"bad value",
		"",
		"## hostname good.example.com",
		"changed: yesterday", // 8: not RFC 3339
		"",
		"bad time",
		"",
		"## hostname ok.example.com", // 12
		"",
		"fine",
		"",
		"## hostname utf.example.com",
		"",
		"bad \xff byte", // 18: invalid UTF-8
		"",
		"## hostname WWW.Example.com", // 20
		"",
		"first",
		"",
		"## hostname www.example.com.", // 24: the same value again
		"",
		"second",
		"",
		"## ASN AS13335", // 28
		"",
		"after",
		"",
	}, "\n")
	f := notes.Parse([]byte(data))

	var lines []int
	for _, p := range f.Problems {
		lines = append(lines, p.Line)
		if p.Text == "" {
			t.Errorf("the problem on line %d doesn't say what it is", p.Line)
		}
	}
	slices.Sort(lines)
	if want := []int{3, 8, 18, 24}; !slices.Equal(lines, want) {
		t.Errorf("problems on lines %v, want %v: %+v", lines, want, f.Problems)
	}
	for val, want := range map[notes.Value]string{
		v(notes.Hostname, "ok.example.com"):  "fine",
		v(notes.Hostname, "www.example.com"): "first",
		v(notes.ASN, "AS13335"):              "after",
	} {
		if got, ok := text(f, val); !ok || got != want {
			t.Errorf("the readable note on %s = %q, %v; want %q", label(val), got, ok, want)
		}
	}
}

// unknownKinds holds an entry of a kind this nyx doesn't know and a finding of a category it
// doesn't know, around a note that is saved.
const (
	unknownBefore = "# Notes\n" +
		"\n" +
		"## widget thing-1\n" +
		"colour: blue\n" +
		"\n" +
		"Kept   as is.  \n" +
		"\n"
	unknownSaved = "## hostname a.example.com\n" +
		"changed: 2026-12-01T09:00:00+11:00\n" +
		"\n" +
		"old text\n" +
		"\n"
	unknownAfter = "## finding quantum www.example.com\n" +
		"changed: 2026-12-01T09:00:00+11:00\n" +
		"\n" +
		"Future   category.\t\n"
)

// An entry of an unknown kind and a finding of an unknown category are neither a problem nor
// changed by a save of another note.
func TestFormat_UnknownKinds(t *testing.T) {
	t.Parallel()
	data := unknownBefore + unknownSaved + unknownAfter
	f := notes.Parse([]byte(data))
	if len(f.Problems) != 0 {
		t.Errorf("unknown kinds gave problems: %v", f.Problems)
	}
	if got, ok := text(f, hostA); !ok || got != "old text" {
		t.Errorf("the known note beside unknown kinds = %q, %v; want old text", got, ok)
	}

	dir := t.TempDir()
	writeNotes(t, dir, data)
	save(t, notes.Request{Dir: dir, Value: hostA, Text: "new text", Snapshot: snapshot(f, hostA), Now: now})
	got := readNotes(t, dir)
	if !strings.HasPrefix(got, unknownBefore) || !strings.HasSuffix(got, unknownAfter) {
		t.Errorf("a save changed the entries of unknown kind:\n got %q\nwant %q + the saved note + %q", got, unknownBefore, unknownAfter)
	}
	if !strings.Contains(got, "new text") {
		t.Errorf("the saved note isn't in the file:\n%s", got)
	}
}

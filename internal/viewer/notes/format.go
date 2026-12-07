package notes

import (
	"bytes"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// File is notes.md as read: the notes it holds and the problems that stop it being saved over.
type File struct {
	Entries  []Entry
	Problems []Problem
}

// Entry is one note.
type Entry struct {
	Value Value
	// Changed is when the note was last changed, in the zone it was written with; zero when the
	// entry has no changed: line.
	Changed time.Time
	Text    string
}

// Problem is a part of notes.md that can't be read as notes.
type Problem struct {
	// Line is the 1-based line the problem is on.
	Line int
	Text string
}

// Error names the problem and its line.
func (p Problem) Error() string {
	return fmt.Sprintf("notes.md line %d: %s", p.Line, p.Text)
}

// Parse reads the contents of notes.md. A part it can't read is a problem, and parsing goes on at
// the next entry, so every readable note is still returned. An entry of a kind this nyx doesn't
// know, and a finding of a category it doesn't know, are neither returned nor a problem.
func Parse(data []byte) File {
	f, _ := parse(data)
	return f
}

// Lookup finds the entry for the value v, compared by key.
func (f File) Lookup(v Value) (Entry, bool) {
	want, ok := v.Key()
	if !ok {
		return Entry{}, false
	}
	for _, e := range f.Entries {
		if k, ok := e.Value.Key(); ok && k == want {
			return e, true
		}
	}
	return Entry{}, false
}

// span is the bytes of one entry in the file, from its heading to the next heading or the end,
// with the key it is found by. key is "" for an entry of unknown kind, and one that is a problem.
type span struct {
	start, end int
	key        Key
}

const (
	headingPrefix = "## "
	changedPrefix = "changed:"
)

// textLine is one line of the file: its bytes with their line ending, and its content without.
type textLine struct {
	num        int // 1-based
	start, end int
	content    string
}

// splitLines splits data at "\n". A "\r" before it is not part of the content.
func splitLines(data []byte) []textLine {
	var lines []textLine
	for start := 0; start < len(data); {
		end := len(data)
		next := end
		if i := bytes.IndexByte(data[start:], '\n'); i >= 0 {
			end = start + i
			next = end + 1
		}
		content := strings.TrimSuffix(string(data[start:end]), "\r")
		lines = append(lines, textLine{len(lines) + 1, start, next, content})
		start = next
	}
	return lines
}

// heading splits an entry's heading line into its kind word and value.
func heading(content string) (word, value string, ok bool) {
	rest, found := strings.CutPrefix(content, headingPrefix)
	if !found {
		return "", "", false
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "", "", false
	}
	i := strings.IndexFunc(rest, unicode.IsSpace)
	if i < 0 {
		return rest, "", true
	}
	return rest[:i], strings.TrimSpace(rest[i:]), true
}

// parse reads data into its notes and problems, and the span of each entry in it.
func parse(data []byte) (File, []span) {
	lines := splitLines(data)
	type head struct {
		line        int
		word, value string
	}
	var heads []head
	for i, l := range lines {
		if word, value, ok := heading(l.content); ok {
			heads = append(heads, head{i, word, value})
		}
	}
	var f File
	var spans []span
	firstLine := map[Key]int{}
	for n, hd := range heads {
		h := hd.line
		endLine := len(lines)
		if n+1 < len(heads) {
			endLine = heads[n+1].line
		}
		sp := span{start: lines[h].start, end: len(data)}
		if endLine < len(lines) {
			sp.end = lines[endLine].start
		}
		e, key, known, prob := parseEntry(hd.word, hd.value, lines[h:endLine])
		switch {
		case prob != nil:
			f.Problems = append(f.Problems, *prob)
		case !known:
		default:
			if first, dup := firstLine[key]; dup {
				f.Problems = append(f.Problems, Problem{lines[h].num, fmt.Sprintf("the same %s as the one on line %d", e.Value.Kind, first)})
				break
			}
			firstLine[key] = lines[h].num
			f.Entries = append(f.Entries, e)
			sp.key = key
		}
		spans = append(spans, sp)
	}
	return f, spans
}

// parseEntry reads one entry, whose first line is its heading and whose lines are the heading's
// to the next. known is false for an entry of unknown kind or a finding of unknown category,
// which is kept as is. A problem is the first part that can't be read, and no entry is returned.
func parseEntry(word, value string, lines []textLine) (e Entry, key Key, known bool, prob *Problem) {
	kind, ok := kindOf(word)
	if !ok {
		return Entry{}, "", false, nil
	}
	val := Value{kind, value}
	if kind == Finding && !knownFinding(value) {
		return Entry{}, "", false, nil
	}
	if !utf8.ValidString(lines[0].content) {
		return Entry{}, "", false, &Problem{lines[0].num, "the heading isn't valid UTF-8"}
	}
	key, ok = val.Key()
	if !ok {
		return Entry{}, "", false, &Problem{lines[0].num, fmt.Sprintf("%q isn't a valid %s", value, kind)}
	}
	e = Entry{Value: val}
	body := lines[1:]
	if len(body) > 0 {
		if rest, found := strings.CutPrefix(body[0].content, changedPrefix); found {
			if !utf8.ValidString(body[0].content) {
				return Entry{}, "", false, &Problem{body[0].num, "the changed: line isn't valid UTF-8"}
			}
			t, err := time.Parse(time.RFC3339, strings.TrimSpace(rest))
			if err != nil {
				return Entry{}, "", false, &Problem{body[0].num, fmt.Sprintf("changed: %q isn't a time like 2026-12-07T10:15:00+11:00", strings.TrimSpace(rest))}
			}
			e.Changed = t
			body = body[1:]
		}
	}
	text := make([]string, 0, len(body))
	for _, l := range body {
		if !utf8.ValidString(l.content) {
			return Entry{}, "", false, &Problem{l.num, "the text isn't valid UTF-8"}
		}
		text = append(text, unescapeLine(l.content))
	}
	e.Text = trimText(strings.Join(text, "\n"))
	return e, key, true, nil
}

// escapeLine writes a text line so that it can't be read as a heading: a line that starts with
// "##", after any "\", gets one more "\".
func escapeLine(l string) string {
	if strings.HasPrefix(strings.TrimLeft(l, `\`), "##") {
		return `\` + l
	}
	return l
}

// unescapeLine is escapeLine's inverse.
func unescapeLine(l string) string {
	if strings.HasPrefix(l, `\`) && strings.HasPrefix(strings.TrimLeft(l, `\`), "##") {
		return l[1:]
	}
	return l
}

// normaliseText turns every line ending into "\n" and trims blank lines from the start of the
// text and white space from its end, as reading an entry's text does.
func normaliseText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return trimText(s)
}

// trimText removes the blank lines at the start of s and the white space at its end.
func trimText(s string) string {
	for {
		i := strings.IndexByte(s, '\n')
		if i < 0 || strings.TrimSpace(s[:i]) != "" {
			break
		}
		s = s[i+1:]
	}
	s = strings.TrimRightFunc(s, unicode.IsSpace)
	if strings.TrimSpace(s) == "" {
		return ""
	}
	return s
}

// render writes an entry as notes.md holds it: its heading, its changed: line, a blank line, its
// text with the lines that could be headings escaped, and a blank line.
func render(v Value, changed time.Time, text string) string {
	var b strings.Builder
	b.WriteString(headingPrefix + v.Kind.String() + " " + strings.TrimSpace(v.Text) + "\n")
	b.WriteString(changedPrefix + " " + changed.Format(time.RFC3339) + "\n\n")
	for l := range strings.SplitSeq(text, "\n") {
		b.WriteString(escapeLine(l) + "\n")
	}
	b.WriteString("\n")
	return b.String()
}

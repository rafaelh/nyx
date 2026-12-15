package notes

import "strings"

// Status is how a reviewer has acknowledged a finding. A note on a finding acknowledges it when
// the first line of its text is "status: <status>". nyx recon findings and nyx view hide the
// findings it acknowledges unless asked to show them. The zero Status is none.
type Status string

// The statuses a note can give a finding.
const (
	// Accepted is a risk the organisation accepts.
	Accepted Status = "accepted"
	// InProgress is a finding whose fix is under way.
	InProgress Status = "in-progress"
	// FalsePositive is a finding that is not what it seems.
	FalsePositive Status = "false-positive"
)

// Statuses are the statuses, in the order help lists them.
var Statuses = []Status{Accepted, InProgress, FalsePositive}

// statusPrefix starts the line of a note's text that gives its status.
const statusPrefix = "status:"

// ParseStatus is the status word names, ignoring case and the white space around it, and false
// when it names none.
func ParseStatus(word string) (Status, bool) {
	word = strings.TrimSpace(word)
	for _, s := range Statuses {
		if strings.EqualFold(word, string(s)) {
			return s, true
		}
	}
	return "", false
}

// StatusOf is the status the note's text gives in its first line, "status: <status>", in any
// case; false when the first line gives none.
func StatusOf(text string) (Status, bool) {
	first, _, _ := strings.Cut(strings.TrimLeft(text, " \t\n"), "\n")
	return statusLine(first)
}

// statusLine is the status line gives, when it is a status line.
func statusLine(line string) (Status, bool) {
	line = strings.TrimSpace(line)
	if len(line) < len(statusPrefix) || !strings.EqualFold(line[:len(statusPrefix)], statusPrefix) {
		return "", false
	}
	return ParseStatus(line[len(statusPrefix):])
}

// WithStatus is the note's text with its status line made s, keeping the rest of the text, or
// without one when s is "". The status line is the first, then a blank line, then the rest.
func WithStatus(text string, s Status) string {
	rest := normaliseText(text)
	first, after, _ := strings.Cut(rest, "\n")
	if _, ok := statusLine(first); ok {
		rest = trimText(after)
	}
	switch {
	case s == "":
		return rest
	case rest == "":
		return statusPrefix + " " + string(s)
	}
	return statusPrefix + " " + string(s) + "\n\n" + rest
}

// WithParagraph is text with para added after it, separated by a blank line, unless one of its
// paragraphs already is para, so that saying the same thing twice writes it once.
func WithParagraph(text, para string) string {
	para = normaliseText(para)
	if para == "" {
		return text
	}
	for p := range strings.SplitSeq(normaliseText(text), "\n\n") {
		if trimText(p) == para {
			return text
		}
	}
	if strings.TrimSpace(text) == "" {
		return para
	}
	return text + "\n\n" + para
}

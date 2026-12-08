package viewer

import (
	"strings"

	"github.com/alecthomas/chroma/v2"
	"github.com/alecthomas/chroma/v2/lexers"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
)

// codeRun is a run of a code value in one Viewer role ("" for plain), bold when it is a match.
type codeRun struct {
	text, role string
	bold       bool
}

// ellipsis marks where a snippet's line was cut.
const ellipsis = "…"

// highlight is code, one or more lines, in runs a line: coloured as the language path's name
// says it is, when chroma knows one, with each match of match (in any ASCII case) bold in
// code-match, and the "…" a cut end of a line shows faint. The lines are lexed together, so that
// a token that spans lines is coloured on each. A lexer that does not give back code exactly
// leaves it uncoloured.
func highlight(code, path, match string) [][]codeRun {
	lines := strings.Split(code, "\n")
	head, tail := make([]bool, len(lines)), make([]bool, len(lines))
	for i, l := range lines {
		l, head[i] = strings.CutPrefix(l, ellipsis)
		lines[i], tail[i] = strings.CutSuffix(l, ellipsis)
	}
	body := strings.Join(lines, "\n")
	out := splitLines(overlay(lex(body, path), body, match))
	for i := range out {
		if head[i] {
			out[i] = append([]codeRun{{text: ellipsis, role: "faint"}}, out[i]...)
		}
		if tail[i] {
			out[i] = append(out[i], codeRun{text: ellipsis, role: "faint"})
		}
	}
	return out
}

// splitLines is runs, which may hold line breaks, a line at a time: one more line than they hold
// breaks.
func splitLines(runs []codeRun) [][]codeRun {
	out := [][]codeRun{nil}
	for _, r := range runs {
		for {
			part, rest, broke := strings.Cut(r.text, "\n")
			if part != "" {
				out[len(out)-1] = append(out[len(out)-1], codeRun{text: part, role: r.role, bold: r.bold})
			}
			if !broke {
				break
			}
			out = append(out, nil)
			r.text = rest
		}
	}
	return out
}

// lex is code in the roles of its tokens, or one plain run when no lexer is known for path or
// the tokens do not make up code.
func lex(code, path string) []codeRun {
	if code == "" || path == "" {
		return []codeRun{{text: code}}
	}
	l := lexers.Match(path)
	if l == nil {
		return []codeRun{{text: code}}
	}
	return tokenRuns(chroma.Coalesce(l), code, func(tok chroma.Token) (string, bool) {
		return codeRole(tok.Type), false
	})
}

// tokenRuns is code as l lexes it, each token in the role, and bold or not, that style gives it,
// with neighbouring tokens drawn alike joined in one run. It is one plain run when lexing fails
// or the tokens do not make up code. A lexer may end the last line it was given.
func tokenRuns(l chroma.Lexer, code string, style func(chroma.Token) (role string, bold bool)) (runs []codeRun) {
	plain := []codeRun{{text: code}}
	defer func() {
		if recover() != nil { // a lexer for a fenced block within Markdown panics on its errors
			runs = plain
		}
	}()
	it, err := l.Tokenise(nil, code)
	if err != nil {
		return plain
	}
	var got strings.Builder
	for _, tok := range it.Tokens() {
		if tok.Value == "" {
			continue
		}
		got.WriteString(tok.Value)
		role, bold := style(tok)
		if n := len(runs); n > 0 && runs[n-1].role == role && runs[n-1].bold == bold {
			runs[n-1].text += tok.Value
			continue
		}
		runs = append(runs, codeRun{text: tok.Value, role: role, bold: bold})
	}
	switch got.String() {
	case code:
		return runs
	case code + "\n":
		return trimNewline(runs)
	}
	return plain
}

// trimNewline is runs without the line break that ends the last of them.
func trimNewline(runs []codeRun) []codeRun {
	if len(runs) == 0 {
		return runs
	}
	last := &runs[len(runs)-1]
	if last.text = strings.TrimSuffix(last.text, "\n"); last.text == "" {
		runs = runs[:len(runs)-1]
	}
	return runs
}

// codeRole is the Viewer role of a token of type t, or "" for one drawn plain.
func codeRole(t chroma.TokenType) string {
	switch {
	case t.InCategory(chroma.Comment):
		return "code-comment"
	case t.InCategory(chroma.Keyword):
		return "code-keyword"
	case t.InSubCategory(chroma.LiteralString):
		return "code-string"
	case t.InSubCategory(chroma.LiteralNumber):
		return "code-number"
	case t == chroma.NameTag, t == chroma.NameAttribute, t == chroma.NameClass, t == chroma.NameDecorator,
		t.InSubCategory(chroma.NameFunction), t.InSubCategory(chroma.NameBuiltin):
		return "code-name"
	}
	return ""
}

// overlay splits runs, which make up code, so that each match of match in code is a run of its own
// in code-match, bold.
func overlay(runs []codeRun, code, match string) []codeRun {
	var at [][2]int
	for from := 0; match != "" && from <= len(code)-len(match); {
		i := indexFoldASCII(code[from:], match)
		if i < 0 {
			break
		}
		at = append(at, [2]int{from + i, from + i + len(match)})
		from += i + len(match)
	}
	if len(at) == 0 {
		return runs
	}
	var out []codeRun
	add := func(r codeRun) {
		if r.text != "" {
			out = append(out, r)
		}
	}
	pos, m := 0, 0 // the byte of code the next run starts at, and the next match
	for _, r := range runs {
		for r.text != "" {
			end := pos + len(r.text)
			for m < len(at) && at[m][1] <= pos {
				m++
			}
			if m == len(at) || at[m][0] >= end {
				add(r)
				pos = end
				break
			}
			lo, hi := max(at[m][0], pos), min(at[m][1], end)
			add(codeRun{text: r.text[:lo-pos], role: r.role})
			add(codeRun{text: r.text[lo-pos : hi-pos], role: "code-match", bold: true})
			r.text = r.text[hi-pos:]
			pos = hi
		}
	}
	return out
}

// indexFoldASCII is the byte index of the first match of sub in s, comparing ASCII letters
// regardless of case and every other byte exactly, or -1.
func indexFoldASCII(s, sub string) int {
	lower := func(b byte) byte {
		if 'A' <= b && b <= 'Z' {
			return b + 'a' - 'A'
		}
		return b
	}
next:
	for i := 0; i+len(sub) <= len(s); i++ {
		for j := range len(sub) {
			if lower(s[i+j]) != lower(sub[j]) {
				continue next
			}
		}
		return i
	}
	return -1
}

// wrapRuns breaks runs into lines of at most w cells, keeping every character: code is broken
// where the width ends, not at its spaces.
func wrapRuns(runs []codeRun, w int) [][]codeRun {
	w = max(w, 1)
	var lines [][]codeRun
	var cur []codeRun
	used := 0
	for _, r := range runs {
		for r.text != "" {
			if used == w {
				lines, cur, used = append(lines, cur), nil, 0
			}
			head, n := screen.Take(r.text, w-used)
			if head == "" {
				if used > 0 { // a wide rune that does not fit starts the next line
					lines, cur, used = append(lines, cur), nil, 0
					continue
				}
				head, _ = splitCells(r.text, w)
				n = layout.Measure(head)
			}
			cur = append(cur, codeRun{text: head, role: r.role, bold: r.bold})
			used += n
			r.text = r.text[len(head):]
		}
	}
	return append(lines, cur)
}

// codeSpans are the spans that draw runs: a bold run bold, and any other as valueSpan draws its
// role.
func (m *model) codeSpans(runs []codeRun) screen.Line {
	l := make(screen.Line, 0, len(runs))
	for _, r := range runs {
		if r.bold {
			l = append(l, m.bold(r.role, r.text))
		} else {
			l = append(l, m.valueSpan(r.role, r.text))
		}
	}
	return l
}

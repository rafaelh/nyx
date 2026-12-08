package viewer

import (
	"strings"

	"github.com/alecthomas/chroma/v2"
	"github.com/alecthomas/chroma/v2/lexers"
)

// The Viewer roles of a note's Markdown.
const (
	roleMDHeading = "md-heading"
	roleMDStrong  = "md-strong"
	roleMDEmph    = "md-emph"
	roleMDDeleted = "md-deleted"
	roleMDCode    = "md-code"
	roleMDMarker  = "md-marker"
	roleMDLink    = "md-link"
	roleMDURL     = "md-url"
)

// markdown is note, which is Markdown, in runs a line, as markdownRuns colours it.
func markdown(note string) [][]codeRun { return splitLines(markdownRuns(note)) }

// markdownRuns is note, which is Markdown, in runs of its roles: headings and strong text bold,
// and the code of a fenced block whose language chroma knows coloured as that language is. A
// note's last line is lexed as if a line break ended it, as the lexer finds a heading or a list
// item only on a line that ends. The runs hold note's line breaks.
func markdownRuns(note string) []codeRun {
	if note == "" {
		return nil
	}
	return trimNewline(tokenRuns(lexers.Markdown, note+"\n", markdownStyle()))
}

// markdownStyle gives the role of each token of a note in turn, and whether it is bold. The lexer
// gives the tokens of a fenced block's code in the types the block's language gives them, which
// the code- roles colour, while the rest of a fenced block is code. Outside a fenced block, each
// token's type says what part of Markdown it is.
func markdownStyle() func(chroma.Token) (string, bool) {
	// fence is whether the token is within a fenced block, header whether it is on the block's
	// opening line still, and known whether chroma knows the block's language.
	var fence, header, known bool
	return func(tok chroma.Token) (string, bool) {
		isString := tok.Type == chroma.LiteralString
		switch {
		case !fence && isString && strings.HasPrefix(tok.Value, "```"):
			// "```" then the language and the line break, or "```\n" whole with no language.
			fence, header, known = true, tok.Value == "```", false
			return roleMDCode, false
		case header:
			if tok.Value == "\n" {
				header = false
			} else {
				known = lexers.Get(tok.Value) != nil
			}
			return roleMDCode, false
		case fence && isString && tok.Value == "```":
			fence = false
			return roleMDCode, false
		case fence:
			if r := codeRole(tok.Type); r != "" || known {
				return r, false
			}
			return roleMDCode, false
		}
		return markdownRole(tok.Type)
	}
}

// markdownRole is the role of a token of type t outside a fenced block, and whether it is bold.
func markdownRole(t chroma.TokenType) (string, bool) {
	switch {
	case t == chroma.GenericHeading, t == chroma.GenericSubheading:
		return roleMDHeading, true
	case t == chroma.GenericStrong:
		return roleMDStrong, true
	case t == chroma.GenericEmph: // emphasis, and a quote's text
		return roleMDEmph, false
	case t == chroma.GenericDeleted:
		return roleMDDeleted, false
	case t == chroma.LiteralStringBacktick:
		return roleMDCode, false
	case t.InCategory(chroma.Keyword): // a list item's or a quote's marker, and a task's box
		return roleMDMarker, false
	case t == chroma.NameTag:
		return roleMDLink, false
	case t == chroma.NameAttribute:
		return roleMDURL, false
	}
	return codeRole(t), false // an HTML comment, and YAML front matter
}

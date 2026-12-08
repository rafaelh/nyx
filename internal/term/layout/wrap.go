package layout

import "strings"

// Mode is how a block of text may be broken into lines.
type Mode int

const (
	// None breaks only at "\n". It is the mode of a table column that never wraps.
	None Mode = iota
	// Spaces breaks only at spaces: not after hyphens, slashes or other punctuation.
	Spaces
	// Commas breaks only after ", ". A segment too long for a line falls back to
	// Spaces within it.
	Commas
)

// Span is a piece of text and how to style it.
type Span struct {
	// Text is plain: already sanitised and redacted, with no escape sequence.
	Text string
	// Style applies palette formatting after wrapping; nil leaves text plain.
	Style func(string) string
	// Keep makes a span unbreakable, including the rest of any word containing it. It is
	// used for badges and padded names.
	Keep bool
}

// Plain is a single unstyled span.
func Plain(text string) []Span { return []Span{{Text: text}} }

// Wrap returns at least one line, reserving first cells for a caller-written prefix and
// indenting later lines by rest spaces. Newlines force breaks. Spaces are preserved except the
// single space consumed at a wrap.
//
// Oversized words move to a fresh line, then split by cell width unless Protected or containing
// Keep; those may overflow. Styling is applied after line breaks so escape sequences never span
// lines.
func Wrap(spans []Span, width, first, rest int, mode Mode) []string {
	if mode == None {
		width = 1 << 30
	}
	e := &engine{width: width, rest: rest, curW: first}
	e.feed(tokenise(spans), mode)
	return e.render(spans)
}

// Hang writes prefix and aligns continuation lines beneath the following text, measuring prefix
// in cells without escapes. Other wrapping follows Wrap.
func Hang(prefix string, spans []Span, width int, mode Mode) []string {
	w := Measure(prefix)
	lines := Wrap(spans, width, w, w, mode)
	lines[0] = prefix + lines[0]
	return lines
}

// Words is the plain-output wrap: it breaks text at spaces to fit width cells after prefix,
// collapsing runs of whitespace and never splitting a word, so one too long for a line overflows.
// Continuation lines are indented two spaces when there is a prefix. prefix is measured without
// escapes, so it may be styled. With no words, the result is prefix without trailing spaces.
func Words(prefix, text string, width int) []string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return []string{strings.TrimRight(prefix, " ")}
	}
	rest := ""
	if prefix != "" {
		rest = "  "
	}
	lines := []string{prefix + words[0]}
	used := Measure(prefix) + Measure(words[0])
	for _, w := range words[1:] {
		if n := Measure(w); used+1+n <= width {
			lines[len(lines)-1] += " " + w
			used += 1 + n
			continue
		}
		lines = append(lines, rest+w)
		used = len(rest) + Measure(w)
	}
	return lines
}

// frag pairs a line fragment with one span style.
type frag struct {
	text string
	si   int // index into the spans, or -1 for no style
	w    int // width in cells
	keep bool
}

type word struct {
	frags []frag
	w     int
	whole bool // protected, or holds a Keep span: never broken
}

type tokKind int

const (
	tWord tokKind = iota
	tSpace
	tNL
)

type tok struct {
	kind tokKind
	word word
	sp   frag
}

// plain is the text of the word with no styling.
func (w word) plain() string {
	if len(w.frags) == 1 {
		return w.frags[0].text
	}
	var b strings.Builder
	for _, f := range w.frags {
		b.WriteString(f.text)
	}
	return b.String()
}

func tokenise(spans []Span) []tok {
	var z tokeniser
	for i, sp := range spans {
		si := i
		if sp.Style == nil {
			si = -1
		}
		if sp.Keep {
			z.keep(sp, si)
		} else {
			z.text(sp.Text, si)
		}
	}
	z.flush()
	return z.out
}

// tokeniser gathers the fragments of the current word until a space or newline ends it.
type tokeniser struct {
	out []tok
	cur word
}

func (z *tokeniser) flush() {
	if len(z.cur.frags) == 0 {
		return
	}
	for _, f := range z.cur.frags {
		z.cur.w += f.w
		z.cur.whole = z.cur.whole || f.keep
	}
	plain := z.cur.plain()
	if !z.cur.whole && len(z.cur.frags) > 1 {
		// Measure across fragments, as hardBreak and PadRight do, in case a span boundary
		// falls inside an emoji sequence.
		z.cur.w = Measure(plain)
	}
	z.cur.whole = z.cur.whole || Protected(plain)
	z.out = append(z.out, tok{kind: tWord, word: z.cur})
	z.cur = word{}
}

// keep adds an unbreakable span. A newline in it still forces a break, so no line holds one.
func (z *tokeniser) keep(sp Span, si int) {
	for k, part := range strings.Split(sp.Text, "\n") {
		if k > 0 {
			z.flush()
			z.out = append(z.out, tok{kind: tNL})
		}
		if part == "" {
			continue
		}
		styled := part
		if sp.Style != nil {
			styled = sp.Style(part)
		}
		z.cur.frags = append(z.cur.frags, frag{text: part, si: si, w: Measure(styled), keep: true})
	}
}

// text splits a breakable span at spaces and newlines.
func (z *tokeniser) text(text string, si int) {
	start := 0
	emit := func(end int) {
		if end > start {
			t := text[start:end]
			z.cur.frags = append(z.cur.frags, frag{text: t, si: si, w: Measure(t)})
		}
	}
	for j := range len(text) {
		c := text[j]
		if c != ' ' && c != '\n' {
			continue
		}
		emit(j)
		z.flush()
		if c == ' ' {
			z.out = append(z.out, tok{kind: tSpace, sp: frag{text: " ", si: si, w: 1}})
		} else {
			z.out = append(z.out, tok{kind: tNL})
		}
		start = j + 1
	}
	emit(len(text))
}

// unit is an indivisible wrapping group: one word, or in Commas mode all words through the next
// comma.
type unit struct {
	toks []tok
	w    int
}

type engine struct {
	width, rest int
	lines       [][]frag
	cur         []frag
	curW        int
	content     bool // a word is already on the current line
	pending     []frag
}

// feed delays spaces until the next word determines whether they fit or wrap.
func (e *engine) feed(toks []tok, mode Mode) {
	var u unit
	closeUnit := func() {
		if len(u.toks) > 0 {
			e.place(u)
			u = unit{}
		}
	}
	for i, t := range toks {
		switch t.kind {
		case tNL:
			closeUnit()
			e.flushTrailing()
			e.newLine()
		case tSpace:
			if mode == Commas && len(u.toks) > 0 && !endsWithComma(u) && nextIsWord(toks, i) {
				u.toks = append(u.toks, t)
				u.w++
				continue
			}
			closeUnit()
			e.pending = append(e.pending, t.sp)
		case tWord:
			if mode != Commas {
				e.place(unit{toks: []tok{t}, w: t.word.w})
				continue
			}
			u.toks = append(u.toks, t)
			u.w += t.word.w
		}
	}
	closeUnit()
	e.flushTrailing()
}

func endsWithComma(u unit) bool {
	last := u.toks[len(u.toks)-1]
	return last.kind == tWord && strings.HasSuffix(last.word.plain(), ",")
}

// nextIsWord reports whether the run of spaces at toks[i] is followed by a word.
func nextIsWord(toks []tok, i int) bool {
	for ; i < len(toks); i++ {
		if toks[i].kind != tSpace {
			return toks[i].kind == tWord
		}
	}
	return false
}

// endLine finishes the current line, leaving a blank continuation line without its indent.
func (e *engine) endLine() {
	if len(e.lines) > 0 && e.rest > 0 && len(e.cur) == 1 {
		e.cur = nil // only the indent, which would leave trailing spaces
	}
	e.lines = append(e.lines, e.cur)
}

func (e *engine) newLine() {
	e.endLine()
	e.cur = nil
	if e.rest > 0 {
		e.cur = []frag{{text: strings.Repeat(" ", e.rest), si: -1, w: e.rest}}
	}
	e.curW = e.rest
	e.content = false
}

// flushPending writes the held spaces to the line.
func (e *engine) flushPending() {
	for _, f := range e.pending {
		e.cur = append(e.cur, f)
		e.curW += f.w
	}
	e.pending = nil
}

// flushTrailing writes the held spaces at the end of a line, as many as fit.
func (e *engine) flushTrailing() {
	room := max(0, e.width-e.curW)
	if len(e.pending) > room {
		e.pending = e.pending[:room]
	}
	e.flushPending()
}

func (e *engine) place(u unit) {
	for {
		if e.curW+len(e.pending)+u.w <= e.width {
			e.flushPending()
			e.add(u)
			return
		}
		if !e.content {
			// Spaces carried over from a break give way to a word that fits without them,
			// so it is not split only to keep them.
			if len(e.pending) > 0 && e.curW+u.w <= e.width {
				e.pending = nil
				continue
			}
			// A first line that starts past the later indent moves a word that fits on a
			// fresh line there, rather than splitting it or letting it overflow.
			if e.curW > e.rest && e.rest+u.w <= e.width {
				e.pending = nil
				e.newLine()
				continue
			}
			break
		}
		// Consume only the break space, preserving additional whitespace.
		if len(e.pending) > 0 {
			e.pending = e.pending[1:]
		}
		e.newLine()
	}
	if len(u.toks) == 1 {
		w := u.toks[0].word
		e.flushPending()
		if w.whole {
			e.add(u)
			return
		}
		e.hardBreak(w)
		return
	}
	// Fall back to word wrapping inside an oversized comma segment.
	for _, t := range u.toks {
		if t.kind == tSpace {
			e.pending = append(e.pending, t.sp)
			continue
		}
		e.place(unit{toks: []tok{t}, w: t.word.w})
	}
}

func (e *engine) add(u unit) {
	for _, t := range u.toks {
		if t.kind == tSpace {
			e.cur = append(e.cur, t.sp)
			continue
		}
		e.cur = append(e.cur, t.word.frags...)
	}
	e.curW += u.w
	e.content = true
}

type cell struct {
	r    rune
	si   int
	w    int
	join bool // a U+FE0F or the second regional indicator of a flag: drawn with the rune before
}

// cellsOf lists the runes of w with their widths and styles.
func cellsOf(w word) []cell {
	var rs []cell
	var c Counter
	flag := false // the last rune is a regional indicator that opens a flag
	for _, f := range w.frags {
		for _, r := range f.text {
			ri := r >= 0x1f1e6 && r <= 0x1f1ff
			join := r == 0xfe0f || ri && flag
			flag = ri && !flag
			rs = append(rs, cell{r, f.si, c.Next(r), join})
		}
	}
	return rs
}

// hardBreak splits oversized words by cell width, keeping zero-width runes, variation selectors
// and the halves of a flag with the preceding rune. Each iteration consumes at least one rune.
func (e *engine) hardBreak(w word) {
	rs := cellsOf(w)
	for {
		total := 0
		for _, c := range rs {
			total += c.w
		}
		avail := e.width - e.curW
		if total <= avail {
			e.addCells(rs)
			e.content = true
			return
		}
		first := rs[0].w
		if len(rs) > 1 && rs[1].join {
			first += rs[1].w // the selector that widens the first rune, or the rest of a flag
		}
		if avail < first && e.curW > e.rest && e.width-e.rest >= first {
			e.newLine() // the first rune fits on a fresh line but not after this prefix
			continue
		}
		if avail <= 0 {
			// An indent at or past the width leaves no room at all: overflow the word
			// rather than set one rune a line.
			e.addCells(rs)
			e.content = true
			return
		}
		n, used := 0, 0
		for n < len(rs) && (used+rs[n].w <= avail || n == 0) {
			used += rs[n].w
			n++
		}
		if n > 1 && n < len(rs) && rs[n].join {
			n-- // the rune that completes rs[n-1] does not fit: move them on together
		}
		for n < len(rs) && (rs[n].w == 0 || rs[n].join) {
			n++
		}
		e.addCells(rs[:n])
		rs = rs[n:]
		if len(rs) == 0 {
			e.content = true
			return
		}
		e.newLine()
	}
}

func (e *engine) addCells(rs []cell) {
	for i := 0; i < len(rs); {
		j := i
		var b strings.Builder
		w := 0
		for j < len(rs) && rs[j].si == rs[i].si {
			b.WriteRune(rs[j].r)
			w += rs[j].w
			j++
		}
		e.cur = append(e.cur, frag{text: b.String(), si: rs[i].si, w: w})
		e.curW += w
		i = j
	}
}

// render styles consecutive fragments from the same span together on each line.
func (e *engine) render(spans []Span) []string {
	e.endLine()
	out := make([]string, len(e.lines))
	var run strings.Builder
	for i, l := range e.lines {
		var b strings.Builder
		for j := 0; j < len(l); {
			k := j + 1
			if !l[j].keep {
				for k < len(l) && l[k].si == l[j].si && !l[k].keep {
					k++
				}
			}
			si := l[j].si
			if si < 0 {
				for _, f := range l[j:k] {
					b.WriteString(f.text)
				}
				j = k
				continue
			}
			run.Reset()
			for _, f := range l[j:k] {
				run.WriteString(f.text)
			}
			if run.Len() > 0 {
				b.WriteString(spans[si].Style(run.String()))
			}
			j = k
		}
		out[i] = b.String()
	}
	return out
}

// measureSpans returns natural line width and the widest unbreakable token in one pass, using
// Wrap's whitespace and protection rules.
func measureSpans(spans []Span) (natural, unbreakable int) {
	line := 0
	for _, t := range tokenise(spans) {
		switch t.kind {
		case tNL:
			line = 0
		case tSpace:
			line += t.sp.w
		case tWord:
			line += t.word.w
			if t.word.whole {
				unbreakable = max(unbreakable, t.word.w)
			}
		}
		natural = max(natural, line)
	}
	return natural, unbreakable
}

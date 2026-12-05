package dnsname

import (
	"bytes"
	"iter"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// Form is how a text writes its characters, which decides what a backslash in it means.
type Form uint8

const (
	// Markup is web text: HTML, scripts, JSON and header values. A backslash begins a script
	// escape, except in a Windows path.
	Markup Form = iota
	// Presentation is a DNS value in its presentation form, as a TXT value arrives: \DDD is the
	// byte of that decimal value, and a backslash before any other character is that character.
	// The value it gives is read as Raw text.
	Presentation
	// Raw is text as a service sent it, such as a banner: a backslash is itself, and separates.
	Raw
)

// HostnamesIn yields the hostnames written in text, once per occurrence and in the order they
// appear, so a caller removes repeats. It makes one pass over the bytes with a buffer of one
// name, copies nothing of the text and stops as soon as the caller does.
//
// Every character, once escapes are decoded, is a name character (A-Z, a-z, 0-9, dot and
// hyphen, and a letter or mark of the Latin, Greek or Cyrillic script), a rejecting character or
// a separator. A maximal run of name and rejecting characters has the dots and hyphens at its ends
// trimmed (so a name pressed against an HTML comment's dashes is read) and is yielded when it holds
// no rejecting character, is at most 253 bytes, has at least two labels and only valid labels. A
// run with a non-ASCII letter is yielded in its ASCII form (bücher.example.com gives
// xn--bcher-kva.example.com), and one IDNA refuses gives nothing; a run is lower-cased. A longer
// run is skipped to its end without being buffered. A run is read whole, so a name followed by more
// labels (www.example.com.evil.net) is that longer name, and a name with an underscore label
// (_dmarc.example.com) gives nothing rather than the part after it. The rejecting characters are an
// underscore, a byte of 0x80 or more that is not valid UTF-8, and an escaped byte that is not part
// of a valid UTF-8 sequence of escaped bytes. A combining mark such as a diacritic is a name
// character right after one (the decomposed form of bücher.example.com is read as the composed
// form); every other character separates, so a name inside Chinese, Japanese or emoji text is read.
//
// Escapes are decoded in line, each to one character that is then classed as above: %XX; \uXXXX,
// \u{X...} (one to six hex digits) and \xXX; &#DDD; and &#xHH;, &amp; being an ampersand and no
// other named entity decoded. A reference without its semicolon ends before a digit that would take
// it to U+0100 or beyond, so &#x2F&#x2Fapi.example.com gives api.example.com, except that a decimal
// one that would end on a character no link holds (not printable ASCII) takes every digit (&#20013api.example.com gives
// api.example.com); one with it takes every digit (more than seven separate). Escaped bytes that form a UTF-8 sequence (%E4%B8%AD) are
// that character, so escaped Chinese text separates as written Chinese text does. A decoded %, \ or
// & begins a new escape with the input that follows it, so %252F, \\u002f and &amp;#x2F; are read
// through. Each step consumes input, so the pass stays linear. An escape that would run on past the
// end of the text counts as reaching it.
//
// What a backslash means depends on form. In Markup it begins a script escape: \ and one to three
// octal digits, the byte of that value (\057 is a slash; a first digit of 4 to 7 takes at most two);
// \n, \r, \t, \b, \f and \v, which separate; \ and any other ASCII letter, which rejects, as does a
// \u or \x that lacks its digits (a regular expression such as \w\.example\.com must not give
// w.example.com); and \ and any other character, which is that character (\/ is a slash, \. a
// dot). A backslash in a Windows path separates instead, up to the end of the word (whitespace, a
// quote, < or >): a path begins at a drive (C:\), at a doubled backslash, written as two or four,
// that begins a word and is followed by a letter but not by a whole \u or \x escape
// (\\fileserver.example.com\share, or "\\\\fileserver.example.com\\share" in a script), and
// after an escape that is not one, which still rejects its run when the backslash was written
// (C:\sites\new.example.com and C:\users\x.example.com give the last name), and separates when the
// backslash was decoded (\\s). In Presentation, \DDD is the byte of that decimal value (a value
// over 255 separates, and a backslash and fewer than three digits separates, taking the digits) and
// \ and any other character is that character; the text it gives is Raw, where a backslash,
// written or decoded, separates.
//
// With cut, a run that reaches the end of the text is not yielded, as the text was cut there and
// the name may have been longer.
func HostnamesIn[T ~string | ~[]byte](text T, form Form, cut bool) iter.Seq[string] {
	return func(yield func(string) bool) {
		var r nameReader
		r.yield = yield
		path := false // a Markup backslash is a Windows path's separator until the word ends
		for i := 0; i < len(text); {
			path = path && !wordEnd(text[i])
			e := charAt(text, i, form, path)
			path = path || e.path && form == Markup
			i = e.next
			switch e.class {
			case clName:
				r.name(e.ch | 0x20) // the bit lowers a letter and leaves a digit or hyphen
			case clDot:
				r.dot()
			case clLetter:
				r.letter(e.r)
			case clReject:
				r.reject()
			case clMark: // a diacritic is part of the character before it
				if r.touching() {
					r.mark(e.r)
				} else if !r.flush(cut && e.truncated) {
					return
				}
			default:
				if !r.flush(cut && e.truncated) {
					return
				}
			}
		}
		r.flush(cut)
	}
}

// charAt decodes the character, written or escaped, at text[i], path saying a Markup backslash is
// a Windows path's separator. Its path is set when a path begins there.
func charAt[T ~string | ~[]byte](text T, i int, form Form, path bool) escape {
	b := text[i]
	switch class := byteClass[b]; class {
	case clHigh:
		ru, size := runeAt(text, i)
		return escape{class: highClass(ru, ru == utf8.RuneError && size == 1), r: ru, next: i + size}
	case clBackslash:
		switch {
		case form == Raw || path:
			return escape{class: clSep, next: i + 1}
		case form == Markup && pathAt(text, i):
			return escape{class: clSep, next: i + 1, path: true}
		}
		return decodeEscape(text, i+1, b, form)
	case clPercent, clAmp:
		return decodeEscape(text, i+1, b, form)
	default:
		return escape{class: class, ch: b, next: i + 1}
	}
}

// MaxNameLen is the longest DNS name in its text form, without the final dot.
const MaxNameLen = 253

// maxLabelLen is the longest DNS label.
const maxLabelLen = 63

// The classes of a character once decoded. The introducers are the three characters that begin
// an escape; clHigh is a byte of 0x80 or more, which begins a UTF-8 sequence.
const (
	clSep byte = iota
	clName
	clDot
	clReject
	clHigh
	clPercent
	clBackslash
	clAmp
	clLetter // a non-ASCII letter or mark of the Latin, Greek or Cyrillic script
	clMark   // a combining mark of no script of its own, such as a diacritic
)

// byteClass is the class of each byte read as itself.
var byteClass = func() (t [256]byte) {
	for b := range 256 {
		switch {
		case b >= 0x80:
			t[b] = clHigh
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9', b == '-':
			t[b] = clName
		}
	}
	t['.'], t['_'] = clDot, clReject
	t['%'], t['\\'], t['&'] = clPercent, clBackslash, clAmp
	return t
}()

// introducer reports whether c begins an escape.
func introducer(c byte) bool { return c == '%' || c == '\\' || c == '&' }

// wordEnd reports whether b ends the word a Windows path is in.
func wordEnd(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', '"', '\'', '`', '<', '>':
		return true
	}
	return false
}

// pathAt reports whether the backslash at text[i] begins a Windows path: it follows a drive
// letter and colon that no name character comes before, or it is the first of two backslashes, or
// of four as a script string writes two, that begin a word and are followed by a letter that does
// not begin a whole \u or \x escape.
func pathAt[T ~string | ~[]byte](text T, i int) bool {
	if i >= 2 && text[i-1] == ':' && asciiLetter(text[i-2]) && (i == 2 || byteClass[text[i-3]] == clSep) {
		return true
	}
	if i > 0 && !wordEnd(text[i-1]) {
		return false
	}
	j := i
	for j < len(text) && j-i < 4 && text[j] == '\\' {
		j++
	}
	if n := j - i; n != 2 && n != 4 || j >= len(text) || !asciiLetter(text[j]) {
		return false
	}
	if c := text[j]; c == 'u' || c == 'x' {
		_, _, state := hexEscape(text, j, c == 'u')
		return state == -1
	}
	return true
}

func asciiLetter(b byte) bool { return b|0x20 >= 'a' && b|0x20 <= 'z' }

// nameReader is the run being read: its name so far and whether it can still be a name. Dots and
// hyphens after the last letter or digit wait in a tail and are written only when another letter
// or digit follows, so those at either end of a run are trimmed. Lengths are counted in
// characters other than combining marks, which IDNA composes with the letter before them, so the
// count bounds the name's ASCII form from below; they are checked exactly once a name with a
// non-ASCII letter has its ASCII form.
type nameReader struct {
	yield func(string) bool
	// buf has room for MaxNameLen counted characters of any width after marks fill half of it.
	buf     [2 * MaxNameLen * utf8.UTFMax]byte
	n       int  // bytes in buf, which ends in a letter or digit
	chars   int  // characters in buf
	dots    int  // dots in the tail
	hyph    int  // hyphens in the tail
	mixed   bool // the tail has a dot and a hyphen, which no name has side by side
	label   int  // characters in the current label
	unicode bool // buf holds a non-ASCII character
	dead    bool // the run can no longer be a name
}

// name adds a lower-case ASCII letter, digit or hyphen.
func (r *nameReader) name(c byte) {
	if r.dead || r.n == 0 && c == '-' { // a leading hyphen is dropped
		return
	}
	if c == '-' {
		r.mixed = r.mixed || r.dots > 0
		r.hyph++
		return
	}
	if r.grow() {
		r.buf[r.n] = c
		r.n++
	}
}

// letter adds a non-ASCII letter or mark.
func (r *nameReader) letter(c rune) {
	if !r.dead && r.grow() {
		r.n += utf8.EncodeRune(r.buf[r.n:], c)
		r.unicode = true
	}
}

// mark adds a combining mark to the letter before it. It is not counted, so a run whose marks
// would fill more than half the buffer can no longer be a name, which leaves the other half for
// the characters that are counted.
func (r *nameReader) mark(c rune) {
	if r.dead {
		return
	}
	if r.n+utf8.UTFMax > len(r.buf)/2 {
		r.dead = true
		return
	}
	r.n += utf8.EncodeRune(r.buf[r.n:], c)
	r.unicode = true
}

// grow writes the tail and makes room for one more character, reporting whether the run can
// still be a name.
func (r *nameReader) grow() bool {
	if r.n > 0 && !r.writeTail() || r.chars >= MaxNameLen || r.label >= maxLabelLen {
		r.dead = true
		return false
	}
	r.chars++
	r.label++
	return true
}

// writeTail writes the tail before a letter or digit, reporting whether the name can go on: one
// dot ends a label, and hyphens stay inside it.
func (r *nameReader) writeTail() bool {
	dots, hyph := r.dots, r.hyph
	r.dots, r.hyph = 0, 0
	switch {
	case r.mixed || dots > 1: // a label that ends or begins with a hyphen, or an empty one
		return false
	case dots == 1:
		if r.chars >= MaxNameLen {
			return false
		}
		r.buf[r.n] = '.'
		r.n++
		r.chars++
		r.label = 0
	case hyph > 0:
		if r.chars+hyph > MaxNameLen || r.label+hyph > maxLabelLen {
			return false
		}
		for range hyph {
			r.buf[r.n] = '-'
			r.n++
		}
		r.chars += hyph
		r.label += hyph
	}
	return true
}

// dot adds a dot, which closes the label before it. A leading dot is dropped.
func (r *nameReader) dot() {
	if r.dead || r.n == 0 {
		return
	}
	r.mixed = r.mixed || r.hyph > 0
	r.dots++
}

// reject adds a character that makes the run give nothing.
func (r *nameReader) reject() { r.dead = true }

// touching reports whether the character just read belongs to the run: a name character, or
// anything once the run is dead. A dot or hyphen in the tail does not count, as the run may end
// there.
func (r *nameReader) touching() bool { return r.dead || r.n > 0 && r.dots == 0 && r.hyph == 0 }

// flush ends the run, yielding its name when it is one and drop is false, and reports whether
// the caller wants more. The tail is trimmed; a name has two labels, so a dot in buf.
func (r *nameReader) flush(drop bool) bool {
	ok := !r.dead && !drop && r.n > 0 && bytes.IndexByte(r.buf[:r.n], '.') >= 0
	var name string
	if ok {
		name = string(r.buf[:r.n])
		if r.unicode {
			name, ok = asciiForm(name)
		}
	}
	r.n, r.chars, r.dots, r.hyph, r.mixed, r.label, r.unicode, r.dead = 0, 0, 0, 0, false, 0, false, false
	return !ok || r.yield(name)
}

// asciiForm is the ASCII form of a name with a non-ASCII letter, when IDNA gives one that is a
// hostname.
func asciiForm(name string) (string, bool) {
	a, err := idna.Lookup.ToASCII(name)
	if err != nil || len(a) > MaxNameLen {
		return "", false
	}
	for l := range strings.SplitSeq(a, ".") {
		if !ValidLabel(l) {
			return "", false
		}
	}
	return a, true
}

// highClass is the class of a non-ASCII character: a byte that is not valid UTF-8 (invalid)
// rejects the run, a letter or mark of the Latin, Greek or Cyrillic script is clLetter, and a
// combining mark that takes the script of the letter before it (U+0308 in the decomposed form of
// ü) is clMark, which joins a run it touches; any other character separates.
func highClass(r rune, invalid bool) byte {
	switch {
	case invalid:
		return clReject
	case (unicode.IsLetter(r) || unicode.IsMark(r)) && unicode.In(r, unicode.Latin, unicode.Greek, unicode.Cyrillic):
		return clLetter
	case unicode.IsMark(r) && unicode.Is(unicode.Inherited, r):
		return clMark
	}
	return clSep
}

// runeAt decodes the character at text[i], which is a byte of 0x80 or more.
func runeAt[T ~string | ~[]byte](text T, i int) (rune, int) {
	var b [utf8.UTFMax]byte
	k := 0
	for ; k < len(b) && i+k < len(text); k++ {
		b[k] = text[i+k]
	}
	return utf8.DecodeRune(b[:k])
}

// escape is the result of decoding one escape.
type escape struct {
	class     byte // clSep, clName, clDot, clReject, clLetter or clMark
	ch        byte // the character, when class is clName
	r         rune // the character, when class is clLetter or clMark
	next      int  // where the input goes on
	truncated bool // the escape would have gone on past the end of the text
	path      bool // the escape was not one, so a Windows path begins
}

// hexAt returns the value of the hex digit at text[i], -1 when it is not one and -2 when the
// text has ended.
func hexAt[T ~string | ~[]byte](text T, i int) int {
	if i >= len(text) {
		return -2
	}
	switch c := text[i]; {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// decoded is one step of decoding an escape: a character, or the end of the escape. A character
// is c when it is ASCII or a byte of 0x80 or more, and r when it is a character of 0x80 or more.
type decoded struct {
	c         byte
	r         rune
	next      int
	truncated bool
	done      bool   // the escape is over, and result is it
	result    escape // when done
}

// finish ends the escape with a result.
func finish(class byte, next int, truncated bool) decoded {
	return decoded{done: true, result: escape{class: class, next: next, truncated: truncated}}
}

// notAnEscape ends a backslash escape that is not one: it rejects the run and begins a path.
func notAnEscape(next int) decoded {
	return decoded{done: true, result: escape{class: clReject, next: next, path: true}}
}

// decodeEscape decodes the escape whose introducer is intro and whose body begins at text[i], and
// classes the character it gives. When the body is not an escape the introducer is a separator and
// the input goes on at i.
func decodeEscape[T ~string | ~[]byte](text T, i int, intro byte, form Form) escape {
	d := decodeChar(text, i, intro, form)
	switch {
	case d.done:
		return d.result
	case d.r != 0:
		class := highClass(d.r, false)
		return escape{class: class, r: d.r, next: d.next, truncated: class != clReject && d.truncated}
	case d.c >= utf8.RuneSelf:
		return multibyte(text, d.c, d.next, form)
	}
	return escape{class: byteClass[d.c], ch: d.c, next: d.next, truncated: d.truncated}
}

// decodeChar decodes one escape to the character it gives. A character that decodes to another
// introducer begins a new escape at the input that follows, except a backslash outside Markup,
// which is itself and separates; in Markup a backslash so decoded that begins no escape separates.
func decodeChar[T ~string | ~[]byte](text T, i int, intro byte, form Form) decoded {
	afterBackslash := false
	for {
		var d decoded
		switch {
		case intro == '%':
			d = decodePercent(text, i)
		case intro == '&':
			d = decodeAmpersand(text, i)
		case form == Presentation:
			d = decodePresentation(text, i)
		default:
			d = decodeBackslash(text, i)
		}
		switch {
		case d.done:
			if afterBackslash && d.result.path {
				d.result.class = clSep
			}
			return d
		case d.r != 0 || !introducer(d.c):
			return d
		case d.c == '\\' && form != Markup:
			return finish(clSep, d.next, d.truncated)
		}
		intro, i, afterBackslash = d.c, d.next, d.c == '\\'
	}
}

// multibyte classes the character whose UTF-8 sequence begins with the escaped byte lead and goes
// on in the escapes at text[i]. A byte that begins no complete sequence rejects, and the input
// goes on at i.
func multibyte[T ~string | ~[]byte](text T, lead byte, i int, form Form) escape {
	var seq [utf8.UTFMax]byte
	seq[0] = lead
	want, next := 0, i
	switch {
	case lead >= 0xc2 && lead <= 0xdf:
		want = 2
	case lead >= 0xe0 && lead <= 0xef:
		want = 3
	case lead >= 0xf0 && lead <= 0xf4:
		want = 4
	}
	for k := 1; k < want; k++ {
		// In Raw text a backslash is itself, so it continues no sequence.
		if next >= len(text) || !introducer(text[next]) || form == Raw && text[next] == '\\' {
			return escape{class: clReject, next: i}
		}
		d := decodeChar(text, next+1, text[next], form)
		if d.done || d.r != 0 || d.c < 0x80 || d.c > 0xbf {
			return escape{class: clReject, next: i}
		}
		seq[k], next = d.c, d.next
	}
	r, size := utf8.DecodeRune(seq[:max(want, 1)])
	if r == utf8.RuneError && size <= 1 {
		return escape{class: clReject, next: i}
	}
	return escape{class: highClass(r, false), r: r, next: next}
}

// decodePercent decodes the two hex digits after a percent sign at text[i-1].
func decodePercent[T ~string | ~[]byte](text T, i int) decoded {
	hi, lo := hexAt(text, i), hexAt(text, i+1)
	switch {
	case hi == -2 || hi >= 0 && lo == -2:
		return finish(clSep, len(text), true)
	case hi < 0 || lo < 0:
		return finish(clSep, i, false)
	}
	return decoded{c: byte(hi<<4 | lo), next: i + 2}
}

// decodeBackslash decodes the script escape after a backslash at text[i-1].
func decodeBackslash[T ~string | ~[]byte](text T, i int) decoded {
	n := len(text)
	if i >= n {
		return finish(clSep, n, true)
	}
	switch b := text[i]; {
	case b == 'u' || b == 'x':
		v, next, state := hexEscape(text, i, b == 'u')
		switch state {
		case -2:
			return finish(clSep, n, true)
		case -1:
			return notAnEscape(next)
		}
		if b == 'x' || v < utf8.RuneSelf {
			return decoded{c: byte(v), next: next}
		}
		return decoded{r: rune(v), next: next}
	case b >= '0' && b <= '7':
		most := 3
		if b >= '4' {
			most = 2
		}
		v, k := 0, 0
		for ; k < most && i+k < n && text[i+k] >= '0' && text[i+k] <= '7'; k++ {
			v = v<<3 | int(text[i+k]-'0')
		}
		return decoded{c: byte(v), next: i + k, truncated: k < most && i+k >= n}
	case b == 'n' || b == 'r' || b == 't' || b == 'b' || b == 'f' || b == 'v':
		return finish(clSep, i+1, false)
	case asciiLetter(b):
		return notAnEscape(i + 1)
	case b >= utf8.RuneSelf:
		return anyCharacter(text, i)
	}
	return decoded{c: text[i], next: i + 1}
}

// decodePresentation decodes what follows a backslash at text[i-1] in a DNS value's presentation
// form.
func decodePresentation[T ~string | ~[]byte](text T, i int) decoded {
	n := len(text)
	if i >= n {
		return finish(clSep, n, true)
	}
	switch b := text[i]; {
	case isDigit(b):
		v, k := 0, 0
		for ; k < 3 && i+k < n && isDigit(text[i+k]); k++ {
			v = v*10 + int(text[i+k]-'0')
		}
		i += k
		if k == 3 && v <= 255 {
			return decoded{c: byte(v), next: i}
		}
		if k < 3 { // fewer than three digits: they go with the backslash
			for i < n && isDigit(text[i]) {
				i++
			}
			return finish(clSep, i, i >= n)
		}
		return finish(clSep, i, false)
	case b >= utf8.RuneSelf:
		return anyCharacter(text, i)
	}
	return decoded{c: text[i], next: i + 1}
}

// anyCharacter decodes a backslash followed by the non-ASCII character at text[i], which is
// that character.
func anyCharacter[T ~string | ~[]byte](text T, i int) decoded {
	ru, size := runeAt(text, i)
	if ru == utf8.RuneError && size == 1 {
		return finish(clReject, i+1, false)
	}
	return decoded{r: ru, next: i + size}
}

// decodeAmpersand decodes what follows an ampersand at text[i-1]: &amp; or a numeric reference.
func decodeAmpersand[T ~string | ~[]byte](text T, i int) decoded {
	n := len(text)
	if i >= n {
		return finish(clSep, n, true)
	}
	switch text[i] {
	case '#':
		v, next, res, truncated := numericReference(text, i+1)
		switch res {
		case refNone:
			if truncated {
				return finish(clSep, n, true)
			}
			return finish(clSep, i, false)
		case refSkip:
			return finish(clSep, next, truncated)
		}
		if v < utf8.RuneSelf {
			return decoded{c: byte(v), next: next, truncated: truncated}
		}
		return decoded{r: rune(v), next: next, truncated: truncated}
	case 'a':
		for k, want := range []byte("amp;") {
			if i+k >= n {
				return finish(clSep, n, true)
			}
			if text[i+k] != want {
				return finish(clSep, i, false)
			}
		}
		return decoded{c: '&', next: i + 4}
	}
	return finish(clSep, i, false)
}

// hexEscape reads the digits of a \u or \x escape whose letter is at text[i]. It gives the value,
// where the input goes on, and 0 when the escape is whole, -1 when it is not an escape and -2
// when the text ends inside it.
func hexEscape[T ~string | ~[]byte](text T, i int, long bool) (v, next, state int) {
	i++
	digits, braced := 2, false
	if long {
		digits = 4
		if i < len(text) && text[i] == '{' {
			braced = true
			i++
		}
	}
	k := 0
	for ; braced || k < digits; k++ {
		d := hexAt(text, i)
		if d == -2 {
			return 0, len(text), -2
		}
		if d < 0 {
			break
		}
		if braced && k == 6 {
			return 0, i, -1
		}
		v = min(v<<4|d, 1<<24)
		i++
	}
	if braced {
		if i >= len(text) {
			return 0, len(text), -2
		}
		if k == 0 || text[i] != '}' {
			return 0, i, -1
		}
		i++
	} else if k < digits {
		return 0, i, -1
	}
	return v, i, 0
}

// The results of numericReference.
const (
	refOK   = iota // a character reference
	refNone        // not a character reference
	refSkip        // a reference to nothing a name holds: too many digits, or out of range
)

// numericReference reads the digits of a &#DDD; or &#xHH; reference from text[i], after the
// "&#". It gives the value, where the input goes on, how it went, and whether the digits ran to the
// end of the text, so more might have followed. Without its semicolon a reference ends before a
// digit that would take it to U+0100 or beyond: such a reference is most often one character of a
// link written a character at a time (&#x2F&#x2Fapi), and the letters and digits after it are the
// link's. A link's characters are printable ASCII, so a decimal reference that would end on any
// other character takes every digit, as a browser does (&#20013api is 中 and api); a hex one does
// not, as its digits include letters a name may begin with.
func numericReference[T ~string | ~[]byte](text T, i int) (v, next, res int, truncated bool) {
	start, n, base := i, len(text), 10
	if i < n && (text[i] == 'x' || text[i] == 'X') {
		base = 16
		i++
	}
	first := i
	digit := func(i int) int {
		if d := hexAt(text, i); d >= 0 && (base == 16 || d <= 9) {
			return d
		}
		return -1
	}
	digits := 0
	for ; i < n && digit(i) >= 0; i++ {
		digits++
		v = min(v*base+digit(i), 1<<24)
	}
	switch {
	case digits == 0:
		return 0, start, refNone, i >= n
	case i < n && text[i] == ';':
		i++
	default:
		truncated = i >= n
		short, end := 0, first
		for ; end < n && digit(end) >= 0 && short*base+digit(end) < 0x100; end++ {
			short = short*base + digit(end)
		}
		if base == 16 || short >= ' ' && short <= '~' {
			v, i, digits = short, end, end-first
		}
	}
	if digits > 7 || v == 0 || v > unicode.MaxRune {
		return 0, i, refSkip, truncated
	}
	return v, i, refOK, truncated
}

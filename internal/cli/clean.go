package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// cleanText sanitises display text and masks API keys. Every command that shows what an
// engagement recorded cleans it so: target-supplied text must not carry terminal controls, and a
// key the store kept before it was configured must not show.
func cleanText(s string, red *config.Redactor) string { return red.Redact(sanitize.Text(s)) }

// cleanLines is cleanText for text of several lines, which keeps its line breaks.
func cleanLines(s string, red *config.Redactor) string { return red.Redact(sanitize.Lines(s)) }

// cleanAttrs sanitises and redacts attribute strings, keys included. Non-current records have
// no attributes and encode as {}: MapStrings returns an empty map for a nil one.
func cleanAttrs(attrs map[string]any, red *config.Redactor) map[string]any {
	return config.MapStrings(attrs, func(s string) string { return cleanText(s, red) }).(map[string]any)
}

// cleanJSON is raw, one JSON value, with every string in it, object keys included, cleaned by
// cleanText, except the text of a note, which cleanLines cleans so that it keeps its line breaks.
// That is a "text" string directly inside an object that is an element of a "notes" array, or the
// value of a "note" key; a string anywhere else is cleaned as one line, even one called "text".
// The order of keys and the numbers are kept as they were. Cleaning follows encoding
// because a control character is escaped by then, so it has to be removed from the decoded
// string and encoded again.
func cleanJSON(raw []byte, red *config.Redactor) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	c := &jsonCleaner{dec: dec, red: red}
	c.enc = lineEncoder(&c.out) // a URL's & stays readable, as in every other output
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if err := c.value(tok, inPlain); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("clean JSON: more than one value")
	}
	c.out.WriteByte('\n')
	return c.out.Bytes(), nil
}

// where is what the value being cleaned sits in, which says whether a string in it is a note's
// text.
type where int

const (
	inPlain     where = iota // anywhere that is not one of the others
	inNotesList              // the value of a "notes" key: its elements are notes if they are objects
	inNote                   // an object that is a note: its "text" keeps its line breaks
)

type jsonCleaner struct {
	dec *json.Decoder
	out bytes.Buffer
	enc *json.Encoder // encodes to out
	red *config.Redactor
}

// value writes the value that tok starts, reading the rest of an object or list from the
// decoder. in says where the value sits.
func (c *jsonCleaner) value(tok json.Token, in where) error {
	switch t := tok.(type) {
	case json.Delim:
		return c.container(t, in)
	case string:
		return c.str(t)
	case json.Number:
		c.out.WriteString(t.String())
	case bool:
		fmt.Fprint(&c.out, t)
	case nil:
		c.out.WriteString("null")
	}
	return nil
}

// container writes an object or list, whose opening delimiter is open, in the place in says.
func (c *jsonCleaner) container(open json.Delim, in where) error {
	object := open == '{'
	if object {
		c.out.WriteByte('{')
	} else {
		c.out.WriteByte('[')
	}
	for first := true; c.dec.More(); first = false {
		if !first {
			c.out.WriteByte(',')
		}
		childIn, noteText := inPlain, false
		if object {
			key, err := c.dec.Token()
			if err != nil {
				return err
			}
			name := key.(string)
			if err := c.str(name); err != nil {
				return err
			}
			c.out.WriteByte(':')
			switch {
			case name == "notes":
				childIn = inNotesList
			case name == "note":
				childIn = inNote
			case name == "text" && in == inNote:
				noteText = true
			}
		} else if in == inNotesList {
			childIn = inNote
		}
		tok, err := c.dec.Token()
		if err != nil {
			return err
		}
		if s, ok := tok.(string); ok && noteText {
			err = c.encode(cleanLines(s, c.red))
		} else {
			err = c.value(tok, childIn)
		}
		if err != nil {
			return err
		}
	}
	if _, err := c.dec.Token(); err != nil { // the closing delimiter
		return err
	}
	if object {
		c.out.WriteByte('}')
	} else {
		c.out.WriteByte(']')
	}
	return nil
}

// str writes s, cleaned, as a JSON string.
func (c *jsonCleaner) str(s string) error {
	return c.encode(cleanText(s, c.red))
}

// encode writes s, already cleaned, as a JSON string.
func (c *jsonCleaner) encode(s string) error {
	if err := c.enc.Encode(s); err != nil {
		return err
	}
	c.out.Truncate(c.out.Len() - 1) // Encode ends each value with a newline
	return nil
}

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
// cleanText. The order of keys and the numbers are kept as they were. Cleaning follows encoding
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
	if err := c.value(tok); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("clean JSON: more than one value")
	}
	c.out.WriteByte('\n')
	return c.out.Bytes(), nil
}

type jsonCleaner struct {
	dec *json.Decoder
	out bytes.Buffer
	enc *json.Encoder // encodes to out
	red *config.Redactor
}

// value writes the value that tok starts, reading the rest of an object or list from the
// decoder.
func (c *jsonCleaner) value(tok json.Token) error {
	switch t := tok.(type) {
	case json.Delim:
		return c.container(t)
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

// container writes an object or list, whose opening delimiter is open.
func (c *jsonCleaner) container(open json.Delim) error {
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
		if object {
			key, err := c.dec.Token()
			if err != nil {
				return err
			}
			if err := c.str(key.(string)); err != nil {
				return err
			}
			c.out.WriteByte(':')
		}
		tok, err := c.dec.Token()
		if err != nil {
			return err
		}
		if err := c.value(tok); err != nil {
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
	if err := c.enc.Encode(cleanText(s, c.red)); err != nil {
		return err
	}
	c.out.Truncate(c.out.Len() - 1) // Encode ends each value with a newline
	return nil
}

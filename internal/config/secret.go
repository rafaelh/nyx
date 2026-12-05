package config

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

const mask = "****"

// Secret hides credentials during formatting; Reveal provides explicit value access.
type Secret string

func (Secret) String() string   { return mask }
func (Secret) GoString() string { return `"` + mask + `"` }
func (Secret) Format(f fmt.State, verb rune) {
	fmt.Fprint(f, mask)
}
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + mask + `"`), nil }
func (Secret) MarshalText() ([]byte, error) { return []byte(mask), nil }

// Reveal returns the secret value.
func (s Secret) Reveal() string { return string(s) }

// Blank reports whether the secret is empty or only whitespace, which counts as no key.
func (s Secret) Blank() bool { return strings.TrimSpace(string(s)) == "" }

// Redactor masks configured key values in strings.
type Redactor struct{ values []string }

// NewRedactor masks key values and their URL-encoded forms, including keys in HTTP error URLs.
// Blank values are ignored to avoid corrupting every output line. Values are masked longest
// first, so a key that is part of a longer one cannot leave the rest of the longer one showing.
func NewRedactor(values ...string) *Redactor {
	r := &Redactor{}
	for _, v := range values {
		if strings.TrimSpace(v) == "" || slices.Contains(r.values, v) {
			continue
		}
		r.values = append(r.values, v)
		for _, enc := range []string{url.QueryEscape(v), url.PathEscape(v)} {
			if enc != v && !slices.Contains(r.values, enc) {
				r.values = append(r.values, enc)
			}
		}
	}
	slices.SortStableFunc(r.values, func(a, b string) int { return len(b) - len(a) })
	return r
}

// Redact masks known keys. A nil redactor leaves text unchanged.
func (r *Redactor) Redact(s string) string {
	if r == nil {
		return s
	}
	for _, v := range r.values {
		s = strings.ReplaceAll(s, v, mask)
	}
	return s
}

// Any recursively redacts strings in map/slice/string values (see MapStrings).
func (r *Redactor) Any(v any) any {
	if r == nil || len(r.values) == 0 {
		return v
	}
	return MapStrings(v, r.Redact)
}

// MapStrings returns a copy of v with f applied to every string in it, map keys included. It
// walks string, map[string]any, []any, []string, []map[string]any, map[string]string,
// map[string][]string and map[string]int, so a nil map of one of these types comes back empty
// rather than nil; any other value is returned unchanged. The redactor and the export's
// sanitising both use it, so the two cannot walk different shapes.
func MapStrings(v any, f func(string) string) any {
	switch x := v.(type) {
	case string:
		return f(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[f(k)] = MapStrings(e, f)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = MapStrings(e, f)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, e := range x {
			out[i] = f(e)
		}
		return out
	case []map[string]any:
		out := make([]map[string]any, len(x))
		for i, e := range x {
			out[i] = MapStrings(e, f).(map[string]any)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, e := range x {
			out[f(k)] = f(e)
		}
		return out
	case map[string][]string:
		out := make(map[string][]string, len(x))
		for k, e := range x {
			out[f(k)] = MapStrings(e, f).([]string)
		}
		return out
	case map[string]int:
		out := make(map[string]int, len(x))
		for k, e := range x {
			out[f(k)] = e
		}
		return out
	}
	return v
}

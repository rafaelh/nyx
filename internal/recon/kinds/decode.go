package kinds

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"sync"
)

// decode fills dst from stored attributes, including JSON-style float64 numbers and []any
// lists. Wrongly typed pointer values remain nil to preserve "unknown". Common structs use a
// cached direct decoder because records are read by the thousand on every pass; other types
// fall back to JSON.
func decode(attrs map[string]any, dst any) {
	v := reflect.ValueOf(dst).Elem()
	if p := planFor(v.Type()); p != nil {
		for _, f := range p {
			if x, ok := attrs[f.name]; ok && x != nil {
				f.set(v.Field(f.index), x)
			}
		}
		return
	}
	if b, err := json.Marshal(attrs); err == nil {
		_ = json.Unmarshal(b, dst) // a mismatched field is skipped, the rest decode
	}
}

type field struct {
	name  string
	index int
	set   func(reflect.Value, any)
}

var plans sync.Map // reflect.Type -> []field, or nil to decode through JSON

func planFor(t reflect.Type) []field {
	if p, ok := plans.Load(t); ok {
		return p.([]field)
	}
	p := buildPlan(t)
	plans.Store(t, p)
	return p
}

var sizeType = reflect.TypeFor[Size]()

// buildPlan selects directly decodable fields, returning nil for unsupported struct layouts.
func buildPlan(t reflect.Type) []field {
	if t.Kind() != reflect.Struct {
		return nil
	}
	var out []field
	for i := range t.NumField() {
		sf := t.Field(i)
		name, _, _ := strings.Cut(sf.Tag.Get("json"), ",")
		if !sf.IsExported() || name == "" || name == "-" {
			return nil
		}
		set := setter(sf.Type)
		if set == nil {
			return nil
		}
		out = append(out, field{name: name, index: i, set: set})
	}
	return out
}

var unmarshalerType = reflect.TypeFor[json.Unmarshaler]()

func setter(t reflect.Type) func(reflect.Value, any) {
	switch {
	case t != sizeType && reflect.PointerTo(t).Implements(unmarshalerType):
		return nil // only JSON would call its own decoding
	case t == sizeType: // a number or a string
		return func(v reflect.Value, x any) {
			switch n := x.(type) {
			case string:
				v.SetString(n)
			case float64:
				v.SetString(strconv.FormatFloat(n, 'f', -1, 64))
			}
		}
	case t.Kind() == reflect.String:
		return func(v reflect.Value, x any) {
			if s, ok := x.(string); ok {
				v.SetString(s)
			}
		}
	case t.Kind() == reflect.Int:
		return func(v reflect.Value, x any) {
			if n, ok := x.(float64); ok && n == float64(int64(n)) {
				v.SetInt(int64(n))
			}
		}
	case t.Kind() == reflect.Bool:
		return func(v reflect.Value, x any) {
			if b, ok := x.(bool); ok {
				v.SetBool(b)
			}
		}
	case t == reflect.TypeFor[*bool](): // exactly: a named type would make Set panic
		return func(v reflect.Value, x any) {
			if b, ok := x.(bool); ok {
				v.Set(reflect.ValueOf(&b))
			}
		}
	case t == reflect.TypeFor[[]string]():
		return func(v reflect.Value, x any) {
			list, ok := x.([]any)
			if !ok {
				return
			}
			out := make([]string, len(list))
			for i, e := range list {
				out[i], _ = e.(string) // json.Unmarshal leaves a mismatched element ""
			}
			v.Set(reflect.ValueOf(out))
		}
	case t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Struct:
		return structsSetter(t)
	}
	return nil
}

// structsSetter decodes a list of objects into a slice of a struct type with a plan, or returns
// nil when the struct has none.
func structsSetter(t reflect.Type) func(reflect.Value, any) {
	p := buildPlan(t.Elem())
	if p == nil {
		return nil
	}
	return func(v reflect.Value, x any) {
		list, ok := x.([]any)
		if !ok {
			return
		}
		out := reflect.MakeSlice(t, len(list), len(list))
		for i, e := range list {
			m, _ := e.(map[string]any) // json.Unmarshal leaves a mismatched element zero
			for _, f := range p {
				if y, ok := m[f.name]; ok && y != nil {
					f.set(out.Index(i).Field(f.index), y)
				}
			}
		}
		v.Set(out)
	}
}

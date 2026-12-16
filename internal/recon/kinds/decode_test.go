package kinds

import (
	"encoding/json"
	"reflect"
	"testing"
)

// attrTypes are the attribute structs of every Of kind but finding.
var attrTypes = []any{
	HostnameAttrs{}, NetblockAttrs{}, ExcludedAttrs{}, ResolutionAttrs{}, UnresolvedAttrs{}, WildcardAttrs{},
	IPOwnerAttrs{}, IPGeoAttrs{}, IPInternetDBAttrs{}, IPHostnameAttrs{}, ProviderRangeAttrs{}, WebServiceAttrs{}, HTTPPortAttrs{}, URLAttrs{},
	OpenPortAttrs{}, TakeoverHTTPAttrs{}, StorageAttrs{}, StorageAccountAttrs{}, StorageObjectAttrs{},
	StorageRefAttrs{}, SensitiveHitAttrs{}, EmailPostureAttrs{}, DNSPostureAttrs{}, NetblockOwnerAttrs{}, ASNAttrs{},
	CandidateRankAttrs{}, CodeMentionAttrs{}, DNSClaimAttrs{}, HistoricalAddressAttrs{}, OriginCheckAttrs{},
	PortCheckAttrs{}, RegistrationAttrs{}, ReportedPortAttrs{}, ScriptAttrs{}, ServerAddressAttrs{},
	ShodanNetblockAttrs{}, TextHostnameAttrs{}, ThirdPartyAttrs{}, WebIdentifierAttrs{}, WebPostureAttrs{},
	CandidateLookupAttrs{},
}

// filled returns a value of t with every field set to a non-zero value.
func filled(t reflect.Type) reflect.Value {
	v := reflect.New(t).Elem()
	for i := range t.NumField() {
		f := v.Field(i)
		switch {
		case f.Type() == sizeType:
			f.SetString("42")
		case f.Kind() == reflect.String:
			f.SetString("s" + t.Field(i).Name)
		case f.Kind() == reflect.Int:
			f.SetInt(int64(7 + i))
		case f.Kind() == reflect.Bool:
			f.SetBool(true)
		case f.Kind() == reflect.Pointer:
			b := false // a set false must survive, unlike absence
			f.Set(reflect.ValueOf(&b))
		case f.Kind() == reflect.Slice && f.Type().Elem().Kind() == reflect.Struct:
			f.Set(reflect.Append(reflect.MakeSlice(f.Type(), 0, 2), filled(f.Type().Elem()), filled(f.Type().Elem())))
		case f.Kind() == reflect.Slice:
			f.Set(reflect.ValueOf([]string{"a", "b"}))
		}
	}
	return v
}

// viaJSON decodes attrs as json.Unmarshal of the stored JSON.
func viaJSON(t reflect.Type, attrs map[string]any) any {
	p := reflect.New(t)
	b, _ := json.Marshal(attrs)
	_ = json.Unmarshal(b, p.Interface())
	return p.Elem().Interface()
}

// unknownPointers corrects JSON's wrong-type zero pointers to decode's intended nil unknown
// values.
func unknownPointers(a any) any {
	v := reflect.New(reflect.TypeOf(a)).Elem()
	v.Set(reflect.ValueOf(a))
	for _, f := range v.Fields() {
		if f.Kind() == reflect.Pointer {
			f.Set(reflect.Zero(f.Type()))
		}
	}
	return v.Interface()
}

func direct(t reflect.Type, attrs map[string]any) any {
	p := reflect.New(t)
	decode(attrs, p.Interface())
	return p.Elem().Interface()
}

// The direct decoder must agree with JSON: for a full record, an empty one,
// and one whose values have the wrong types.
func TestDecodeMatchesJSON(t *testing.T) {
	t.Parallel()
	wrong := map[string]any{}
	for _, a := range attrTypes {
		typ := reflect.TypeOf(a)
		if planFor(typ) == nil {
			t.Errorf("%s falls back to JSON: give its fields simple types", typ.Name())
		}
		full := encode(filled(typ).Interface())
		for name, attrs := range map[string]map[string]any{"full": full, "empty": {}} {
			if got, want := direct(typ, attrs), viaJSON(typ, attrs); !reflect.DeepEqual(got, want) {
				t.Errorf("%s %s: direct %+v, JSON %+v", typ.Name(), name, got, want)
			}
		}
		for k := range full {
			wrong[k] = map[string]any{"not": "a value"}
		}
		if got, want := direct(typ, wrong), unknownPointers(viaJSON(typ, wrong)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s wrong types: direct %+v, JSON %+v", typ.Name(), got, want)
		}
	}
	// Numbers that do not fit an int are skipped; a size may be either.
	odd := map[string]any{"port": 1.5, "size": 42.0, "status": "200"}
	for _, typ := range []reflect.Type{reflect.TypeFor[WebServiceAttrs](), reflect.TypeFor[SensitiveHitAttrs]()} {
		if got, want := direct(typ, odd), viaJSON(typ, odd); !reflect.DeepEqual(got, want) {
			t.Errorf("%s odd values: direct %+v, JSON %+v", typ.Name(), got, want)
		}
	}
	// A list element of the wrong type is left "", and the rest of the list kept.
	mixed := map[string]any{"tags": []any{"a", 1.0, nil, "c"}}
	if got, want := direct(reflect.TypeFor[IPInternetDBAttrs](), mixed), viaJSON(reflect.TypeFor[IPInternetDBAttrs](), mixed); !reflect.DeepEqual(got, want) {
		t.Errorf("mixed list: direct %+v, JSON %+v", got, want)
	}
	if got := direct(reflect.TypeFor[SensitiveHitAttrs](), map[string]any{"size": "65536+"}).(SensitiveHitAttrs); got.Size != "65536+" {
		t.Errorf("cut size = %q", got.Size)
	}
}

// Encoding preserves explicit values and omits only unset omitempty fields.
func TestEncodeRoundTrip(t *testing.T) {
	t.Parallel()
	for _, a := range attrTypes {
		typ := reflect.TypeOf(a)
		v := filled(typ).Interface()
		if got := direct(typ, encode(v)); !reflect.DeepEqual(got, v) {
			t.Errorf("%s: round trip %+v, want %+v", typ.Name(), got, v)
		}
	}
	m := encode(WebServiceAttrs{URL: "https://a.example.com", Host: "a.example.com"})
	if _, ok := m["tls_self_signed"]; ok {
		t.Error("tls_self_signed is stored only when TLS was seen")
	}
	if m["status"] != 0.0 || m["port"] != 0.0 {
		t.Errorf("always-set numbers are stored even when zero: %v", m)
	}
}

// trimmed normalises itself when decoded from JSON.
type trimmed string

func (t *trimmed) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*t = trimmed("n:" + s)
	return nil
}

// A field with its own JSON decoding sends its struct through JSON, so the decoding is not skipped.
func TestDecodeKeepsCustomUnmarshal(t *testing.T) {
	t.Parallel()
	type attrs struct {
		Name trimmed `json:"name"`
	}
	if planFor(reflect.TypeFor[attrs]()) != nil {
		t.Error("a field with UnmarshalJSON must not be decoded directly")
	}
	var got attrs
	decode(map[string]any{"name": "a"}, &got)
	if got.Name != "n:a" {
		t.Errorf("name = %q, want n:a", got.Name)
	}
}

package dnsname_test

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
)

// Cover reversed DNS forms shared by PTR and Cymru.
func TestReverseNames(t *testing.T) {
	t.Parallel()
	cases := []struct{ addr, ptr, cymru string }{
		{"192.0.2.10", "10.2.0.192.in-addr.arpa", "10.2.0.192.origin.asn.cymru.com"},
		{"2001:db8::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
			"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com"},
	}
	for _, c := range cases {
		a := netip.MustParseAddr(c.addr)
		if got := dnsname.ReverseName(a); got != c.ptr {
			t.Errorf("ReverseName(%s) = %s, want %s", c.addr, got, c.ptr)
		}
		if got := dnsname.CymruOrigin(a); got != c.cymru {
			t.Errorf("CymruOrigin(%s) = %s, want %s", c.addr, got, c.cymru)
		}
	}
}

// Wildcard parent discovery proceeds nearest-first through the registrable domain.
func TestParents(t *testing.T) {
	t.Parallel()
	got := dnsname.Parents("a.b.example.com")
	if !slices.Equal(got, []string{"b.example.com", "example.com"}) {
		t.Errorf("Parents = %v", got)
	}
	if got := dnsname.Parents("example.com"); len(got) != 0 {
		t.Errorf("a registrable domain has no parents, got %v", got)
	}
	if got := dnsname.Parents("a.example.co.uk"); !slices.Equal(got, []string{"example.co.uk"}) {
		t.Errorf("public suffix handling: %v", got)
	}
}

// Normalise names to registrable roots.
func TestETLDPlusOne(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"www.example.com": "example.com", "a.b.example.co.uk": "example.co.uk"} {
		if got, ok := dnsname.ETLDPlusOne(in); !ok || got != want {
			t.Errorf("ETLDPlusOne(%s) = %q, %v", in, got, ok)
		}
	}
	if _, ok := dnsname.ETLDPlusOne("com"); ok {
		t.Error("a public suffix has no registrable domain")
	}
}

// A name is below a public domain when it is strictly below its registrable domain and its
// top-level domain is an ICANN one: script property chains are not.
func TestBelowPublicDomain(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"api.example.com":          true,
		"a.b.example.co.uk":        true,
		"app.tenant.herokuapp.com": true,  // a private suffix under an ICANN TLD
		"example.com":              false, // a registrable domain is a root itself, never below one
		"example.co.uk":            false,
		"co.uk":                    false,
		"e.target.value":           false, // not a TLD
		"this.props.children":      false,
		"www.corp.local":           false, // not on the list
		"com":                      false,
	} {
		if got := dnsname.BelowPublicDomain(name); got != want {
			t.Errorf("BelowPublicDomain(%s) = %v, want %v", name, got, want)
		}
	}
}

// Generation stays deterministic, unique, valid and capped, excluding the seed itself.
func TestPermute(t *testing.T) {
	t.Parallel()
	words := []string{"dev", "staging"}
	got := dnsname.Permute("api", words, 200)
	for _, want := range []string{"api-dev", "dev-api", "api.dev", "dev.api", "apidev", "devapi", "api1", "api2"} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	if slices.Contains(got, "api") {
		t.Error("the seed itself must not be generated")
	}
	if !slices.Equal(got, dnsname.Permute("api", words, 200)) {
		t.Error("not deterministic")
	}
	seen := map[string]bool{}
	for _, g := range got {
		if seen[g] {
			t.Errorf("duplicate %q", g)
		}
		seen[g] = true
	}
	if capped := dnsname.Permute("api", words, 5); len(capped) != 5 || !slices.Equal(capped, got[:5]) {
		t.Errorf("cap: %v", capped)
	}
	if n := dnsname.Permute("web07", nil, 200); !slices.Contains(n, "web08") || !slices.Contains(n, "web06") {
		t.Errorf("digit increments keep padding: %v", n)
	}
	if n := dnsname.Permute("a9223372036854775807", nil, 200); len(n) != 0 {
		t.Errorf("a counter at the largest int gave %v", n)
	}
	for _, g := range dnsname.Permute(strings.Repeat("a", 60), []string{"long-word"}, 200) {
		for part := range strings.SplitSeq(g, ".") {
			if !dnsname.ValidLabel(part) {
				t.Errorf("invalid label generated: %q", g)
			}
		}
	}
}

// A label's learnable forms are the label, then its hyphen-separated parts in order. A form that is
// empty, digits only, not a valid label or a repeat is left out, and a label beginning "xn--" is
// not split.
func TestLearnableForms(t *testing.T) {
	t.Parallel()
	cases := []struct {
		label string
		want  []string
	}{
		{"api", []string{"api"}},
		{"api-dev2", []string{"api-dev2", "api", "dev2"}},
		{"2024", nil}, // digits only
		{"api-2024", []string{"api-2024", "api"}}, // a digits-only part
		{"2024-api", []string{"2024-api", "api"}},
		{"xn--bcher-kva", []string{"xn--bcher-kva"}}, // not split
		{"api-api", []string{"api-api", "api"}},      // a part repeats
		{"a--b", []string{"a--b", "a", "b"}},         // an empty part
		{"-a", []string{"a"}},                        // the label is invalid, its part is not
		{"web-01-02", []string{"web-01-02", "web"}},
	}
	for _, c := range cases {
		got := dnsname.LearnableForms(c.label)
		if len(got) == 0 && len(c.want) == 0 {
			continue
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("LearnableForms(%q) = %q, want %q", c.label, got, c.want)
		}
	}
}

// Hostnames in text are read as whole runs of name characters, in lower case, so a name is
// never cut out of a longer one: a run with an invalid label, or a single label, gives nothing.
// Order is not compared.
func TestHostnamesIn(t *testing.T) {
	t.Parallel()
	cases := []struct {
		text string
		want []string
	}{
		{"API.Example.COM", []string{"api.example.com"}},
		{"example.com", []string{"example.com"}},
		{"www.example.com.evil.net", []string{"www.example.com.evil.net"}},
		{"_dmarc.example.com", nil},
		{"sel._domainkey.example.com", nil},
		{"v=spf1 include:_spf.example.com ~all", nil},
		{"a_b.example.com", nil},
		{"*.cdn.example.com", []string{"cdn.example.com"}},
		{"mailto:a@mail.example.com", []string{"mail.example.com"}},
		{"https://app.example.com/x", []string{"app.example.com"}},
		{"ns1.example.com:53", []string{"ns1.example.com"}},
		{"see www.example.com.", []string{"www.example.com"}},
		{"..example.com..", []string{"example.com"}},
		{"mail.example.com, smtp.Example.NET", []string{"mail.example.com", "smtp.example.net"}},
		{"-bad.example.com", []string{"bad.example.com"}}, // hyphens at the ends are trimmed, like dots
		{"bad-.example.com", nil},
		{"a..example.com", nil},
		{strings.Repeat("a", 64) + ".example.com", nil},
		{"localhost", nil},
		{"google-site-verification=abc123", nil},
		{"", nil},
	}
	for _, c := range cases {
		got := slices.Sorted(slices.Values(hostnamesIn(t, c.text, false)))
		want := slices.Sorted(slices.Values(c.want))
		if !slices.Equal(got, want) {
			t.Errorf("HostnamesIn(%q) = %q, want %q", c.text, got, want)
		}
	}
}

// hostnameCase is a text and the names read from it, in the order they are written.
type hostnameCase struct {
	text string
	want []string
}

// hostnamesIn collects the names read from text, read once as a string and once as a byte
// slice, which must give the same names.
func hostnamesIn(t *testing.T, text string, cut bool) []string {
	t.Helper()
	return hostnamesInForm(t, text, dnsname.Markup, cut)
}

// hostnamesInForm is hostnamesIn for text of any form.
func hostnamesInForm(t *testing.T, text string, form dnsname.Form, cut bool) []string {
	t.Helper()
	got := slices.Collect(dnsname.HostnamesIn(text, form, cut))
	if fromBytes := slices.Collect(dnsname.HostnamesIn([]byte(text), form, cut)); !slices.Equal(fromBytes, got) {
		t.Errorf("HostnamesIn(%q, %v, %v) gives %q from a string but %q from bytes", text, form, cut, got, fromBytes)
	}
	return got
}

func checkHostnames(t *testing.T, cases []hostnameCase) {
	t.Helper()
	checkForm(t, dnsname.Markup, cases)
}

// checkForm checks the names read from texts of one form.
func checkForm(t *testing.T, form dnsname.Form, cases []hostnameCase) {
	t.Helper()
	for _, c := range cases {
		if got := hostnamesInForm(t, c.text, form, false); !slices.Equal(got, c.want) {
			t.Errorf("HostnamesIn(%q, %v) = %q, want %q", c.text, form, got, c.want)
		}
	}
}

// Each way a link is commonly escaped gives the name after it, never one that begins with the
// remains of the escape, while a name that begins that way when written plainly keeps it.
func TestHostnamesIn_EscapedLinks(t *testing.T) {
	t.Parallel()
	api := []string{"api.example.com"}
	escaped := []string{
		`https%3A%2F%2Fapi.example.com`,
		`https:\/\/api.example.com`,
		`https:\u002F\u002Fapi.example.com`,
		`https:\x2F\x2Fapi.example.com`,
		`https:&#x2F;&#x2F;api.example.com`,
	}
	var cases []hostnameCase
	for _, text := range escaped {
		cases = append(cases, hostnameCase{text, api})
	}
	cases = append(cases,
		hostnameCase{`2fa.example.com`, []string{"2fa.example.com"}},
		hostnameCase{`https://2fa.example.com/login`, []string{"2fa.example.com"}},
		hostnameCase{`u002fapi.example.com x2fapi.example.com`, []string{"u002fapi.example.com", "x2fapi.example.com"}},
	)
	checkHostnames(t, cases)
}

// A name is read whole: further labels make it a longer name, and upper case is lowered.
func TestHostnamesIn_WholeNames(t *testing.T) {
	t.Parallel()
	checkHostnames(t, []hostnameCase{
		{`https://www.example.com.evil.net/`, []string{"www.example.com.evil.net"}},
		{`Visit API.Example.COM today`, []string{"api.example.com"}},
	})
}

// A wildcard entry, as a policy header writes it, and a cookie domain with its leading dot give
// the name below them.
func TestHostnamesIn_WildcardsAndCookieDomains(t *testing.T) {
	t.Parallel()
	checkHostnames(t, []hostnameCase{
		{`default-src 'self' *.cdn.example.com https://*.img.example.com`, []string{"cdn.example.com", "img.example.com"}},
		{`sid=1; Domain=.shop.example.com; Path=/; Secure`, []string{"shop.example.com"}},
	})
}

// Each escape is decoded in line to one character, which then joins, separates or rejects the
// run as that character would.
func TestHostnamesIn_Escapes(t *testing.T) {
	t.Parallel()
	api := []string{"api.example.com"}
	checkHostnames(t, []hostnameCase{
		// percent-encoding, either case of hex digit
		{`api%2Eexample%2ecom`, api},
		// JSON and script escapes: four hex digits, braces of one to six, and two hex digits
		{`api\u002Eexample\u002ecom`, api},
		{`https:\u{2F}\u{2F}api.example.com`, api},
		{`api\u{2e}example\u{00002E}com`, api},
		{`api\x2Eexample\x2ecom`, api},
		// a backslash and any other non-letter is that character
		{`api\.example\.com`, api},
		{`https:\/\/api\.example\.com\/x`, api},
		// a backslash and one to three octal digits is that byte, as in a script
		{`api\056example\056com`, api},
		{`https:\057\057api.example.com`, api},
		{`www\040api.example.com`, api},
		{`api\56example\56com`, api},
		{`x\0api.example.com`, api},
		{`\12api.example.com`, api},
		// a first digit of 4 to 7 takes two: \400 is a space and a 0; 8 and 9 are themselves
		{`www\400api.example.com`, []string{"0api.example.com"}},
		{`api\8example.com`, []string{"api8example.com"}},
		// control escapes separate
		{`\napi.example.com`, api},
		{`\tapi.example.com`, api},
		{`\rapi.example.com`, api},
		{`\bapi.example.com`, api},
		{`\fapi.example.com`, api},
		{`\vapi.example.com`, api},
		{`api.example.com\nwww.example.com\tmail.example.com`, []string{"api.example.com", "www.example.com", "mail.example.com"}},
		// a backslash and any other letter rejects the run, as in a regular expression
		{`\w\.example\.com`, nil},
		{`^\sapi\.example\.com$`, nil},
		// HTML numeric references, decimal and hex, with or without the semicolon
		{`api&#46;example&#46;com`, api},
		{`api&#046;example&#46com`, api},
		{`api&#x2E;example&#x2e;com`, api},
		{`https:&#x2F&#x2Fwww.example.com`, []string{"www.example.com"}},
		// without the semicolon the digits stop before the value reaches U+0100, so the letters
		// and digits of a link written a character at a time are the link's
		{`https:&#x2F&#x2Fapi.example.com`, api},
		{`https:&#47&#47api.example.com`, api},
		{`&#x2F00.example.com`, []string{"00.example.com"}},
		{`&#x0000002Fapi.example.com`, api},
		{`&#47123.example.com`, []string{"123.example.com"}},
		// but a decimal reference that would end on a character that is not printable ASCII is no
		// link's: it takes every digit, as a browser does, so U+4E2D, U+6587 (not U+0019) and U+00FC
		// are read whole
		{`&#20013api.example.com`, api},
		{`&#20013;&#25991api.example.com`, api},
		{`b&#252cher.example.com`, []string{"xn--bcher-kva.example.com"}},
		{`&#2002api.example.com`, api}, // U+07D2, an NKo letter, separates
		// with it every digit is read: U+2F00 and U+11F8 separate
		{`&#x2F00;.example.com`, []string{"example.com"}},
		{`&#4600;.example.com`, []string{"example.com"}},
		// seven digits are read, more separate
		{`api&#0000046;example.com`, api},
		{`api&#00000046;example.com`, []string{"example.com"}},
		// &amp; is decoded, no other named entity is
		{`api&period;example&period;com`, nil},
		{`&lt;api.example.com&gt;`, api},
		// a decoded escape character begins a new escape
		{`https:%252F%252Fapi.example.com`, api},
		{`api%252Eexample%252Ecom`, api},
		{`https:\\u002f\\u002fapi.example.com`, api},
		{`api\\u002eexample\\u002ecom`, api},
		{`line\\napi.example.com`, api},
		{`https:&amp;#x2F;&amp;#x2F;api.example.com`, api},
		{`api&amp;#46;example&amp;#46;com`, api},
		// an escape of a character outside Latin, Greek and Cyrillic separates
		{`\u4E2Dapi.example.com`, api},
	})
}

// A Latin, Greek or Cyrillic non-ASCII letter, written or escaped, is a name character, and a name
// that holds one is given in its ASCII form; a byte that is not UTF-8 rejects the whole run; any
// other non-ASCII text, written or escaped, separates names.
func TestHostnamesIn_NonASCII(t *testing.T) {
	t.Parallel()
	api := []string{"api.example.com"}
	bucher := []string{"xn--bcher-kva.example.com"}
	checkHostnames(t, []hostnameCase{
		{"bücher.example.com", bucher},
		{"BÜCHER.Example.com", bucher},
		{`b%C3%BCcher.example.com`, bucher},
		{`b%25C3%25BCcher.example.com`, bucher},
		{`b\u00FCcher.example.com`, bucher},
		{`b&#252;cher.example.com`, bucher},
		{`b&#xFCcher.example.com`, bucher}, // without the semicolon, FC and not FCC
		{"ελληνικά.example.com", []string{"xn--hxargifdar.example.com"}},
		{"пример.example.com", []string{"xn--e1afmkfd.example.com"}},
		{"see bücher.example.com, then api.example.com", []string{"xn--bcher-kva.example.com", "api.example.com"}},
		{"api.exаmple.com", []string{"api.xn--exmple-4nf.com"}}, // a Cyrillic а
		{"αapi.example.com", []string{"xn--api-nxc.example.com"}},
		// a name whose ASCII form is not a hostname gives nothing: this label of 60 letters is
		// longer than 63 bytes in it
		{strings.Repeat("ü", 60) + ".example.com", nil},
		// bytes that are not UTF-8, written or escaped, reject
		{`b\xFCcher.example.com`, nil},
		{"b\xfccher.example.com", nil}, // a Latin-1 ü
		{"api.example.com\xfc", nil},   // a Latin-1 ü after the name
		{"\xfc api.example.com", api},  // a Latin-1 byte apart from the name
		{`b%FCcher.example.com`, nil},
		{`b%C3cher.example.com`, nil}, // a lead byte with no continuation
		{`b%BCcher.example.com`, nil}, // a continuation with no lead
		{`b%C0%AFcher.example.com`, nil},
		// escaped UTF-8 of any other script separates, as written text does
		{`%E8%AF%B7api.example.com%E8%8E%B7`, api},
		{`\xE4\xB8\xADapi.example.com`, api},
		{`\344\270\255api.example.com`, api},
		{`%F0%9F%9A%80api.example.com`, api},
		{"请访问api.example.com获取更多信息", api},
		{"詳細はapi.example.comをご覧ください", api},
		{"api.example.com和www.example.com", []string{"api.example.com", "www.example.com"}},
		{"🚀api.example.com🎉www.example.com", []string{"api.example.com", "www.example.com"}},
		{"「api.example.com」", api},
		{"©api.example.com", api},
		{"api.example.com\u00a0www.example.com", []string{"api.example.com", "www.example.com"}},
	})
}

// A name of 253 bytes is read and one of 254 is not; a longer run is skipped whole, so its tail
// is not read as a name, and the names after it are still read.
func TestHostnamesIn_Length(t *testing.T) {
	t.Parallel()
	head := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "."
	n253, n254 := head+strings.Repeat("d", 61), head+strings.Repeat("d", 62)
	if len(n253) != 253 || len(n254) != 254 {
		t.Fatalf("test names are %d and %d bytes", len(n253), len(n254))
	}
	checkHostnames(t, []hostnameCase{
		{n253, []string{n253}},
		{"see " + strings.ToUpper(n253) + " now", []string{n253}},
		{n254, nil},
		{n254 + " api.example.com", []string{"api.example.com"}},
		{strings.Repeat("a.", 200) + "example.com www.example.com", []string{"www.example.com"}},
	})
}

// With cut, only the run that reaches the end of the text is dropped.
func TestHostnamesIn_Cut(t *testing.T) {
	t.Parallel()
	cases := []struct {
		text        string
		cut, notCut []string
	}{
		{"api.example.com www.exam", []string{"api.example.com"}, []string{"api.example.com", "www.exam"}},
		{"a.example.com b.example.com c.example.com", []string{"a.example.com", "b.example.com"},
			[]string{"a.example.com", "b.example.com", "c.example.com"}},
		{"api.example.com", nil, []string{"api.example.com"}},
		{"api.example.com.", nil, []string{"api.example.com"}},
		{"api.example.com ", []string{"api.example.com"}, []string{"api.example.com"}},
		{`<a href="https://api.example.com/">`, []string{"api.example.com"}, []string{"api.example.com"}},
	}
	for _, c := range cases {
		if got := hostnamesIn(t, c.text, true); !slices.Equal(got, c.cut) {
			t.Errorf("HostnamesIn(%q, true) = %q, want %q", c.text, got, c.cut)
		}
		if got := hostnamesIn(t, c.text, false); !slices.Equal(got, c.notCut) {
			t.Errorf("HostnamesIn(%q, false) = %q, want %q", c.text, got, c.notCut)
		}
	}
}

// Each occurrence is yielded, in the order written: the caller removes repeats.
func TestHostnamesIn_OncePerOccurrence(t *testing.T) {
	t.Parallel()
	checkHostnames(t, []hostnameCase{
		{"www.example.com api.example.com WWW.example.com www.example.com",
			[]string{"www.example.com", "api.example.com", "www.example.com", "www.example.com"}},
	})
}

// Any type whose underlying type is a string or a byte slice can be read.
func TestHostnamesIn_NamedTypes(t *testing.T) {
	t.Parallel()
	type page string
	type body []byte
	want := []string{"api.example.com"}
	if got := slices.Collect(dnsname.HostnamesIn(page("see api.example.com"), dnsname.Markup, false)); !slices.Equal(got, want) {
		t.Errorf("from a named string: %q, want %q", got, want)
	}
	if got := slices.Collect(dnsname.HostnamesIn(body("see api.example.com"), dnsname.Markup, false)); !slices.Equal(got, want) {
		t.Errorf("from a named byte slice: %q, want %q", got, want)
	}
}

// When the caller stops, nothing more is yielded and the rest of the text is not scanned: stopping
// after the first name takes a small part of the time a whole scan of the same text takes.
func TestHostnamesIn_StopsWhenTheCallerStops(t *testing.T) {
	t.Parallel()
	text := "first.example.com second.example.com " + strings.Repeat("a", 8<<20) + " last.example.com"
	var got []string
	dnsname.HostnamesIn(text, dnsname.Markup, false)(func(h string) bool {
		got = append(got, h)
		return false
	})
	if want := []string{"first.example.com"}; !slices.Equal(got, want) {
		t.Fatalf("stopping after the first name yielded %q, want %q", got, want)
	}
	start := time.Now()
	all := slices.Collect(dnsname.HostnamesIn(text, dnsname.Markup, false))
	whole := time.Since(start)
	if want := []string{"first.example.com", "second.example.com", "last.example.com"}; !slices.Equal(all, want) {
		t.Fatalf("whole scan = %q, want %q", all, want)
	}
	early := whole
	for range 5 {
		start := time.Now()
		for range dnsname.HostnamesIn(text, dnsname.Markup, false) {
			break
		}
		early = min(early, time.Since(start))
	}
	if early*10 > whole {
		t.Errorf("stopping after the first name took %v, a whole scan %v: the scan went on", early, whole)
	}
}

// The reading is linear and holds no more than a name: 4 MiB of short names, and some 4 MiB of one
// run too long to be a name or of escaped bytes that never complete a character, are each read in
// well under a second.
func TestHostnamesIn_Linear(t *testing.T) {
	t.Parallel()
	short := strings.Repeat("a.b.c ", (4<<20)/6)
	n := 0
	within(t, time.Second, func() {
		for h := range dnsname.HostnamesIn(short, dnsname.Markup, false) {
			if h == "a.b.c" {
				n++
			}
		}
	})
	if want := (4 << 20) / 6; n != want {
		t.Errorf("4 MiB of short names gave %d of them, want %d", n, want)
	}
	for _, long := range []string{
		strings.Repeat("a", 4<<20), strings.Repeat("a.", 2<<20), strings.Repeat("ü", 2<<20),
		strings.Repeat("%E4%B8", 1<<19), strings.Repeat("%F0%9F%9A", 1<<19), strings.Repeat(`\\s`, 1<<20),
	} {
		var got []string
		within(t, time.Second, func() {
			got = slices.Collect(dnsname.HostnamesIn([]byte(long+" api.example.com"), dnsname.Markup, false))
		})
		if want := []string{"api.example.com"}; !slices.Equal(got, want) {
			t.Errorf("a 4 MiB run then a name gave %q, want %q", got, want)
		}
	}
}

// within fails the test when f has not returned by limit.
func within(t *testing.T, limit time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("not finished after %v", limit)
	}
}

// The MX and SRV writers normalise the host, keep the null host, and write what the parsers read
// back; the parsers reject the null host and malformed values.
func TestMXAndSRVValues(t *testing.T) {
	t.Parallel()
	if got := dnsname.MXValue(10, "Mail.Example.com."); got != "10 mail.example.com" {
		t.Errorf("MXValue = %q", got)
	}
	if got := dnsname.MXValue(0, "."); got != "0 ." {
		t.Errorf("null MXValue = %q", got)
	}
	if got := dnsname.SRVValue(1, 2, 5060, "SIP.Example.com."); got != "1 2 5060 sip.example.com" {
		t.Errorf("SRVValue = %q", got)
	}
	if got := dnsname.SRVValue(0, 0, 0, "."); got != "0 0 0 ." {
		t.Errorf("null SRVValue = %q", got)
	}
	if host, ok := dnsname.MX(dnsname.MXValue(10, "mail.example.com")); !ok || host != "mail.example.com" {
		t.Errorf("MX round trip = %q %v", host, ok)
	}
	if port, target, ok := dnsname.SRV(dnsname.SRVValue(1, 2, 5060, "sip.example.com")); !ok || port != 5060 || target != "sip.example.com" {
		t.Errorf("SRV round trip = %d %q %v", port, target, ok)
	}
	for _, v := range []string{"0 .", "", "mail.example.com", "x mail.example.com", "70000 mail.example.com", "10 a b"} {
		if host, ok := dnsname.MX(v); ok {
			t.Errorf("MX(%q) = %q, want rejected", v, host)
		}
	}
	for _, v := range []string{"0 0 0 .", "", "1 2 port sip.example.com", "1 2 70000 sip.example.com", "1 2 3",
		"x 2 3 sip.example.com", "1 70000 3 sip.example.com"} {
		if _, target, ok := dnsname.SRV(v); ok {
			t.Errorf("SRV(%q) = %q, want rejected", v, target)
		}
	}
}

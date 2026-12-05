package dnsname_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
)

// With cut, an escape that the text ends inside counts as reaching the end, as the name might
// have gone on through it; an escape that is whole does not.
func TestHostnamesIn_CutInsideAnEscape(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		`api.example.com%`, `api.example.com%2`, `api.example.com\`, `api.example.com\u00`,
		`api.example.com\u{2`, `api.example.com\x2`, `api.example.com\1`, `api.example.com&`,
		`api.example.com&#`, `api.example.com&#x`, `api.example.com&#32`, `api.example.com&am`, `api.example.com&amp;`,
	} {
		if got := hostnamesIn(t, text, true); got != nil {
			t.Errorf("HostnamesIn(%q, true) = %q, want nothing", text, got)
		}
	}
	for _, text := range []string{
		`api.example.com%20`, `api.example.com\n`, `api.example.com\032`, `api.example.com&#32;`,
		`api.example.com%zz`, `api.example.com\u{2F}`,
	} {
		if got := hostnamesIn(t, text, true); !slices.Equal(got, []string{"api.example.com"}) {
			t.Errorf("HostnamesIn(%q, true) = %q, want api.example.com", text, got)
		}
	}
}

// A \u or \x without its digits is not an escape and rejects the run, as any other letter after
// a backslash does; a backslash and fewer than three digits takes the digits.
func TestHostnamesIn_BrokenEscapes(t *testing.T) {
	t.Parallel()
	api := []string{"api.example.com"}
	checkHostnames(t, []hostnameCase{
		{`\xzzapi.example.com`, nil},
		{`\u{}api.example.com`, api}, // the closing brace separates
		{`api.example.com\u{}`, nil}, // the rejecting \u touches the name
		{`x.\u{1234567}.example.com`, []string{"example.com"}},
		{`\u{110000} api.example.com`, api},
		{`\12api.example.com`, api},
		{`%zzapi.example.com`, []string{"zzapi.example.com"}},
		{`%2zapi.example.com`, []string{"2zapi.example.com"}},
		{`api.example.com&#;www.example.com`, []string{"api.example.com", "www.example.com"}},
		{`api.example.com&amp www.example.com`, []string{"api.example.com", "www.example.com"}},
		{`\ü.example.com`, []string{"xn--tda.example.com"}},
		{"\\\xfc.example.com", nil},
	})
}

// A backslash in a Windows path separates, up to the end of the word: a path begins at a drive,
// at a doubled backslash that begins a word, and after a backslash escape that is not one.
func TestHostnamesIn_WindowsPaths(t *testing.T) {
	t.Parallel()
	api := []string{"api.example.com"}
	checkHostnames(t, []hostnameCase{
		{`C:\sites\new.example.com`, []string{"new.example.com"}},
		{`C:\new.example.com`, []string{"new.example.com"}},
		{`C:\users\x.example.com`, []string{"x.example.com"}},
		{`C:\users\api.example.com`, api},
		{`"d:\\temp\\new.example.com"`, []string{"new.example.com"}},
		{`\\fileserver.example.com\share\new.example.com`, []string{"fileserver.example.com", "new.example.com"}},
		{`see \\fileserver.example.com\share`, []string{"fileserver.example.com"}},
		{`"\\\\fileserver.example.com\\share"`, []string{"fileserver.example.com"}},
		{`%USERPROFILE%\sites\new.example.com`, []string{"new.example.com"}},
		// an escape that is not one still rejects its own run
		{`\sites\api.example.com`, api},
		// the path ends with its word: a script escape after it is read
		{`C:\sites\x "line\napi.example.com"`, api},
		{`C:\sites\x` + "\n" + `\x2F\x2Fapi.example.com`, api},
		// a doubled backslash that is a whole \u or \x escape, or does not begin a word, is not a
		// path
		{`"\\u002f\\u002fapi.example.com"`, api},
		{`https:\\u002f\\u002fapi.example.com`, api},
		{`line\\napi.example.com`, api},
		// a drive needs a letter that no name character comes before
		{`https:\/\/api.example.com`, api},
		{`x1:\napi.example.com`, api},
		// a regular expression gives nothing, written or in a script string
		{`\w\.example\.com`, nil},
		{`"\\w\\.example\\.com"`, nil},
		{`(\w+)\.example\.com`, nil},
	})
}

// A TXT value arrives in its presentation form: \DDD is a decimal byte and a backslash before
// anything else is that character, and the value it gives is raw text, in which a backslash
// separates. Percent-encoding and character references in the value are still read.
func TestHostnamesIn_Presentation(t *testing.T) {
	t.Parallel()
	api := []string{"api.example.com"}
	checkForm(t, dnsname.Presentation, []hostnameCase{
		{`api\046example\046com`, api},
		{`www\032api.example.com`, api},
		{`b\195\188cher.example.com`, []string{"xn--bcher-kva.example.com"}},
		{`\228\184\173api.example.com`, api},
		{`b\252cher.example.com`, nil},
		{`www\300api.example.com`, api}, // over 255 separates
		{`x\12api.example.com`, api},    // fewer than three digits separate, taking them
		{`C:\\new.example.com`, []string{"new.example.com"}},
		{`C:\\\\sites\\\\new.example.com`, []string{"new.example.com"}},
		{`\\napi.example.com`, []string{"napi.example.com"}},
		{`\"api.example.com\"`, api},
		{`\092u002fapi.example.com`, []string{"u002fapi.example.com"}},
		{`https%3A%2F%2Fapi.example.com`, api},
		{`https:&#x2F;&#x2F;api.example.com`, api},
		{`v=spf1 include:_spf.example.com redirect=mail.example.com`, []string{"mail.example.com"}},
	})
	if got := hostnamesInForm(t, `api.example.com\03`, dnsname.Presentation, true); got != nil {
		t.Errorf("a cut presentation escape gave %q, want nothing", got)
	}
}

// Raw text, such as a banner, has no backslash escapes: a backslash separates, and
// percent-encoding and character references are still read.
func TestHostnamesIn_Raw(t *testing.T) {
	t.Parallel()
	api := []string{"api.example.com"}
	checkForm(t, dnsname.Raw, []hostnameCase{
		{`220 api.example.com ESMTP`, api},
		{`C:\new.example.com`, []string{"new.example.com"}},
		{`\napi.example.com`, []string{"napi.example.com"}},
		{`\x2Fapi.example.com`, []string{"x2fapi.example.com"}},
		{`b%C3\xBCcher.example.com`, []string{"xbccher.example.com"}}, // no \x escape continues a %C3
		{`\w\.example\.com`, nil},
		{`https%3A%2F%2Fapi.example.com`, api},
		{`https%3A%5C%5Capi.example.com`, api},
		{`https:&#x2F;&#x2F;api.example.com`, api},
		{"bücher.example.com", []string{"xn--bcher-kva.example.com"}},
	})
}

// A combining diacritic belongs to the letter before it, so the decomposed form of a Latin
// letter is read as the composed form is; after a separator it separates.
func TestHostnamesIn_CombiningMarks(t *testing.T) {
	t.Parallel()
	api := []string{"api.example.com"}
	checkHostnames(t, []hostnameCase{
		{"bücher.shop.example.com", []string{"xn--bcher-kva.shop.example.com"}},
		{`bücher.shop.example.com`, []string{"xn--bcher-kva.shop.example.com"}},
		{"bu&#x308;cher.shop.example.com", []string{"xn--bcher-kva.shop.example.com"}},
		{"bu%CC%88cher.shop.example.com", []string{"xn--bcher-kva.shop.example.com"}},
		{"api.example.com\u0301", []string{"api.example.xn--co-1ws"}},
		{"́api.example.com", api},
		{"中゙api.example.com", api},
		{"api.example.com.́ www.example.com", []string{"api.example.com", "www.example.com"}},
		{"❤️api.example.com", api},
	})
	// a mark is not counted, so a label that is long only in its decomposed form is read
	long := strings.Repeat("ü", 40) + ".example.com"
	if got := hostnamesIn(t, strings.Repeat("u\u0308", 40)+".example.com", false); len(got) != 1 || got[0] != hostnamesIn(t, long, false)[0] {
		t.Errorf("decomposed long label gave %q", got)
	}
	if got := hostnamesIn(t, "a"+strings.Repeat("\u0308", 1000)+".example.com", false); got != nil {
		t.Errorf("a run of marks gave %q", got)
	}
}

// No prefix of a text full of escapes, read in any form with or without cut, panics or gives a
// name whose labels are not valid.
func TestHostnamesIn_EveryPrefix(t *testing.T) {
	t.Parallel()
	text := `a%2%252F\u{\u00\x\0\12\123\400&#&#x&#x2F&amp;#&amp&am\\\\%\ü\` + "\xfc\xe4\xb8 b.c-d.e..f_g\u00fc-h.i\n" +
		`C:\s\n.x.y \\s.x.y\t "\\s\\u002f%E4%B8%AD%C3%BC.x%F0%9F&#x2Fa.b&#252c.d\195\188e.f\228\184` + "u\u0308.x.y \u0301.z.w"
	for i := range len(text) + 1 {
		for _, f := range []struct {
			form dnsname.Form
			cut  bool
		}{{dnsname.Markup, false}, {dnsname.Markup, true}, {dnsname.Presentation, false}, {dnsname.Presentation, true}, {dnsname.Raw, false}, {dnsname.Raw, true}} {
			for h := range dnsname.HostnamesIn(text[:i], f.form, f.cut) {
				if len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || !strings.Contains(h, ".") ||
					slices.ContainsFunc(strings.Split(h, "."), func(l string) bool { return !dnsname.ValidLabel(l) }) {
					t.Errorf("prefix %q gives %q", text[:i], h)
				}
			}
		}
	}
}

// Hyphens at the ends of a run are trimmed like dots, so a name pressed against an HTML comment's
// dashes is read; a hyphen inside a label stays, and an invalid label within a run still gives
// nothing.
func TestHostnamesIn_HyphensAtTheEnds(t *testing.T) {
	t.Parallel()
	api := []string{"api.example.com"}
	checkHostnames(t, []hostnameCase{
		{"<!--api.example.com-->", api},
		{"--api.example.com", api},
		{"api.example.com-", api},
		{"-.api.example.com.-", api},
		{"<!--api-dev.example.com-->", []string{"api-dev.example.com"}},
		{"api.-example.com", nil},
		{"api.example-.com", nil},
	})
	if got := hostnamesIn(t, "<!--api.example.com--", true); got != nil {
		t.Errorf("HostnamesIn(cut text ending in a run of hyphens) = %q, want nothing", got)
	}
}

// The readings the text cannot settle, as docs/sources.md gives them: each takes the reading more
// common in web pages and scripts.
func TestHostnamesIn_UnsettledReadings(t *testing.T) {
	t.Parallel()
	checkHostnames(t, []hostnameCase{
		{`\new.example.com`, []string{"ew.example.com"}},
		{`"\\napi.example.com"`, []string{"napi.example.com"}},
		{`"\\\\napi.example.com"`, []string{"napi.example.com"}},
		{`&#x4E2Dapi.example.com`, []string{"n2dapi.example.com"}},
		{`&#47123.example.com`, []string{"123.example.com"}},
		{`&#20013api.example.com`, []string{"api.example.com"}},
	})
}

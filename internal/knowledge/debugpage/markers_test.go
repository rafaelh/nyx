package debugpage_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/debugpage"
)

// A media type with a parameter that cannot be parsed is still read by its type.
func TestDetect_MalformedContentTypeParameter(t *testing.T) {
	t.Parallel()
	body := read(t, "django-6.1.4-500")
	for contentType, want := range map[string]string{
		"TEXT/HTML; charset":  debugpage.Django,
		"text/plain; charset": "",
		"":                    "",
	} {
		check(t, contentType, body, want)
	}
}

// Under ASP.NET's heading, without the version footer, only a stack dump or the warning about
// showing it, in a comment, makes the page a detailed one.
func TestDetect_ASPNETTrailingComment(t *testing.T) {
	t.Parallel()
	const heading = `<H1>Server Error in '/' Application.</H1>`
	for _, tc := range []struct{ name, after, want string }{
		{"stack dump", "<!-- \r\n[HttpException]: Not found\r\n-->", debugpage.ASPNET},
		{"stack dump, page cut", "<!-- \r\n[System.IO.IOException]: No", debugpage.ASPNET},
		{"stack dump after another comment", "<!-- menu --><!-- \r\n[HttpException]: x-->", debugpage.ASPNET},
		{"warning", `<!-- shown because of <customErrors mode="Off"/>.-->`, debugpage.ASPNET},
		{"warning outside a comment", `<!-- menu --><p>customErrors mode="Off"</p>`, ""},
		{"another bracketed comment", "<!-- [if IE]> -->", ""},
		{"name without the bracket closed", "<!-- [HttpException", ""},
		{"exception not at the start", "<!-- see [HttpException] -->", ""},
		{"no comment", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkHTML(t, article(heading+tc.after), tc.want)
		})
	}
}

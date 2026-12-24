package debugpage_test

import (
	"bytes"
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/debugpage"
)

// page is a response's body in testdata, with the Content-Type it was served with.
type page struct {
	file        string
	contentType string
	want        string
}

// debugPages are the frameworks' own debug error pages; testdata/README.md says where each is from.
var debugPages = []page{
	{"django-6.1.4-500", "text/html", "Django"},
	{"django-6.1.4-404", "text/html; charset=utf-8", "Django"},
	{"django-5.2.20-500", "text/html; charset=utf-8", "Django"},
	{"django-5.2.20-404", "text/html; charset=utf-8", "Django"},
	{"django-4.2.30-500", "text/html; charset=utf-8", "Django"},
	{"django-4.2.30-404", "text/html; charset=utf-8", "Django"},
	{"werkzeug-3.1.9-500", "text/html; charset=utf-8", "Werkzeug"},
	{"rails-8.1.4.1-500", "text/html; charset=UTF-8", "Rails"},
	{"rails-8.1.4.1-routing-error", "text/html; charset=UTF-8", "Rails"},
	{"symfony-8.2.2-500", "text/html; charset=UTF-8", "Symfony"},
	{"symfony-8.2.2-404", "text/html; charset=UTF-8", "Symfony"},
	{"symfony-7.4.27-500", "text/html; charset=UTF-8", "Symfony"},
	{"symfony-7.4.27-404", "text/html; charset=UTF-8", "Symfony"},
	{"laravel-11.57.2-500", "text/html; charset=utf-8", "Laravel"},
	{"laravel-12.28.1-500", "text/html; charset=utf-8", "Laravel"},
	{"laravel-12.29.0-500", "text/html; charset=utf-8", "Laravel"},
	{"laravel-12.78.0-500", "text/html; charset=utf-8", "Laravel"},
	{"laravel-13.49.0-500", "text/html; charset=utf-8", "Laravel"},
	{"ignition-spatie-2.9.1-500", "text/html; charset=UTF-8", "Laravel"},
	{"ignition-facade-2.17.7-500", "text/html; charset=UTF-8", "Laravel"},
	{"whoops-2.19.5-500", "text/html;charset=UTF-8", "Laravel"},
	{"aspnetcore-10.0.16-500", "text/html; charset=utf-8", "ASP.NET"},
	{"aspnet-4.8-detailed-500", "text/html; charset=utf-8", "ASP.NET"},
	{"aspnet-4.8-detailed-404", "text/html; charset=utf-8", "ASP.NET"},
}

// ordinaryPages are the same frameworks' error pages that show no debugging detail.
var ordinaryPages = []page{
	{"werkzeug-3.1.9-plain-404", "text/html; charset=utf-8", ""},
	{"laravel-11.57.2-plain-404", "text/html; charset=UTF-8", ""},
	{"laravel-12.78.0-plain-404", "text/html; charset=UTF-8", ""},
	{"laravel-13.49.0-plain-404", "text/html; charset=UTF-8", ""},
	{"ignition-spatie-2.9.1-plain-404", "text/html; charset=UTF-8", ""},
	{"ignition-facade-2.17.7-plain-404", "text/html; charset=UTF-8", ""},
	{"aspnet-4.8-runtime-error-500", "text/html; charset=utf-8", ""},
	{"aspnet-4.8-plain-404", "text/html; charset=utf-8", ""},
}

// markup is what each framework's debug page generates, which an article about it could quote.
var markup = []struct {
	name    string
	strings []string
}{
	{"django", []string{
		`<div id="summary">`, `<div id="explanation">`, `<header id="summary">`, `<footer id="explanation">`,
		` id="summary">`, ` id="explanation">`, `<code>DEBUG = True</code>`, `<div id="traceback">`,
		`<th>Django Version:</th>`, `<th scope="row">Django Version:</th>`, `Django Version:</th>`,
	}},
	{"werkzeug", []string{`// Werkzeug Debugger</title>`, `<div class="debugger">`}},
	{"rails", []string{`<title>Action Controller: Exception caught</title>`}},
	{"symfony 8.1 and earlier", []string{`Symfony Exception</h1>`, `class="exception-summary`}},
	{"symfony 8.2 and later", []string{`<span>Symfony Exception</span>`, `<div class="exceptions-header">`}},
	{"laravel 12.28.1 and earlier", []string{
		`<div class="renderer container mx-auto`, `<div class="renderer container mx-auto lg:px-8">`, `includeVendorFrames`,
	}},
	{"laravel 12.29.0 and later", []string{
		`const markdown =`, `const markdown = '# `, `window.copyToClipboard(markdown)`,
		`<span class="text-neutral-400 dark:text-neutral-500">LARAVEL</span>`,
	}},
	{"ignition", []string{`<!-- Hide dumps asap -->`, `window.data = `, `window.ignite(window.data)`}},
	{"whoops", []string{`<div class="Whoops container">`, `stack-container`}},
	{"aspnet", []string{
		`<H1>Server Error in '`, `Version Information:</b>&nbsp;Microsoft .NET Framework Version:`,
		"<!-- \r\n[", `customErrors mode="Off"`,
	}},
	{"aspnet core", []string{`<div class="titleerror">`, `id="stackpage"`}},
}

// escapers are the two ways a page shows markup as text: with its quotes escaped, or left alone
// because HTML allows them there.
var escapers = []struct {
	name   string
	escape func(string) string
}{
	{"quotes escaped", html.EscapeString},
	{"quotes left alone", strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace},
}

func TestDetect_RealPages(t *testing.T) {
	t.Parallel()
	for _, pages := range [][]page{debugPages, ordinaryPages} {
		for _, p := range pages {
			t.Run(p.file, func(t *testing.T) {
				t.Parallel()
				check(t, p.contentType, read(t, p.file), p.want)
			})
		}
	}
}

// A response is read only up to a limit, so a long page arrives without its end.
func TestDetect_CutPages(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		file string
		// end is where the page is cut: at the start of its last occurrence.
		end  string
		want string
	}{
		{"django 6.1 before its footer", "django-6.1.4-500", `<footer id="explanation">`, "Django"},
		{"django 5.2 before its footer", "django-5.2.20-500", `<footer id="explanation">`, "Django"},
		{"django 4.2 before its footer", "django-4.2.30-500", `<div id="explanation">`, "Django"},
		{"ignition before it starts", "ignition-spatie-2.9.1-500", `window.ignite(window.data)`, "Laravel"},
		// The first MiB of the page as served ends inside what this comment stands for.
		{"laravel 12.29.0 at 1 MiB", "laravel-12.29.0-500", `<!-- nyx testdata: 483859 bytes left out -->`, "Laravel"},
		{"aspnet before its trailing comments", "aspnet-4.8-detailed-500", "<!-- \r\n[", "ASP.NET"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := read(t, tc.file)
			i := bytes.LastIndex(body, []byte(tc.end))
			if i < 0 {
				t.Fatalf("%s does not contain %q", tc.file, tc.end)
			}
			check(t, "text/html; charset=utf-8", body[:i], tc.want)
		})
	}
}

// ASP.NET's trailing comments identify its detailed page when the version footer is missing.
func TestDetect_ASPNETCommentsWithoutFooter(t *testing.T) {
	t.Parallel()
	const footer = `Version Information:</b>&nbsp;Microsoft .NET Framework Version:`
	body := read(t, "aspnet-4.8-detailed-500")
	if !bytes.Contains(body, []byte(footer)) {
		t.Fatalf("the page does not contain %q", footer)
	}
	check(t, "text/html; charset=utf-8", bytes.ReplaceAll(body, []byte(footer), nil), "ASP.NET")
}

func TestDetect_ContentType(t *testing.T) {
	t.Parallel()
	body := read(t, "django-6.1.4-500")
	for _, tc := range []struct {
		name        string
		contentType string
		want        string
	}{
		{"Content-Type", "text/html; charset=utf-8", "Django"},
		{"Content-Type", "TEXT/HTML", "Django"},
		{"Content-Type", "application/xhtml+xml", "Django"},
		{"content-type", "text/html", "Django"},
		{"Content-Type", "application/json", ""},
		{"Content-Type", "text/plain", ""},
		{"Content-Type", "text/plain; charset=utf-8", ""},
		{"Content-Type", "application/javascript", ""},
	} {
		t.Run(tc.name+" "+tc.contentType, func(t *testing.T) {
			t.Parallel()
			if got := debugpage.Detect(map[string][]string{tc.name: {tc.contentType}}, body); got != tc.want {
				t.Errorf("Detect = %q, want %q", got, tc.want)
			}
		})
	}
}

// An article that shows a debug page's markup as text is not a debug page.
func TestDetect_QuotedMarkup(t *testing.T) {
	t.Parallel()
	for _, e := range escapers {
		for _, m := range markup {
			var all []string
			for _, s := range m.strings {
				quoted := e.escape(s)
				all = append(all, quoted)
				t.Run(e.name+"/"+m.name+"/prose "+s, func(t *testing.T) {
					t.Parallel()
					checkHTML(t, article("<p>Look for "+quoted+" in the source of the page.</p>"), "")
				})
				t.Run(e.name+"/"+m.name+"/code "+s, func(t *testing.T) {
					t.Parallel()
					checkHTML(t, article("<pre><code>"+quoted+"\n</code></pre>"), "")
				})
			}
			t.Run(e.name+"/"+m.name+"/all in prose", func(t *testing.T) {
				t.Parallel()
				checkHTML(t, article("<p>The page contains "+strings.Join(all, ", then ")+".</p>"), "")
			})
			t.Run(e.name+"/"+m.name+"/all in code", func(t *testing.T) {
				t.Parallel()
				checkHTML(t, article("<pre><code>"+strings.Join(all, "\n")+"\n</code></pre>"), "")
			})
		}
		for _, p := range debugPages {
			t.Run(e.name+"/whole page "+p.file, func(t *testing.T) {
				t.Parallel()
				source := e.escape(string(read(t, p.file)))
				checkHTML(t, article("<pre><code>"+source+"</code></pre>"), "")
			})
		}
	}
}

// Markup that a debug page generates but other pages can have too is not enough by itself.
func TestDetect_PartOfTheMarkup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, body string }{
		{"django summary", article(`<div id="summary"><p>In short</p></div>`)},
		{"django summary as a header", article(`<header id="summary"><p>In short</p></header>`)},
		{"django explanation", article(`<div id="explanation"><p>In full</p></div>`)},
		{"django explanation as a footer", article(`<footer id="explanation"><p>In full</p></footer>`)},
		{"django setting", article(`<p>Never deploy with <code>DEBUG = True</code>.</p>`)},
		{"django version", article(`<table><tr><th>Django Version:</th><td>4.2</td></tr></table>`)},
		{"django version as a row heading", article(`<table><tr><th scope="row">Django Version:</th><td>6.1</td></tr></table>`)},
		{"django traceback", article(`<div id="traceback"><p>Traceback</p></div>`)},
		{"django summary and explanation", article(`<div id="summary"><p>In short</p></div><div id="explanation"><p>In full</p></div>`)},
		{"django summary and explanation as landmarks", article(`<header id="summary"><p>In short</p></header><footer id="explanation"><p>In full</p></footer>`)},
		{"django summary and traceback", article(`<header id="summary"><p>In short</p></header><div id="traceback"><p>Traceback</p></div>`)},
		{"werkzeug title", `<!doctype html><html><head><title>Using the // Werkzeug Debugger</title></head><body></body></html>`},
		{"werkzeug debugger", article(`<div class="debugger"><p>Step over</p></div>`)},
		// Rails' title is a marker by itself only as the whole title.
		{"rails title within another", `<!doctype html><html><head><title>Action Controller: Exception caught - Questions</title></head><body></body></html>`},
		{"symfony heading", article(`<h1>Handling a Symfony Exception</h1>`)},
		{"symfony summary", article(`<div class="exception-summary"><p>One failure</p></div>`)},
		{"symfony 8.2 logo", article(`<span>Symfony Exception</span>`)},
		{"symfony 8.2 header", article(`<div class="exceptions-header"><p>One failure</p></div>`)},
		{"laravel container", article(`<div class="renderer container mx-auto lg:px-8"><p>Preview</p></div>`)},
		{"laravel vendor frames", article(`<div x-data="{ includeVendorFrames: false }"></div>`)},
		{"laravel markdown", article("<script>const markdown = '# Release notes';</script>")},
		{"laravel copy button", article(`<script>window.copyToClipboard(markdown)</script>`)},
		{"laravel name", article(`<span class="text-neutral-400 dark:text-neutral-500">LARAVEL</span>`)},
		{"ignition comment", article(`<!-- Hide dumps asap --><style>pre.sf-dump { display: none }</style>`)},
		{"ignition data", article(`<script>window.data = {"user": null};</script>`)},
		{"ignition start", article(`<script>window.ignite(window.data)</script>`)},
		{"whoops container", article(`<div class="Whoops container"><p>Something went wrong</p></div>`)},
		{"whoops stack", article(`<div class="stack-container"><p>Our stack</p></div>`)},
		{"aspnet heading", article(`<H1>Server Error in '/' Application.</H1>`)},
		{"aspnet version", article(`<b>Version Information:</b>&nbsp;Microsoft .NET Framework Version:4.0.30319`)},
		{"aspnet stack comment", article("<!-- \r\n[InvalidOperationException]: Not ready\r\n-->")},
		{"aspnet settings comment", article(`<!-- Set customErrors mode="Off" while testing. -->`)},
		{"aspnet core title", article(`<div class="titleerror"><p>Not found</p></div>`)},
		{"aspnet core stack", article(`<div id="stackpage"><p>Our stack</p></div>`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkHTML(t, tc.body, "")
		})
	}
}

func TestDetect_AlmostNoBody(t *testing.T) {
	t.Parallel()
	t.Run("empty", func(t *testing.T) {
		t.Parallel()
		checkHTML(t, "", "")
	})
	for _, m := range markup {
		for _, s := range m.strings {
			t.Run("half of "+s, func(t *testing.T) {
				t.Parallel()
				checkHTML(t, s[:len(s)/2], "")
			})
		}
	}
}

// The responses internal/knowledge/challenge recognises as bot challenges, by header or by page.
func TestDetect_ChallengePage(t *testing.T) {
	t.Parallel()
	const siteGround = `<html><head><link rel="icon" href="data:;"><meta http-equiv="refresh" content="0;/.well-known/sgcaptcha/?r=%2F&y=ipr:192.0.2.1:1796449303.826"></meta></head></html>`
	for _, tc := range []struct{ name, header, body string }{
		{"siteground", "Sg-Captcha", siteGround},
		{"cloudflare", "Cf-Mitigated", "<html></html>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			header := map[string][]string{"Content-Type": {"text/html"}, tc.header: {"challenge"}}
			if got := debugpage.Detect(header, []byte(tc.body)); got != "" {
				t.Errorf("Detect = %q, want none", got)
			}
		})
	}
}

// article is an ordinary HTML page with content in its body.
func article(content string) string {
	return "<!doctype html>\n<html lang=\"en\">\n<head><title>Reading error pages</title></head>\n<body>\n<h1>Reading error pages</h1>\n" +
		content + "\n</body>\n</html>\n"
}

func checkHTML(t *testing.T, body, want string) {
	t.Helper()
	check(t, "text/html; charset=utf-8", []byte(body), want)
}

func check(t *testing.T, contentType string, body []byte, want string) {
	t.Helper()
	if got := debugpage.Detect(map[string][]string{"Content-Type": {contentType}}, body); got != want {
		t.Errorf("Detect = %q, want %q", got, want)
	}
}

func read(t *testing.T, file string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", file+".html"))
	if err != nil {
		t.Fatal(err)
	}
	return body
}

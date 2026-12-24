// Package debugpage recognises a web framework's debug error page: the page a framework serves
// for an error while its debug mode is on, showing source code, settings or stack traces to
// whoever asked.
package debugpage

import (
	"bytes"
	"regexp"
	"strings"
)

// Frameworks whose debug error pages Detect recognises, as it names them. Laravel covers
// Ignition, Whoops and its built-in page; ASP.NET covers classic ASP.NET and ASP.NET Core.
const (
	ASPNET   = "ASP.NET"
	Django   = "Django"
	Laravel  = "Laravel"
	Rails    = "Rails"
	Symfony  = "Symfony"
	Werkzeug = "Werkzeug"
)

// pages are the sets of markup that mark a debug error page: a body holding every string of a
// set is that framework's. Each string is markup the framework's own template generates, matched
// as the raw bytes, so a page quoting it as text, which escapes it, does not match.
//
// Only the start of a long page is read, so each framework has a set that comes before the
// scripts and stack traces that make its page long.
var pages = []struct {
	framework string
	markup    []string
}{
	// Django 5.1 changed the elements that carry these ids, so the element is left out.
	{Django, []string{` id="summary">`, ` id="explanation">`, `<code>DEBUG = True</code>`}},
	// A page cut before its closing explanation.
	{Django, []string{` id="summary">`, `Django Version:</th>`, `<div id="traceback">`}},
	{Werkzeug, []string{`// Werkzeug Debugger</title>`, `<div class="debugger">`}},
	{Rails, []string{`<title>Action Controller: Exception caught</title>`}},
	// Symfony 8.1 and earlier, then 8.2 and later.
	{Symfony, []string{`Symfony Exception</h1>`, `class="exception-summary`}},
	{Symfony, []string{`<span>Symfony Exception</span>`, `<div class="exceptions-header">`}},
	// Ignition.
	{Laravel, []string{`<!-- Hide dumps asap -->`, `window.data = `}},
	// Whoops.
	{Laravel, []string{`<div class="Whoops container">`, `stack-container`}},
	// Laravel's built-in page up to 12.28.1, then from 12.29.0.
	{Laravel, []string{`<div class="renderer container mx-auto lg:px-8">`, `includeVendorFrames`}},
	{Laravel, []string{`const markdown = '# `, `<span class="text-neutral-400 dark:text-neutral-500">LARAVEL</span>`}},
	// ASP.NET Core.
	{ASPNET, []string{`<div class="titleerror">`, `id="stackpage"`}},
}

// Detect names the framework whose debug error page a response is, or returns "" when it is not
// one: Django, Werkzeug, Rails, Symfony, Laravel or ASP.NET. It reads HTML responses only.
// header is the response's, in any case; body is as much of it as was read.
func Detect(header map[string][]string, body []byte) string {
	if !isHTML(header) {
		return ""
	}
	for _, p := range pages {
		if containsAll(body, p.markup) {
			return p.framework
		}
	}
	if isASPNET(body) {
		return ASPNET
	}
	return ""
}

// isHTML reports whether the response declares an HTML media type. One that declares no type is
// not read.
func isHTML(header map[string][]string) bool {
	for name, values := range header {
		if !strings.EqualFold(name, "Content-Type") || len(values) == 0 {
			continue
		}
		mediaType, _, _ := strings.Cut(values[0], ";") // its parameters may be malformed
		mediaType = strings.ToLower(strings.TrimSpace(mediaType))
		return mediaType == "text/html" || mediaType == "application/xhtml+xml"
	}
	return false
}

func containsAll(body []byte, markup []string) bool {
	for _, m := range markup {
		if !bytes.Contains(body, []byte(m)) {
			return false
		}
	}
	return true
}

// stackDump matches a comment that starts with an exception's name in brackets, as in
// "[HttpException]".
var stackDump = regexp.MustCompile(`^[ \t\r\n]*\[[A-Za-z0-9._]*Exception\]`)

// isASPNET reports whether body is classic ASP.NET's detailed error page. The page it serves with
// custom errors on has the same heading, so the heading needs the version footer, or one of the
// comments that follow the detailed page: the stack dump or the warning about showing it.
func isASPNET(body []byte) bool {
	if !bytes.Contains(body, []byte(`<H1>Server Error in '`)) {
		return false
	}
	if bytes.Contains(body, []byte(`Version Information:</b>&nbsp;Microsoft .NET Framework Version:`)) {
		return true
	}
	for {
		_, after, found := bytes.Cut(body, []byte("<!-- "))
		if !found {
			return false
		}
		comment, rest, _ := bytes.Cut(after, []byte("-->")) // a cut page may not close it
		if stackDump.Match(comment) || bytes.Contains(comment, []byte(`customErrors mode="Off"`)) {
			return true
		}
		body = rest
	}
}

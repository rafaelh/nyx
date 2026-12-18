package web

import (
	"maps"
	"math"
	"slices"
	"strings"

	"golang.org/x/net/html"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/technology"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// hop stores response data for posture checks and shares one parsed page with title and
// directory-listing readers.
type hop struct {
	https  bool
	url    string
	status int                 // zero for hopAt
	origin string              // scheme://host[:port], in Origin's form
	header map[string][]string // canonical keys, as a real response has them
	body   []byte
	isHTML bool

	resp egress.Response // the response the hop was built from, for egress.Link; zero for hopAt

	pg     page
	pgOK   bool
	parsed bool

	techs    []string // what technologies returns, once it has
	detected bool
}

func newHop(r egress.Response) *hop {
	h := hopAt(r.URL(), r.ContentType(), r.Header, r.Body)
	h.resp, h.status = r, r.Status
	return h
}

// hopAt creates posture input for a URL/media-type pair.
func hopAt(url, contentType string, header map[string][]string, body []byte) *hop {
	return &hop{https: strings.HasPrefix(url, "https://"), url: url, origin: weburl.OriginOfURL(url), header: header, body: body, isHTML: contentType == "text/html"}
}

// page is the parsed body of an HTML response.
func (h *hop) page() (page, bool) {
	if !h.isHTML {
		return page{}, false
	}
	if !h.parsed {
		h.pg, h.pgOK = parsePage(h.body)
		h.parsed = true
	}
	return h.pg, h.pgOK
}

// technologies are the technologies the response shows, detected once.
func (h *hop) technologies() []string {
	if !h.detected {
		h.techs, h.detected = technology.Detect(h.header, h.body), true
	}
	return h.techs
}

// posture uses only already-received redirect-chain responses. The first response supplies HSTS
// and version banners; HSTS applies only over HTTPS. All responses contribute cookie names and
// HttpOnly and SameSite state; Secure is judged only over HTTPS. A cookie value is read only to
// judge whether it looks like a random token, which is recorded only when the last same-origin
// page is a login form; values are never kept. Directory evidence comes from the last same-origin
// page. Every response's security headers are kept, for a reviewer to check the findings by.
func posture(host string, chain []*hop) kinds.WebPostureAttrs {
	first := chain[0]
	a := kinds.WebPostureAttrs{Host: host}
	if first.https {
		has := strings.TrimSpace(strings.Join(first.header["Strict-Transport-Security"], "")) != ""
		a.HSTS = &has
	}
	own := lastSameOrigin(chain)
	login := own.hasPasswordField()
	noSecure, noHTTPOnly, noSameSite, tokens := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, h := range chain {
		for _, line := range h.header["Set-Cookie"] {
			c, ok := parseSetCookie(line)
			if !ok {
				continue
			}
			noSecure[c.name] = noSecure[c.name] || !c.secure && h.https
			noHTTPOnly[c.name] = noHTTPOnly[c.name] || !c.httpOnly
			noSameSite[c.name] = noSameSite[c.name] || !c.sameSite
			tokens[c.name] = tokens[c.name] || login && c.token
		}
	}
	a.CookiesNoSecure = joinTrue(noSecure)
	a.CookiesNoHTTPOnly = joinTrue(noHTTPOnly)
	a.CookiesNoSameSite = joinTrue(noSameSite)
	a.LoginTokenCookies = joinTrue(tokens)
	a.DirectoryListing = own.isDirectoryListing()
	a.VersionDisclosure = versionHeaders(first)
	for _, h := range chain {
		a.Responses = append(a.Responses, kinds.ResponseHeaders{URL: h.url, Status: h.status, Headers: securityHeaders(h.header)})
	}
	return a
}

// Kept header lines are cut to maxHeaderLine bytes, and a response keeps lines only until they
// reach maxKeptHeaders bytes in all, so a hostile server cannot fill the engagement. A real
// Content-Security-Policy, the longest of them, fits several times over.
const (
	maxHeaderLine  = 8 << 10
	maxKeptHeaders = 32 << 10
	cutMark        = " [cut]"
	removedValue   = "[removed]"
)

// securityHeaders are the "Name: value" lines of the security headers in header, sanitised, in
// kinds.SecurityHeaders order and then the order they arrived. A cookie's value is removed.
func securityHeaders(header map[string][]string) []string {
	var out []string
	kept := 0
	for _, name := range kinds.SecurityHeaders {
		for _, v := range header[name] {
			v = strings.TrimSpace(sanitize.Text(v))
			if name == "Set-Cookie" {
				v = withoutCookieValue(v)
			}
			line := name + ": " + v
			if len(line) > maxHeaderLine {
				line = strings.ToValidUTF8(line[:maxHeaderLine-len(cutMark)], "") + cutMark
			}
			if kept += len(line); kept > maxKeptHeaders {
				return append(out, "(further headers not kept)")
			}
			out = append(out, line)
		}
	}
	return out
}

// withoutCookieValue is a Set-Cookie line with its value replaced by removedValue, keeping the
// name and attributes. A pair without "=" is all value, as browsers read it.
func withoutCookieValue(line string) string {
	pair, attrs, hasAttrs := strings.Cut(line, ";")
	name, _, hasValue := strings.Cut(pair, "=")
	if !hasValue {
		name = ""
	}
	out := strings.TrimSpace(name) + "=" + removedValue
	if hasAttrs {
		out += ";" + attrs
	}
	return out
}

// joinTrue sorts the names marked true and joins them with semicolons.
func joinTrue(m map[string]bool) string {
	maps.DeleteFunc(m, func(_ string, v bool) bool { return !v })
	return strings.Join(slices.Sorted(maps.Keys(m)), ";")
}

// setCookie is what posture keeps of a Set-Cookie line: the sanitised name, its flags, and
// whether the value looks like a random token. The value itself is not kept.
type setCookie struct {
	name                              string
	secure, httpOnly, sameSite, token bool
}

// parseSetCookie reads a Set-Cookie line. Lines without name=value are ignored. SameSite counts
// only with a value browsers recognise (Strict, Lax or None); browsers treat any other as unset.
func parseSetCookie(line string) (setCookie, bool) {
	pair, attrs, _ := strings.Cut(line, ";")
	name, value, hasValue := strings.Cut(pair, "=")
	c := setCookie{name: strings.TrimSpace(sanitize.Text(name)), token: tokenLike(strings.Trim(strings.TrimSpace(value), `"`))}
	if !hasValue || c.name == "" {
		return setCookie{}, false
	}
	for attr := range strings.SplitSeq(attrs, ";") {
		key, val, _ := strings.Cut(attr, "=")
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "secure":
			c.secure = true
		case "httponly":
			c.httpOnly = true
		case "samesite":
			switch strings.ToLower(strings.TrimSpace(val)) {
			case "strict", "lax", "none":
				c.sameSite = true
			}
		}
	}
	return c, true
}

// Token values are at least minTokenLen characters of a URL-safe alphabet with letters and
// digits, at minTokenEntropy bits a character or more. A random hex, base32 or base64 session
// ID passes; a number, date, language tag or word does not. Entropy alone cannot tell an
// analytics ID such as GA1.2.<digits> from a token, so the finding excludes those by name.
const (
	minTokenLen     = 20
	minTokenEntropy = 3.0
)

// tokenLike reports whether a cookie value looks like a random token.
func tokenLike(v string) bool {
	if len(v) < minTokenLen {
		return false
	}
	var counts [256]int
	var letter, digit bool
	for i := range len(v) {
		b := v[i]
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z':
			letter = true
		case b >= '0' && b <= '9':
			digit = true
		case !strings.ContainsRune("-_.~+/=%", rune(b)):
			return false
		}
		counts[b]++
	}
	if !letter || !digit {
		return false
	}
	entropy := 0.0
	for _, n := range counts {
		if n > 0 {
			p := float64(n) / float64(len(v))
			entropy -= p * math.Log2(p)
		}
	}
	return entropy >= minTokenEntropy
}

// hasPasswordField reports whether the hop's HTML page has a password input, as a login form
// does.
func (h *hop) hasPasswordField() bool {
	pg, ok := h.page()
	if !ok {
		return false
	}
	for n := range pg.doc.Descendants() {
		if n.Type == html.ElementNode && n.Data == "input" && strings.EqualFold(attr(n, "type"), "password") {
			return true
		}
	}
	return false
}

// lastSameOrigin selects the final response on the initial origin.
func lastSameOrigin(chain []*hop) *hop {
	return lastWhere(chain, func(h *hop) bool { return h.origin == chain[0].origin })
}

// lastWhere finds the final accepted redirect response, falling back to the first.
func lastWhere(chain []*hop, same func(*hop) bool) *hop {
	for i := len(chain) - 1; i > 0; i-- {
		if same(chain[i]) {
			return chain[i]
		}
	}
	return chain[0]
}

const listingPrefix = "Index of /"

// isDirectoryListing recognises automatic "Index of /" listings in HTML titles or first
// headings.
func (h *hop) isDirectoryListing() bool {
	pg, ok := h.page()
	if !ok {
		return false
	}
	isHeading := func(n *html.Node) bool {
		return len(n.Data) == 2 && n.Data[0] == 'h' && n.Data[1] >= '1' && n.Data[1] <= '6'
	}
	return strings.HasPrefix(pg.title(), listingPrefix) || strings.HasPrefix(pg.firstText(isHeading), listingPrefix)
}

// versionHeaders keeps semicolon-joined Server/X-Powered-By values containing slash-digit
// version syntax.
func versionHeaders(h *hop) string {
	var out []string
	for _, name := range []string{"Server", "X-Powered-By"} {
		for _, v := range h.header[name] {
			if v = strings.TrimSpace(sanitize.Text(v)); hasVersion(v) && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	return strings.Join(out, ";")
}

func hasVersion(v string) bool {
	for i := 0; i+1 < len(v); i++ {
		if v[i] == '/' && v[i+1] >= '0' && v[i+1] <= '9' {
			return true
		}
	}
	return false
}

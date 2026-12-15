package findings

import (
	"maps"
	"slices"
	"strings"
)

// sessionCookieNames are names that frameworks give their session cookie.
var sessionCookieNames = []string{"phpsessid", "ci_session", "jsessionid", "asp.net_sessionid", "laravel_session",
	"connect.sid", "sid", ".aspxauth", ".aspnetcore.cookies", ".aspnetcore.identity.application"}

// sessionCookieParts mark a cookie that likely carries a session or credential, such as
// rails' _app_session, wordpress_logged_in_<hash> or access_token.
var sessionCookieParts = []string{"sess", "auth", "token", "logged_in"}

// antiForgeryParts mark a CSRF token, which pages read from script by design, so it lacks
// HttpOnly on purpose.
var antiForgeryParts = []string{"csrf", "xsrf", "antiforgery"}

// infrastructureCookiePrefixes name the stickiness and bot-management cookies of load
// balancers and CDNs. They carry no application session.
var infrastructureCookiePrefixes = []string{"awsalb", "awselb", "__cf_bm", "__cfruid", "_cfuvid", "cf_clearance",
	"incap_ses", "visid_incap", "nlbi_", "bigipserver", "arraffinity"}

// sessionCookie reports whether a cookie name likely belongs to an application session.
// Load-balancer, CDN and CSRF cookies are not session cookies whatever their name contains.
func sessionCookie(name string) bool {
	n := strings.ToLower(name)
	if slices.ContainsFunc(infrastructureCookiePrefixes, func(p string) bool { return strings.HasPrefix(n, p) }) ||
		slices.ContainsFunc(antiForgeryParts, func(p string) bool { return strings.Contains(n, p) }) {
		return false
	}
	return slices.Contains(sessionCookieNames, n) || strings.HasSuffix(n, ".sid") || strings.HasSuffix(n, "_sid") ||
		slices.ContainsFunc(sessionCookieParts, func(p string) bool { return strings.Contains(n, p) })
}

// cookieFlags lists, per cookie, the flags it lacks: Secure when noSecure names it, HttpOnly
// when noHTTPOnly does. Both are sorted, semicolon-joined names.
type cookieFlags struct {
	names []string
	lacks map[string][]string
}

func missingCookieFlags(noSecure, noHTTPOnly string) cookieFlags {
	c := cookieFlags{lacks: map[string][]string{}}
	for _, f := range [...]struct{ flag, joined string }{{"Secure", noSecure}, {"HttpOnly", noHTTPOnly}} {
		for n := range strings.SplitSeq(f.joined, ";") {
			if n != "" {
				c.lacks[n] = append(c.lacks[n], f.flag)
			}
		}
	}
	c.names = slices.Sorted(maps.Keys(c.lacks))
	return c
}

// describe writes each named cookie with the flags it lacks, such as "sid (missing Secure, HttpOnly)".
func (c cookieFlags) describe(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = n + " (missing " + strings.Join(c.lacks[n], ", ") + ")"
	}
	return strings.Join(out, "; ")
}

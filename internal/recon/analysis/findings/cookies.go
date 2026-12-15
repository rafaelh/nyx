package findings

import (
	"maps"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/recon/kinds"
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

// analyticsCookieNames and analyticsCookiePrefixes name analytics cookies, whose random-looking
// IDs track a visitor, not a session.
var (
	analyticsCookieNames    = []string{"_ga", "_gid", "_gat", "_fbp", "_fbc"}
	analyticsCookiePrefixes = []string{"_ga_", "_gat_", "_gcl_", "__utm", "_hj"}
)

// sessionCookie reports whether a cookie likely belongs to an application session: by its name,
// or by a random-looking value set on a login page (loginToken). Load-balancer, CDN, CSRF and
// analytics cookies are not session cookies whatever their name or value.
func sessionCookie(name string, loginToken bool) bool {
	n := strings.ToLower(name)
	hasPrefix := func(p string) bool { return strings.HasPrefix(n, p) }
	if slices.ContainsFunc(infrastructureCookiePrefixes, hasPrefix) ||
		slices.ContainsFunc(analyticsCookiePrefixes, hasPrefix) || slices.Contains(analyticsCookieNames, n) ||
		slices.ContainsFunc(antiForgeryParts, func(p string) bool { return strings.Contains(n, p) }) {
		return false
	}
	return loginToken || slices.Contains(sessionCookieNames, n) || strings.HasSuffix(n, ".sid") || strings.HasSuffix(n, "_sid") ||
		slices.ContainsFunc(sessionCookieParts, func(p string) bool { return strings.Contains(n, p) })
}

// cookieFlags lists, per cookie, the flags it lacks, from web_posture's sorted, semicolon-joined
// cookie names.
type cookieFlags struct {
	names []string
	lacks map[string][]string
}

func missingCookieFlags(a kinds.WebPostureAttrs) cookieFlags {
	c := cookieFlags{lacks: map[string][]string{}}
	for _, f := range [...]struct{ flag, joined string }{
		{"Secure", a.CookiesNoSecure}, {"HttpOnly", a.CookiesNoHTTPOnly}, {"SameSite", a.CookiesNoSameSite},
	} {
		for n := range strings.SplitSeq(f.joined, ";") {
			if n != "" {
				c.lacks[n] = append(c.lacks[n], f.flag)
			}
		}
	}
	c.names = slices.Sorted(maps.Keys(c.lacks))
	return c
}

// lacksAny reports whether the named cookie lacks any of flags.
func (c cookieFlags) lacksAny(name string, flags ...string) bool {
	return slices.ContainsFunc(c.lacks[name], func(f string) bool { return slices.Contains(flags, f) })
}

// split returns the likely session cookies that lack Secure or HttpOnly, and the other cookies
// that lack Secure. loginTokens is web_posture's login_token_cookies.
func (c cookieFlags) split(loginTokens string) (session, other []string) {
	tokens := strings.Split(loginTokens, ";")
	for _, n := range c.names {
		if sessionCookie(n, slices.Contains(tokens, n)) {
			if c.lacksAny(n, "Secure", "HttpOnly") {
				session = append(session, n)
			}
		} else if c.lacksAny(n, "Secure") {
			other = append(other, n)
		}
	}
	return session, other
}

// describe writes each named cookie with the flags it lacks, such as
// "sid (missing Secure, HttpOnly, SameSite)".
func (c cookieFlags) describe(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = n + " (missing " + strings.Join(c.lacks[n], ", ") + ")"
	}
	return strings.Join(out, "; ")
}

package findings

import (
	"fmt"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// webPosture derives one finding per service and condition. IP-literal and SaaS services are
// excluded. HSTS and cookie findings apply only to HTTPS, so an HTTP service that redirects to
// HTTPS does not repeat the cookies its target sets. A likely session cookie that lacks Secure or
// HttpOnly is a medium finding; any other cookie is a low one, and only for a missing Secure.
func (d *calc) webPosture() []Finding {
	var out []Finding
	for _, r := range d.current(kinds.WebPosture) {
		if !d.vis.Shown(kinds.WebPosture, r) {
			continue
		}
		a := kinds.WebPosture.Attrs(r)
		if _, isIP := input.IPLiteral(a.Host); isIP || d.in.Inv.SaaSServed(a.Host) {
			continue
		}
		url := r.Key
		add := func(typ, detail string) {
			out = append(out, newFinding(WebPosture, typ, Severity(WebPosture, typ), url, detail, map[string]any{"url": url},
				kinds.RefTo(kinds.WebPosture, r.Key)))
		}
		https := strings.HasPrefix(url, "https://")
		if a.HSTS != nil && !*a.HSTS { // unset for an HTTP service
			add("missing-hsts", url+" does not send Strict-Transport-Security")
		}
		if https {
			cookies := missingCookieFlags(a.CookiesNoSecure, a.CookiesNoHTTPOnly)
			var session, other []string
			for _, n := range cookies.names {
				if sessionCookie(n) {
					session = append(session, n)
				} else if slices.Contains(cookies.lacks[n], "Secure") {
					other = append(other, n)
				}
			}
			if len(session) > 0 {
				add("insecure-session", "session cookies set without protective flags: "+cookies.describe(session))
			}
			if len(other) > 0 {
				add("insecure-cookie", "cookies set over HTTPS without Secure: "+strings.Join(other, ";"))
			}
		}
		if a.DirectoryListing {
			add("directory-listing", url+" serves a directory listing")
		}
		if v := disclosedVersions(a.VersionDisclosure); v != "" {
			add("version-disclosure", fmt.Sprintf("%s discloses a version: %s", url, v))
		}
	}
	return out
}

// fixedTokens are Server values whose number is part of the product's name and the same on every
// installation, so it discloses no version: an AWS load balancer of either current kind, and the
// Windows HTTP API whatever the Windows release.
var fixedTokens = []string{"awselb/2.0", "microsoft-httpapi/2.0"}

// disclosedVersions drops the fixed tokens from a ";"-joined list of header values.
func disclosedVersions(joined string) string {
	var out []string
	for v := range strings.SplitSeq(joined, ";") {
		if v != "" && !slices.Contains(fixedTokens, strings.ToLower(strings.TrimSpace(v))) {
			out = append(out, v)
		}
	}
	return strings.Join(out, ";")
}

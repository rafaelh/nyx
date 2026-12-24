package findings

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// webPosture derives one finding per service and condition. IP-literal and SaaS services are
// excluded. HSTS and cookie findings apply only to HTTPS, so an HTTP service that redirects to
// HTTPS does not repeat the cookies its target sets. A likely session cookie that lacks Secure or
// HttpOnly is a medium finding, whose detail also says when it lacks SameSite; a missing SameSite
// alone is no finding, as browsers default to Lax. Any other cookie is a low finding, and only
// for a missing Secure.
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
			cookies := missingCookieFlags(a)
			session, other := cookies.split(a.LoginTokenCookies)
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

// debugPages derives one finding per web service of which a response was a framework's debug
// error page. Unlike the other web-posture types it is reported for a service reached by IP
// address. A SaaS-served host is left out, and so is a page whose service is not a listed one,
// which a redirect out of the service asked can give. The detail names each framework with the
// first of its URLs in order; the evidence is every page, so that checking the finding again
// asks for them all.
func (d *calc) debugPages() []Finding {
	type service struct {
		refs  []kinds.Ref
		first map[string]string // framework -> its first URL
	}
	attrs := d.serviceAttrs()
	byService := map[string]*service{}
	for _, r := range d.current(kinds.DebugPage) {
		a := kinds.DebugPage.Attrs(r)
		svc, ok := attrs[a.Service]
		if !ok || a.Framework == "" || d.in.Inv.SaaSServed(svc.Host) {
			continue
		}
		s := byService[a.Service]
		if s == nil {
			s = &service{first: map[string]string{}}
			byService[a.Service] = s
		}
		s.refs = append(s.refs, kinds.RefTo(kinds.DebugPage, r.Key))
		if u, seen := s.first[a.Framework]; !seen || a.URL < u {
			s.first[a.Framework] = a.URL
		}
	}
	var out []Finding
	for url, s := range byService {
		frameworks := slices.Sorted(maps.Keys(s.first))
		pages := make([]string, len(frameworks))
		for i, f := range frameworks {
			// A query can hold a raw space. Escaped, it cannot add a second ": " to the detail, whose
			// first one query's groupValue takes as the start of the frameworks.
			pages[i] = strings.ReplaceAll(s.first[f], " ", "%20")
		}
		detail := fmt.Sprintf("%s serves framework debug error pages (%s): %s", url, strings.Join(pages, ", "), strings.Join(frameworks, ";"))
		out = append(out, newFinding(WebPosture, "debug-page", Severity(WebPosture, "debug-page"), url, detail,
			map[string]any{"url": url}, s.refs...))
	}
	return out
}

// corsCredentials derives one finding per web service whose root page accepted an origin nyx
// sent, with credentials allowed. Like debugPages it covers a service reached by IP address and
// leaves out a SaaS-served host. The response headers stay in the evidence record.
func (d *calc) corsCredentials() []Finding {
	attrs := d.serviceAttrs()
	var out []Finding
	for _, r := range d.current(kinds.CORSCheck) {
		svc, ok := attrs[r.Key]
		if !ok || d.in.Inv.SaaSServed(svc.Host) {
			continue
		}
		var origins []string
		for _, a := range kinds.CORSCheck.Attrs(r).Accepted {
			origins = append(origins, a.Origin)
		}
		if len(origins) == 0 {
			continue
		}
		detail := fmt.Sprintf("%s lets another site read responses with the user's credentials; origins accepted: %s", r.Key, strings.Join(origins, ";"))
		out = append(out, newFinding(WebPosture, "cors-credentials", Severity(WebPosture, "cors-credentials"), r.Key, detail,
			map[string]any{"url": r.Key}, kinds.RefTo(kinds.CORSCheck, r.Key)))
	}
	return out
}

// originDown derives one finding per hostname whose every web service, its redirects aside,
// answered with a CDN's error for an origin the CDN could not reach: Cloudflare's 520 to 526, or
// CloudFront's own error page with 502 or 504. The CDN still answers for the name, but the site
// behind it is down or gone. The target is the name's HTTPS service when that is one of them.
func (d *calc) originDown() []Finding {
	attrs := d.serviceAttrs()
	byHost := map[string][]string{} // host -> the keys of its services
	for key, a := range attrs {
		byHost[a.Host] = append(byHost[a.Host], key)
	}
	var out []Finding
	for host, keys := range byHost {
		if _, isIP := input.IPLiteral(host); isIP {
			continue
		}
		slices.Sort(keys)
		var down, answers []string
		var refs []kinds.Ref
		cdn, broken := "", true
		for _, key := range keys {
			a := attrs[key]
			refs = append(refs, kinds.RefTo(kinds.WebService, key))
			if c := originError(a); c != "" {
				cdn = c
				down = append(down, key)
				answers = append(answers, fmt.Sprintf("%s answered %d", key, a.Status))
				continue
			}
			if !isRedirect(a.Status) {
				broken = false
				break
			}
		}
		if !broken || len(down) == 0 {
			continue
		}
		target := down[0]
		if i := slices.IndexFunc(down, func(k string) bool { return strings.HasPrefix(k, "https://") }); i >= 0 {
			target = down[i]
		}
		out = append(out, newFinding(WebPosture, "origin-down", Severity(WebPosture, "origin-down"), target,
			fmt.Sprintf("%s answers for %s but cannot reach the site behind it: %s", cdn, host, strings.Join(answers, ", ")),
			map[string]any{"url": target}, refs...))
	}
	return out
}

// originError names the CDN whose error for an unreachable origin a service answered with, or
// is "". Cloudflare's 52x codes are its own. CloudFront's 502 and 504 are told from an origin's
// by the title of its error page.
func originError(a kinds.WebServiceAttrs) string {
	switch {
	case a.Status >= 520 && a.Status <= 526 && strings.EqualFold(strings.TrimSpace(a.Server), "cloudflare"):
		return "Cloudflare"
	case (a.Status == 502 || a.Status == 504) && strings.Contains(a.Title, "The request could not be satisfied"):
		return "CloudFront"
	}
	return ""
}

// isRedirect reports whether an HTTP status redirects.
func isRedirect(status int) bool { return status >= 300 && status < 400 && status != 304 }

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

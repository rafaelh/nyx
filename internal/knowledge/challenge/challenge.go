// Package challenge recognises a bot challenge: the page a hosting provider or WAF serves in
// place of the one asked for until a browser proves itself, such as by running a script. Such a
// page says nothing about the page asked for.
package challenge

import (
	"bytes"
	"slices"
	"strings"
)

// Providers whose challenges Detect recognises, as it names them.
const (
	AWSWAF     = "AWS WAF"
	Cloudflare = "Cloudflare"
	SiteGround = "SiteGround"
	Vercel     = "Vercel"
)

// maxSiteGroundBody bounds the body searched for SiteGround's redirect to its challenge: the
// page is a few hundred bytes, so a large page that mentions the path is not one.
const maxSiteGroundBody = 2048

// headers are the response headers by which providers mark a challenge, with the values that do.
var headers = []struct {
	name     string
	values   []string
	provider string
}{
	{"Cf-Mitigated", []string{"challenge"}, Cloudflare},
	{"Sg-Captcha", []string{"challenge"}, SiteGround},
	{"X-Amzn-Waf-Action", []string{"challenge", "captcha"}, AWSWAF},
	{"X-Vercel-Mitigated", []string{"challenge"}, Vercel},
}

// Detect names the provider whose bot challenge a response is, or returns "" when it is not
// one. header is the response's, in any case; body is as much of it as was read.
func Detect(header map[string][]string, body []byte) string {
	for _, m := range headers {
		if slices.Contains(m.values, strings.ToLower(strings.TrimSpace(get(header, m.name)))) {
			return m.provider
		}
	}
	// SiteGround's page refreshes to its challenge, even when a proxy has dropped the header.
	if len(body) <= maxSiteGroundBody && bytes.Contains(bytes.ToLower(body), []byte("/.well-known/sgcaptcha/")) {
		return SiteGround
	}
	return ""
}

// get is the first value of the header name, matched in any case.
func get(header map[string][]string, name string) string {
	for k, vs := range header {
		if strings.EqualFold(k, name) && len(vs) > 0 {
			return vs[0]
		}
	}
	return ""
}

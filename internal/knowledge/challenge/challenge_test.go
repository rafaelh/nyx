package challenge_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/challenge"
)

// sgPage is the page SiteGround served in place of a site's home page.
const sgPage = `<html><head><link rel="icon" href="data:;"><meta http-equiv="refresh" content="0;/.well-known/sgcaptcha/?r=%2F&y=ipr:192.0.2.1:1796449303.826"></meta></head></html>`

func TestDetect(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		header map[string][]string
		body   string
		want   string
	}{
		{"siteground header and page", map[string][]string{"Sg-Captcha": {"challenge"}}, sgPage, challenge.SiteGround},
		{"siteground header in lower case", map[string][]string{"sg-captcha": {"Challenge"}}, "", challenge.SiteGround},
		{"siteground page without the header", nil, sgPage, challenge.SiteGround},
		{"large page naming the challenge path", nil, sgPage + string(make([]byte, 4096)), ""},
		{"cloudflare", map[string][]string{"Cf-Mitigated": {"challenge"}}, "<html></html>", challenge.Cloudflare},
		{"aws waf challenge", map[string][]string{"X-Amzn-Waf-Action": {"challenge"}}, "", challenge.AWSWAF},
		{"aws waf captcha", map[string][]string{"X-Amzn-Waf-Action": {"captcha"}}, "", challenge.AWSWAF},
		{"vercel", map[string][]string{"X-Vercel-Mitigated": {"challenge"}}, "", challenge.Vercel},
		{"other header value", map[string][]string{"Cf-Mitigated": {"block"}}, "", ""},
		{"ordinary page", map[string][]string{"Server": {"nginx"}}, "<html><title>Contact us</title></html>", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := challenge.Detect(tc.header, []byte(tc.body)); got != tc.want {
				t.Errorf("Detect = %q, want %q", got, tc.want)
			}
		})
	}
}

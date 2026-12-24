package query

import (
	"fmt"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/results"
)

// A risk row's group value is what tells it apart from the others of its type: a product and
// version, the cookies or versions at the end of a web-posture detail, a port, a service, a
// provider, a certificate subject or a page title. A type that says it all has none.
func TestGroupValue(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		file, category string
		fields         map[string]string
		want           string
	}{
		{"risk-eol-software.csv", "eol-software", map[string]string{"target": "https://a.com", "product": "nginx", "version": "1.18.0"}, "nginx@1.18.0"},
		{"risk-eol-software.csv", "eol-software", map[string]string{"target": "https://a.com", "product": "nginx"}, "nginx"},
		{"risk-web-posture.csv", "web-posture", map[string]string{"url": "https://a.com", "type": "insecure-cookie",
			"detail": "cookies set over HTTPS without Secure: JSESSIONID;lang"}, "JSESSIONID;lang"},
		{"risk-web-posture.csv", "web-posture", map[string]string{"url": "https://a.com:8443", "type": "version-disclosure",
			"detail": "https://a.com:8443 discloses a version: nginx/1.18.0"}, "nginx/1.18.0"},
		{"risk-web-posture.csv", "web-posture", map[string]string{"url": "https://a.com", "type": "missing-hsts",
			"detail": "https://a.com does not send Strict-Transport-Security"}, ""},
		{"risk-web-posture.csv", "web-posture", map[string]string{"url": "https://a.com", "type": "debug-page",
			"detail": "https://a.com serves framework debug error pages (https://a.com/x, https://a.com/y?z=1): Django;Werkzeug"}, "Django;Werkzeug"},
		{"risk-web-posture.csv", "web-posture", map[string]string{"url": "https://a.com", "type": "cors-credentials",
			"detail": "https://a.com lets another site read responses with the user's credentials; origins accepted: https://origin-check.example;null"},
			"https://origin-check.example;null"},
		{"risk-ports.csv", "ports", map[string]string{"ip": "192.0.2.1", "port": "3389"}, "port 3389"},
		{"risk-takeover.csv", "takeover", map[string]string{"target": "a.com", "service": "Heroku"}, "Heroku"},
		{"risk-origin-exposure.csv", "origin-exposure", map[string]string{"hostname": "a.com", "provider": "Cloudflare", "address": "192.0.2.1"}, "Cloudflare"},
		{"risk-certificates.csv", "certificates", map[string]string{"url": "https://a.com", "tls_subject": "*.a.com"}, "*.a.com"},
		{"risk-same-page.csv", "same-page", map[string]string{"hostname": "a.com", "title": "Sign in"}, "Sign in"},
		{"risk-email.csv", "email", map[string]string{"root": "a.com", "type": "dmarc-missing", "detail": "a.com: no DMARC"}, ""},
	} {
		header := schemaFile(t, c.file).Names()
		cells := make([]string, len(header))
		for i, h := range header {
			cells[i] = c.fields[h]
		}
		sec := results.NewCSV(c.file, append(header, "current", "first_seen", "last_seen"), append(cells, "true", "", ""))
		if got := groupValue(c.category, sec, sec.Rows[0]); got != c.want {
			t.Errorf("%s %v: group value = %q, want %q", c.file, c.fields, got, c.want)
		}
	}
}

// Findings group by severity, category, type, value and confirmation. A group counts its distinct
// assets, so the http and https services of one host are one asset, and a port finding counts its
// address and a bucket finding its URL. Groups sort by severity, then category, type and value, confirmed before unconfirmed.
func TestGroupFindings(t *testing.T) {
	t.Parallel()
	web := func(url, host, value string) Finding {
		return Finding{Severity: "low", Category: "web-posture", Type: "version-disclosure", URL: &url, Hostname: &host, group: value}
	}
	port := func(addr, host string, unconfirmed bool) Finding {
		f := Finding{Severity: "medium", Category: "ports", Type: "risky-port", Address: &addr, Port: new(3389),
			Unconfirmed: unconfirmed, group: "port 3389"}
		if host != "" {
			f.Hostname = &host
		}
		return f
	}
	fs := []Finding{
		web("http://a.com", "a.com", "nginx/1.18.0"),
		func() Finding { f := web("https://a.com", "a.com", "nginx/1.18.0"); f.Notes = []Note{{}}; return f }(),
		web("https://b.com", "b.com", "nginx/1.18.0"),
		web("https://c.com", "c.com", "Apache/2.4.1"),
		port("192.0.2.2", "", true),
		port("192.0.2.1", "a.com", false),
		port("192.0.2.3", "b.com", false),
		{Severity: "high", Category: "email", Type: "spf-all-plus", Hostname: new("a.com")},
		{Severity: "low", Category: "storage", Type: "listable", Hostname: new("s3.amazonaws.com"), URL: new("https://s3.amazonaws.com/a")},
		{Severity: "low", Category: "storage", Type: "listable", Hostname: new("s3.amazonaws.com"), URL: new("https://s3.amazonaws.com/b")},
	}
	var got []string
	for _, g := range GroupFindings(fs) {
		got = append(got, fmt.Sprintf("%s %s %s %q unconfirmed=%v %d noted=%d %v", g.Severity, g.Category, g.Type, g.Value, g.Unconfirmed, g.Findings, g.Noted, g.Assets))
	}
	want := []string{
		`high email spf-all-plus "" unconfirmed=false 1 noted=0 [a.com]`,
		`medium ports risky-port "port 3389" unconfirmed=false 2 noted=0 [192.0.2.1 192.0.2.3]`,
		`medium ports risky-port "port 3389" unconfirmed=true 1 noted=0 [192.0.2.2]`,
		`low storage listable "" unconfirmed=false 2 noted=0 [https://s3.amazonaws.com/a https://s3.amazonaws.com/b]`,
		`low web-posture version-disclosure "Apache/2.4.1" unconfirmed=false 1 noted=0 [c.com]`,
		`low web-posture version-disclosure "nginx/1.18.0" unconfirmed=false 3 noted=1 [a.com b.com]`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("groups\n %q\nwant\n %q", got, want)
	}
}

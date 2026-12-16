package dnsname_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
)

// A non-production word is a whole word of a label left of the registrable domain.
func TestNonProduction(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"qa.example.com":            "qa",
		"UAT.Example.com.":          "uat",
		"dev2-api.example.com":      "dev",
		"api.staging.example.co.uk": "staging",
		"portal_test.example.com":   "test",
		"beta.app.example.com":      "beta",
		"pentest01.example.com":     "pentest",
		"www.example.com":           "",
		"developer.example.com":     "",
		"contest.example.com":       "",
		"latest-news.example.com":   "",
		"example-dev.com":           "",
		"test.com":                  "",
		"example.com":               "",
		"api.example.com":           "",
		"2001:db8::1":               "",
	} {
		if got := dnsname.NonProduction(name); got != want {
			t.Errorf("NonProduction(%q) = %q, want %q", name, got, want)
		}
	}
}

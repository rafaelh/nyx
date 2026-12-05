package dnsname_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
)

func TestIsHostname(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"example.com", true},
		{"Mail.Example.COM", true},
		{"a-b.c1.example.org", true},
		{"localhost", false},
		{"", false},
		{"a..com", false},
		{"-a.com", false},
		{"a-.com", false},
		{"*.example.com", false},
		{"exa mple.com", false},
		{"example.com.", false},
		{strings.Repeat("abcdefghi.", 26) + "com", false},
		{strings.Repeat("abcdefghi.", 25) + "com", true},
	} {
		if got := dnsname.IsHostname(tc.in); got != tc.want {
			t.Errorf("IsHostname(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

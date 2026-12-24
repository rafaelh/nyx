package web

import (
	"slices"
	"testing"
)

// A host is a reference only where nothing that continues a host name follows it.
func TestFirebaseHosts_Boundaries(t *testing.T) {
	t.Parallel()
	for body, want := range map[string][]string{
		"https://acme.firebaseio.com.":     nil,
		"https://acme.firebaseio.com-":     nil,
		"https://acme.firebaseio.com:443/": {"acme.firebaseio.com"},
		"https://acme.firebaseio.com?a=1":  {"acme.firebaseio.com"},
		`https:\/\/acme.firebaseio.com\"`:  {"acme.firebaseio.com"},
		"http://acme.firebaseio.com":       nil,
	} {
		if got, _ := firebaseHosts([]byte(body)); !slices.Equal(got, want) {
			t.Errorf("hosts in %s = %v, want %v", body, got, want)
		}
	}
}

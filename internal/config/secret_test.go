package config_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/config"
)

// A key that overlaps the start of a longer key must not leave any of the longer key showing:
// the longer key is masked first, whatever order the values are given in.
func TestRedactorOverlappingKeys(t *testing.T) {
	t.Parallel()
	for _, vals := range [][]string{{"abc", "bcdef"}, {"bcdef", "abc"}} {
		r := config.NewRedactor(vals...)
		if got := r.Redact("abcdef"); got != "a****" {
			t.Errorf("NewRedactor(%q).Redact: got %q, want %q", vals, got, "a****")
		}
		if got := r.Redact("abc bcdef"); got != "**** ****" {
			t.Errorf("NewRedactor(%q).Redact: got %q, want %q", vals, got, "**** ****")
		}
	}
}

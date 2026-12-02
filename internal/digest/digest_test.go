package digest_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/digest"
)

// Keys in existing engagements hold these digests, so they must not change.
func TestShort(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		data string
		n    int
		want string
	}{
		{"", 4, "e3b0c442"},
		{"abc", 4, "ba7816bf"},
		{"abc", 6, "ba7816bf8f01"},
	} {
		if got := digest.Short([]byte(c.data), c.n); got != c.want {
			t.Errorf("Short(%q, %d) = %s, want %s", c.data, c.n, got, c.want)
		}
	}
}

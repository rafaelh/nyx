package notes_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// Each kind has the word the viewer shows it with, and notes.md writes it with.
func TestKind_String(t *testing.T) {
	t.Parallel()
	for k, want := range map[notes.Kind]string{
		notes.Hostname:   "hostname",
		notes.IP:         "IP",
		notes.IPPort:     "IP:port",
		notes.URL:        "URL",
		notes.Finding:    "finding",
		notes.Technology: "technology",
		notes.ASN:        "ASN",
		notes.Netblock:   "netblock",
	} {
		if got := k.String(); got != want {
			t.Errorf("Kind(%d).String() = %q, want %q", int(k), got, want)
		}
	}
}

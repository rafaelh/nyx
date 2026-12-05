package orgpivot

import (
	"slices"
	"testing"
)

// A root is written as the inputs write domains, in lower-case punycode, and text that is no
// domain gives none.
func TestRootObsKeepsOnlyDomains(t *testing.T) {
	t.Parallel()
	obs := rootObs([]string{
		"*.Bücher.de", "www.xn--bcher-kva.de", "WWW.Example.COM.", "198.51.100.7", "Acme Root CA",
		"example.com,inc", "under_score.example.net", "co.uk", "localhost", "",
	})
	var got []string
	for _, o := range obs {
		got = append(got, o.Key)
	}
	if want := []string{"xn--bcher-kva.de", "example.com"}; !slices.Equal(got, want) {
		t.Errorf("roots = %v, want %v", got, want)
	}
}

package threatfeed

import (
	"net/http"
	"testing"
)

func get(t *testing.T, url string) int {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// A held path with no answer set answers 404 once released, rather than panicking on status 0.
func TestHoldUnsetPathAnswersNotFound(t *testing.T) {
	t.Parallel()
	f := NewServer(t)
	f.Hold(t, "/unset")()
	if got := get(t, f.URL+"/unset"); got != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", got, http.StatusNotFound)
	}
}

// A held path keeps the answer set before the hold.
func TestHoldKeepsSetAnswer(t *testing.T) {
	t.Parallel()
	f := NewServer(t)
	f.Set("/set", OK([]byte("body")))
	f.Hold(t, "/set")()
	if got := get(t, f.URL+"/set"); got != http.StatusOK {
		t.Fatalf("status = %d, want %d", got, http.StatusOK)
	}
}

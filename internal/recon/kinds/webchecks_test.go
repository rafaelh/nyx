package kinds_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// A debug page is recorded under the service its own URL belongs to, with the URL normalised.
func TestDebugPageObs(t *testing.T) {
	t.Parallel()
	obs, ok := kinds.DebugPageObs("HTTPS://App.Example.com:443/missing?x=1#top", 404, "Django")
	if !ok {
		t.Fatal("ok = false for a web URL")
	}
	const wantKey = "https://app.example.com|Django|https://app.example.com/missing?x=1"
	if obs.Kind != "debug_page" || obs.Key != wantKey {
		t.Errorf("observation = %s %q, want debug_page %q", obs.Kind, obs.Key, wantKey)
	}
	want := map[string]any{
		"service": "https://app.example.com", "host": "app.example.com", "framework": "Django",
		"url": "https://app.example.com/missing?x=1", "status": float64(404),
	}
	for name, v := range want {
		if obs.Attrs[name] != v {
			t.Errorf("attribute %s = %v, want %v", name, obs.Attrs[name], v)
		}
	}
	if len(obs.Attrs) != len(want) {
		t.Errorf("attributes = %v, want only %v", obs.Attrs, want)
	}
}

func TestDebugPageObs_NotAWebURL(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"", "ftp://app.example.com/", "https:///missing", "https://app.example.com:0/"} {
		if obs, ok := kinds.DebugPageObs(raw, 500, "Rails"); ok {
			t.Errorf("DebugPageObs(%q) = %+v, want none", raw, obs)
		}
	}
}

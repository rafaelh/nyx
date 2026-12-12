package egress_test

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
)

// A configured key is masked wherever it appears in a recorded URL, not only in a parameter whose
// name marks it as a secret.
func TestRequestLogRedactsConfiguredKeysAnywhereInTheURL(t *testing.T) {
	t.Parallel()
	const key = "k3y-v4lue-9q2w"
	clk := &refClock{}
	srv := newSeenServer(t, false, nil)
	eg := refTarget(t, clk, egress.Options{Keys: map[string]config.Secret{"shodan": key}, Redactor: config.NewRedactor(key)}, srv.port)
	base := "http://www.example.com:" + strconv.Itoa(srv.port)
	ctx, rec := egress.WithRelayRecorder(context.Background())

	get(t, ctx, eg, egress.URL(base+"/p/"+key+"?q="+key))
	got := recorded(t, "a URL holding a configured key", rec, 1)[0]
	if strings.Contains(got.URL, key) {
		t.Errorf("recorded URL %q holds the configured key", got.URL)
	}
	if want := base + "/p/****?q=****"; got.URL != want {
		t.Errorf("recorded URL %q, want %q", got.URL, want)
	}
}

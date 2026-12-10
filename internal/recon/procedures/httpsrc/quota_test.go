package httpsrc_test

import (
	"errors"
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/procedures/httpsrc"
)

func TestHackerTargetLines_QuotaIsErrQuota(t *testing.T) {
	t.Parallel()
	lines, err := httpsrc.HackerTargetLines([]byte("API count exceeded - Increase Quota"))
	if lines != nil || !errors.Is(err, egress.ErrQuota) || err.Error() != "HackerTarget API count exceeded: "+egress.ErrQuota.Error() {
		t.Errorf("lines = %q, err = %v", lines, err)
	}
	lines, err = httpsrc.HackerTargetLines([]byte("a.example.com\nb.example.com\n"))
	if err != nil || len(lines) != 2 {
		t.Errorf("lines = %q, err = %v", lines, err)
	}
}

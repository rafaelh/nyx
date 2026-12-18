package egress_test

import (
	"context"
	"errors"
	"math"
	"net/http"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
)

func TestRetryAfter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, c := range []struct {
		header string
		want   time.Duration
		ok     bool
	}{
		{"", 0, false},
		{"soon", 0, false},
		{"-5", 0, false},
		{" 120 ", 120 * time.Second, true},
		// Too large to multiply by a second without overflowing to a short or negative wait.
		{"10000000000", math.MaxInt32 * time.Second, true},
		{now.Add(time.Hour).Format(http.TimeFormat), time.Hour, true},
		{now.Add(-time.Hour).Format(http.TimeFormat), 0, true},
		{now.Add(time.Hour).Format(time.RFC850), 0, false}, // only the IMF-fixdate form
	} {
		if d, ok := egress.RetryAfter(c.header, now); d != c.want || ok != c.ok {
			t.Errorf("RetryAfter(%q) = %v, %v; want %v, %v", c.header, d, ok, c.want, c.ok)
		}
	}
}

func TestSleep(t *testing.T) {
	t.Parallel()
	if err := egress.Sleep(context.Background(), time.Millisecond); err != nil {
		t.Errorf("Sleep with a live context = %v; want nil", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, d := range []time.Duration{0, time.Hour} {
		if err := egress.Sleep(ctx, d); !errors.Is(err, context.Canceled) {
			t.Errorf("Sleep(%v) after cancellation = %v; want %v", d, err, context.Canceled)
		}
	}
}

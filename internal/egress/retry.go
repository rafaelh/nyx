package egress

import (
	"context"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// RetryAfter reads a Retry-After value in whole seconds or as an HTTP date, measuring a date
// from now. ok is false when the header is absent or unreadable. A date in the past is a zero
// wait. Callers apply their own caps and floors.
func RetryAfter(header string, now time.Time) (time.Duration, bool) {
	v := strings.TrimSpace(header)
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		// Capped before the multiplication, which would overflow to a short or negative wait.
		return time.Duration(min(n, math.MaxInt32)) * time.Second, true
	}
	if t, err := time.Parse(http.TimeFormat, v); err == nil { // IMF-fixdate, always in GMT
		return max(t.Sub(now), 0), true
	}
	return 0, false
}

// Sleep waits for d or the context, whichever ends first, and returns the context's error if
// it ended first. A non-positive d returns at once.
func Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

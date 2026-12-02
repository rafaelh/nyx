package egress_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
)

// bannerRead connects to a service that runs send and gives the banner read and how long the
// connect took.
func bannerRead(t *testing.T, wait, gap time.Duration, send func(net.Conn)) (string, time.Duration) {
	t.Helper()
	port := serveTCP(t, send)
	eg := egress.New(egress.Options{ConnectTimeout: time.Second, BannerWait: wait, BannerGap: gap, RatePerHost: 1000})
	eg.SetPolicy(tcpPolicy(port))
	start := time.Now()
	res, err := eg.Clients(true, nil).TCP.Connect(context.Background(), addr("127.0.0.1"), port)
	took := time.Since(start)
	o, ok := res.(egress.Open)
	if err != nil || !ok {
		t.Fatalf("connect: %#v %v", res, err)
	}
	return string(o.Banner), took
}

// segments writes each part in its own write, pausing between them, then waits for the client to
// hang up.
func segments(pause time.Duration, parts ...string) func(net.Conn) {
	return func(c net.Conn) {
		for i, p := range parts {
			if i > 0 {
				time.Sleep(pause)
			}
			if _, err := c.Write([]byte(p)); err != nil {
				return
			}
		}
		_, _ = c.Read(make([]byte, 1))
	}
}

// A banner sent in several segments is read whole when each follows the last within the gap, and
// the read ends a gap after the last, long before BannerWait.
func TestTCPBannerInSeveralSegments(t *testing.T) {
	t.Parallel()
	got, took := bannerRead(t, 5*time.Second, 300*time.Millisecond,
		segments(50*time.Millisecond, "220-mx.example.com\r\n", "220-relay.exam", "ple.com\r\n", "220 ESMTP\r\n"))
	if want := "220-mx.example.com\r\n220-relay.example.com\r\n220 ESMTP\r\n"; got != want {
		t.Errorf("banner = %q, want %q", got, want)
	}
	if took > 2*time.Second {
		t.Errorf("the read took %v: it waited for BannerWait instead of a gap after the last bytes", took)
	}
}

// Bytes that come later than the gap after the last are not read.
func TestTCPBannerEndsAfterTheGap(t *testing.T) {
	t.Parallel()
	got, _ := bannerRead(t, 5*time.Second, 100*time.Millisecond, segments(600*time.Millisecond, "SSH-2.0-first\r\n", "late\r\n"))
	if got != "SSH-2.0-first\r\n" {
		t.Errorf("banner = %q, want only the first segment", got)
	}
}

// A service that closes the connection ends the read at once.
func TestTCPBannerEndsWhenTheServiceCloses(t *testing.T) {
	t.Parallel()
	got, took := bannerRead(t, 5*time.Second, 3*time.Second, func(c net.Conn) { _, _ = c.Write([]byte("bye\r\n")) })
	if got != "bye\r\n" || took > 2*time.Second {
		t.Errorf("banner = %q after %v, want bye at once", got, took)
	}
}

// The read takes at most MaxBanner bytes, across segments.
func TestTCPBannerStopsAtMaxBanner(t *testing.T) {
	t.Parallel()
	first, second := strings.Repeat("a", 700), strings.Repeat("b", 700)
	got, _ := bannerRead(t, 5*time.Second, 300*time.Millisecond, segments(20*time.Millisecond, first, second))
	if want := (first + second)[:egress.MaxBanner]; got != want {
		t.Errorf("banner is %d bytes, want the first %d", len(got), egress.MaxBanner)
	}
}

// A service that never stops sending is read for BannerWait and no longer.
func TestTCPBannerBoundedByBannerWait(t *testing.T) {
	t.Parallel()
	got, took := bannerRead(t, 300*time.Millisecond, 200*time.Millisecond, func(c net.Conn) {
		for {
			if _, err := c.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	if got == "" || took > 2*time.Second {
		t.Errorf("banner = %q after %v, want some bytes within BannerWait", got, took)
	}
}

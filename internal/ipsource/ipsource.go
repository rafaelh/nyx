// Package ipsource shares Cymru, RDAP, HackerTarget, RIPEstat geolocation and InternetDB
// request/parsing rules between recon and nyx ip. It has no engagement state; callers provide paced egress clients. Sources are third
// parties, never the queried address.
//
// A spent allowance matches egress.ErrQuota, which lets recon abort a procedure and IP lookups
// stop later calls to the affected host.
package ipsource

import "github.com/rafaelh/nyx/internal/egress"

// RateLimitedError names the host returning 429 and matches egress.ErrQuota, allowing
// per-registry rather than global suppression.
type RateLimitedError struct {
	Host string
}

func (e *RateLimitedError) Error() string { return "HTTP 429" }

// Unwrap makes errors.Is(err, egress.ErrQuota) hold.
func (e *RateLimitedError) Unwrap() error { return egress.ErrQuota }

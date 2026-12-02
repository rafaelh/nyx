// Package digest makes the short hashes nyx puts in job keys and records, so that a key changes
// when the list, rule or answer it was made from does.
package digest

import (
	"crypto/sha256"
	"encoding/hex"
)

// Short is the first n bytes of data's SHA-256, as 2n hex digits. A stored key holds it, so the
// same data must always give the same digest.
func Short(data []byte, n int) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:n])
}

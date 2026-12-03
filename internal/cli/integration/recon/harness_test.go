package recon_test

import (
	"github.com/rafaelh/nyx/internal/cli/clitest"
)

func inputs(h *clitest.Harness, name, kind string) []string {
	return clitest.QueryStrings(h.T, h.OpenDB(name), "SELECT value FROM inputs WHERE kind=?", kind)
}

func meta(h *clitest.Harness, name, key string) (string, bool) {
	v := clitest.QueryStrings(h.T, h.OpenDB(name), "SELECT value FROM meta WHERE key=?", key)
	if len(v) == 0 {
		return "", false
	}
	return v[0], true
}

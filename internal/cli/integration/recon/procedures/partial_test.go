package procedures_test

import (
	"fmt"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// partialFailed verifies a retryable partial error naming a procedure and failed-job count.
func partialFailed(h *clitest.Harness, code int, procedure string, n int) clitest.Failure {
	h.T.Helper()
	f := h.Partial(code, true)
	if want := fmt.Sprintf("%d jobs failed: %s %d", n, procedure, n); f.Message != want || !f.Transient {
		h.T.Errorf("error = %+v, want %q, transient", f, want)
	}
	return f
}

package config

import (
	"slices"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// requestIDHeaderDenied lists, in lower case, the headers http.request_id_header may not name:
// those nyx sets on every target request, the Origin header its CORS check sets, and those that
// frame the message, route it or carry credentials, which a request ID must not replace. A
// Proxy- header is refused as well.
var requestIDHeaderDenied = []string{
	"user-agent", "accept", "accept-language", "origin",
	"host", "connection", "content-length", "transfer-encoding", "te", "upgrade", "cookie", "authorization",
}

// requestIDHeaderProblem says why s is not usable as the request-ID header, or returns "" when it
// is. textKind has already checked that s is printable ASCII without surrounding spaces.
func requestIDHeaderProblem(s string) string {
	if !httpguts.ValidHeaderFieldName(s) {
		return "must be a valid HTTP header field name"
	}
	lower := strings.ToLower(s)
	if slices.Contains(requestIDHeaderDenied, lower) || strings.HasPrefix(lower, "proxy-") {
		return "names a header that nyx sets, or that controls the connection or carries credentials, so it can't carry the request ID"
	}
	return ""
}

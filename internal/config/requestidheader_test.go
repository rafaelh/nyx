package config_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
)

// requestIDHeaderFile is a config file that sets http.request_id_header to v.
func requestIDHeaderFile(t *testing.T, v string) string {
	t.Helper()
	return writeFile(t, "http:\n  request_id_header: '"+strings.ReplaceAll(v, "'", "''")+"'\n")
}

// requestIDHeaderProblem is the problem config.Load reports for http.request_id_header with the
// value v, if any.
func requestIDHeaderProblem(err error, v string) (clierr.Problem, bool) {
	var probs clierr.Problems
	if !errors.As(err, &probs) {
		return clierr.Problem{}, false
	}
	i := slices.IndexFunc(probs, func(p clierr.Problem) bool { return p.Name == "http.request_id_header" && p.Value == v })
	if i < 0 {
		return clierr.Problem{}, false
	}
	return probs[i], true
}

// http.request_id_header is empty by default, which sends no header. It comes from the file, with
// surrounding spaces trimmed, or from --request-id-header, which overrides the file.
func TestRequestIDHeaderSetting(t *testing.T) {
	t.Parallel()
	if s, err := load(t, nil, ""); err != nil || s.HTTP.RequestIDHeader != "" {
		t.Fatalf("default: %v %q", err, s.HTTP.RequestIDHeader)
	}
	cfg := requestIDHeaderFile(t, " X-Request-ID ")
	if s, err := load(t, nil, cfg); err != nil || s.HTTP.RequestIDHeader != "X-Request-ID" {
		t.Errorf("file: %v %q, want X-Request-ID", err, s.HTTP.RequestIDHeader)
	}
	fs := pflag.NewFlagSet("t", pflag.ContinueOnError)
	config.RegisterFlags(fs)
	if fs.Lookup("request-id-header") == nil {
		t.Fatal("there is no --request-id-header flag")
	}
	if err := fs.Parse([]string{"--request-id-header", "X-Run-Request"}); err != nil {
		t.Fatal(err)
	}
	if s, err := config.Load(fs, cfg, nil); err != nil || s.HTTP.RequestIDHeader != "X-Run-Request" {
		t.Errorf("flag over the file: %v %q, want X-Run-Request", err, s.HTTP.RequestIDHeader)
	}
}

// Any valid HTTP field name that is not one nyx sets on target requests nor one of the headers
// the setting may never name is accepted as given.
func TestRequestIDHeaderAcceptsFieldNames(t *testing.T) {
	t.Parallel()
	for _, v := range []string{
		"X-Request-ID", "x-request-id", "X-Correlation-Id", "Request-Id", "nyx_run", "X1",
		"X-A!#$%&'*+-.^_`|~9", "X-Proxy-Id", "Hostname", "Teapot", "Cookie2", "X-Accept",
	} {
		s, err := load(t, nil, requestIDHeaderFile(t, v))
		if err != nil || s.HTTP.RequestIDHeader != v {
			t.Errorf("%q: %v %q, want it accepted", v, err, s.HTTP.RequestIDHeader)
		}
	}
}

// A name that is not a valid HTTP field name, or that matches, ignoring case, a header nyx sets on
// target requests, Host, Connection, Content-Length, Transfer-Encoding, TE, Upgrade, Cookie,
// Authorization, Origin (which the CORS check sends) or any Proxy- header, is refused as an
// invalid value of the setting.
func TestRequestIDHeaderRefusals(t *testing.T) {
	t.Parallel()
	invalid := []string{
		"X Request", "X-Request:", "X-Request;id", "(x)", "a/b", "x@y", `x"y`, "{x}", "x=y", "[x]", "x?", "x,y",
		"X-Réq",
	}
	denied := []string{
		"User-Agent", "user-agent", "USER-AGENT",
		"Accept", "aCCEPT",
		"Accept-Language", "accept-LANGUAGE",
		"Host", "hOsT",
		"Connection", "connection",
		"Content-Length", "CONTENT-length",
		"Transfer-Encoding", "transfer-encoding",
		"TE", "te", "Te",
		"Upgrade", "UPGRADE",
		"Cookie", "cOOKIE",
		"Authorization", "AUTHORIZATION",
		"Origin", "origin", "ORIGIN",
		"Proxy-Authorization", "proxy-foo", "PROXY-CONNECTION", "Proxy-X",
	}
	for _, v := range slices.Concat(invalid, denied) {
		_, err := load(t, nil, requestIDHeaderFile(t, v))
		p, ok := requestIDHeaderProblem(err, v)
		if !ok {
			t.Errorf("%q: err = %v, want a problem with http.request_id_header and this value", v, err)
			continue
		}
		if prefix := fmt.Sprintf("http.request_id_header: invalid value %q: ", v); !strings.HasPrefix(p.Message, prefix) {
			t.Errorf("%q: message %q, want it to start %q", v, p.Message, prefix)
		}
	}
}

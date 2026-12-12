package egress_test

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
)

// maskedNames are the query parameter names whose values a recorded URL masks, ignoring case.
var maskedNames = []string{
	"key", "apikey", "api_key", "api-key", "token", "access_token", "refresh_token", "id_token",
	"auth", "authorization", "password", "passwd", "pwd", "secret", "client_secret", "sig",
	"signature", "session", "sessionid", "session_id", "sid", "jsessionid", "phpsessid",
	"x-amz-signature", "x-amz-credential", "x-amz-security-token", "x-goog-signature",
	"x-goog-credential",
}

// mixedCase is s with every other letter upper case.
func mixedCase(s string) string {
	b := []byte(s)
	for i := 0; i < len(b); i += 2 {
		b[i] = strings.ToUpper(string(b[i]))[0]
	}
	return string(b)
}

// The value of each listed parameter is masked, whatever the case of its name, and the
// parameters around it keep their values and order.
func TestMaskURLMasksListedParameters(t *testing.T) {
	t.Parallel()
	for _, name := range maskedNames {
		for _, n := range []string{name, strings.ToUpper(name), mixedCase(name)} {
			raw := "https://h.example/p?a=1&" + n + "=s3cr3t&z=2"
			want := "https://h.example/p?a=1&" + n + "=****&z=2"
			if got := egress.MaskURL(raw); got != want {
				t.Errorf("MaskURL(%q) = %q, want %q", raw, got, want)
			}
		}
	}
}

// Parameters not on the list, the path and the parameters' order and encoding are kept as they
// were sent; a listed parameter given twice is masked both times.
func TestMaskURLKeepsEverythingElse(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ raw, want string }{
		{"https://h.example/p", "https://h.example/p"},
		{"https://h.example/p?keyword=abc&tokens=1&monkey=x&x=y", "https://h.example/p?keyword=abc&tokens=1&monkey=x&x=y"},
		{"https://h.example/token=abc/x?q=1", "https://h.example/token=abc/x?q=1"},
		{"https://h.example/p?q=a%20b&token=x&q=c", "https://h.example/p?q=a%20b&token=****&q=c"},
		{"https://h.example/p?token=a&x=1&Token=b", "https://h.example/p?token=****&x=1&Token=****"},
		{"http://198.51.100.1:8080/?sig=abc", "http://198.51.100.1:8080/?sig=****"},
	} {
		if got := egress.MaskURL(c.raw); got != c.want {
			t.Errorf("MaskURL(%q) = %q, want %q", c.raw, got, c.want)
		}
	}
}

// A password in a URL's user information is masked; a user name is kept.
func TestMaskURLMasksUserinfoPassword(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ raw, want string }{
		{"https://user:pa55@h.example/p", "https://user:****@h.example/p"},
		{"https://user:pa55@h.example/p?token=t&x=1", "https://user:****@h.example/p?token=****&x=1"},
		{"https://user@h.example/p", "https://user@h.example/p"},
	} {
		if got := egress.MaskURL(c.raw); got != c.want {
			t.Errorf("MaskURL(%q) = %q, want %q", c.raw, got, c.want)
		}
	}
}

// A crawled target URL with a token in its query is sent as it is, and recorded with the token's
// value masked and the other parameters unchanged and in order.
func TestRequestLogMasksTargetURL(t *testing.T) {
	t.Parallel()
	clk := &refClock{}
	srv := newSeenServer(t, false, nil)
	eg := refTarget(t, clk, egress.Options{}, srv.port)
	base := "http://www.example.com:" + strconv.Itoa(srv.port)
	ctx, rec := egress.WithRelayRecorder(context.Background())

	for _, q := range []string{"?token=abc&x=1", "?x=1&Session_ID=s5&y=2"} {
		get(t, ctx, eg, egress.URL(base+"/search"+q))
	}
	sent := srv.requests()
	if len(sent) != 2 || sent[0].uri != "/search?token=abc&x=1" || sent[1].uri != "/search?x=1&Session_ID=s5&y=2" {
		t.Fatalf("the target received %+v; want the URLs unmasked", sent)
	}
	got := recorded(t, "two crawled URLs", rec, 2)
	for i, want := range []string{base + "/search?token=****&x=1", base + "/search?x=1&Session_ID=****&y=2"} {
		if got[i].URL != want {
			t.Errorf("recorded URL %q, want %q", got[i].URL, want)
		}
	}
}

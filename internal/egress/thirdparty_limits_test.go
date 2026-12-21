package egress

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A request's MaxBody is honoured above the 10 MiB default, and 0 keeps the default.
func TestThirdPartyMaxBodyIsHonoured(t *testing.T) {
	t.Parallel()
	const host = "downloads.example.test"
	body := bytes.Repeat([]byte("n"), 11<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	e := New(Options{RatePerSource: 1000, SourceBaseURLs: map[string]string{host: srv.URL}})
	t.Cleanup(e.Close)
	c := e.Clients(false, []string{host}).ThirdParty

	resp, err := c.Do(context.Background(), ThirdPartyRequest{Method: http.MethodGet, URL: "https://" + host + "/big", MaxBody: 12 << 20})
	if err != nil {
		t.Fatalf("an 11 MiB body with MaxBody 12 MiB: %v", err)
	}
	if len(resp.Body) != len(body) || resp.Truncated {
		t.Errorf("an 11 MiB body with MaxBody 12 MiB came back as %d bytes, truncated %v; want all %d bytes, not truncated",
			len(resp.Body), resp.Truncated, len(body))
	}

	resp, err = c.Do(context.Background(), ThirdPartyRequest{Method: http.MethodGet, URL: "https://" + host + "/big"})
	if err != nil {
		t.Fatalf("an 11 MiB body with no MaxBody: %v", err)
	}
	if len(resp.Body) != 10<<20 || !resp.Truncated {
		t.Errorf("an 11 MiB body with no MaxBody came back as %d bytes, truncated %v; want 10 MiB, truncated",
			len(resp.Body), resp.Truncated)
	}
}

// bodyLimit keeps 10 MiB for 0, honours a larger limit and caps it at 256 MiB.
func TestBodyLimit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		max, want int64
	}{
		{"0 keeps the default", 0, 10 << 20},
		{"20 MiB is honoured", 20 << 20, 20 << 20},
		{"1 TiB is capped", 1 << 40, 256 << 20},
	} {
		if got := bodyLimit(tc.max); got != tc.want {
			t.Errorf("%s: bodyLimit(%d) = %d, want %d", tc.name, tc.max, got, tc.want)
		}
	}
}

// requestTimeout honours a timeout above 120 s up to 10 minutes, and gives the default for 0.
func TestRequestTimeout(t *testing.T) {
	t.Parallel()
	const def = 30 * time.Second
	for _, tc := range []struct {
		name        string
		asked, want time.Duration
	}{
		{"5 minutes is honoured", 5 * time.Minute, 5 * time.Minute},
		{"20 minutes is capped", 20 * time.Minute, 10 * time.Minute},
		{"0 gives the default", 0, def},
	} {
		if got := requestTimeout(tc.asked, def); got != tc.want {
			t.Errorf("%s: requestTimeout(%v, %v) = %v, want %v", tc.name, tc.asked, def, got, tc.want)
		}
	}
}

// A body read at the size its response declared is whole, and one longer than the limit is cut
// and marked truncated, as readCapped does.
func TestReadSized(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		body          string
		limit, size   int64
		want          string
		wantTruncated bool
	}{
		{"the declared size", "abcdef", 10, 6, "abcdef", false},
		{"longer than declared", "abcdef", 10, 2, "abcdef", false},
		{"shorter than declared", "abc", 10, 6, "abc", false},
		{"empty", "", 10, 0, "", false},
		{"longer than the limit", "abcdef", 4, 4, "abcd", true},
	} {
		got, truncated, err := readSized(strings.NewReader(tc.body), tc.limit, tc.size)
		if err != nil || string(got) != tc.want || truncated != tc.wantTruncated {
			t.Errorf("%s: readSized = %q, %v, %v; want %q, %v, nil", tc.name, got, truncated, err, tc.want, tc.wantTruncated)
		}
	}
}

// A body whose response declares its length is read whole under MaxBody, and cut at MaxBody
// when it is longer.
func TestThirdPartyMaxBodyWithContentLength(t *testing.T) {
	t.Parallel()
	const host = "downloads.example.test"
	body := bytes.Repeat([]byte("n"), 11<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	e := New(Options{RatePerSource: 1000, SourceBaseURLs: map[string]string{host: srv.URL}})
	t.Cleanup(e.Close)
	c := e.Clients(false, []string{host}).ThirdParty

	for _, tc := range []struct {
		max           int64
		wantLen       int
		wantTruncated bool
	}{
		{int64(len(body)), len(body), false},
		{12 << 20, len(body), false},
		{1 << 20, 1 << 20, true},
	} {
		resp, err := c.Do(context.Background(), ThirdPartyRequest{Method: http.MethodGet, URL: "https://" + host + "/big", MaxBody: tc.max})
		if err != nil {
			t.Fatalf("MaxBody %d: %v", tc.max, err)
		}
		if len(resp.Body) != tc.wantLen || resp.Truncated != tc.wantTruncated || !bytes.Equal(resp.Body, body[:tc.wantLen]) {
			t.Errorf("MaxBody %d: came back as %d bytes, truncated %v; want %d bytes, truncated %v",
				tc.max, len(resp.Body), resp.Truncated, tc.wantLen, tc.wantTruncated)
		}
	}
}

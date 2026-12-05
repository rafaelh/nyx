package technology_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/technology"
)

// TestReady pins that the embedded fingerprints load: a Wappalyzer update that broke loading
// would otherwise empty every technologies column silently.
func TestReady(t *testing.T) {
	t.Parallel()
	if err := technology.Ready(); err != nil {
		t.Fatal(err)
	}
}

func TestDetect(t *testing.T) {
	t.Parallel()
	got := technology.Detect(map[string][]string{"Server": {"nginx/1.25.3"}}, nil)
	if !slices.Contains(got, "Nginx:1.25.3") {
		t.Errorf("Detect(Server: nginx/1.25.3) = %v, want Nginx:1.25.3", got)
	}
	body := []byte(`<html><head><meta name="generator" content="WordPress 6.4.2"></head></html>`)
	got = technology.Detect(map[string][]string{"Content-Type": {"text/html"}}, body)
	if !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "WordPress") }) {
		t.Errorf("Detect(WordPress generator) = %v, want WordPress", got)
	}
	if !slices.IsSorted(got) {
		t.Errorf("Detect = %v, want sorted", got)
	}
}

func TestMerge(t *testing.T) {
	t.Parallel()
	got := technology.Merge([]string{"Nginx", "PHP:8.1"}, []string{"Nginx:1.25.3", "PHP:7.4", ""}, nil)
	want := []string{"Nginx:1.25.3", "PHP:8.1"}
	if !slices.Equal(got, want) {
		t.Errorf("Merge = %v, want %v", got, want)
	}
}

func TestParse(t *testing.T) {
	t.Parallel()
	if got := technology.Parse(";Nginx;;PHP:8.1"); !slices.Equal(got, []string{"Nginx", "PHP:8.1"}) {
		t.Errorf("Parse = %v", got)
	}
	if got := technology.Parse(""); got != nil {
		t.Errorf("Parse(\"\") = %v, want nil", got)
	}
}

func TestDescribe(t *testing.T) {
	t.Parallel()
	info := technology.Describe("Nginx", "1.25.3")
	if !slices.Contains(info.Categories, "Web servers") {
		t.Errorf("Nginx categories = %v, want Web servers", info.Categories)
	}
	if info.CPE != "cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*" {
		t.Errorf("Nginx CPE = %q", info.CPE)
	}
	if got := technology.Describe("Nginx", "").CPE; got != "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*" {
		t.Errorf("Nginx CPE without a version = %q", got)
	}
	if got := technology.Describe("Nginx", "1.2:3").CPE; got != "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*" {
		t.Errorf("Nginx CPE with a version needing escapes = %q", got)
	}
	if got := technology.Describe("No such technology", ""); got.CPE != "" || got.Categories != nil {
		t.Errorf("unknown technology = %+v, want nothing", got)
	}
}

func TestHeaderOf(t *testing.T) {
	t.Parallel()
	h := technology.HeaderOf("HTTP/1.1 200 OK\r\nserver: Apache/2.4.41 (Ubuntu)\r\nX-Powered-By: PHP/7.4.3\r\nbad line\r\nset-cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nServer: ignored")
	if got := h["Server"]; !slices.Equal(got, []string{"Apache/2.4.41 (Ubuntu)"}) {
		t.Errorf("Server = %v", got)
	}
	if got := h["Set-Cookie"]; !slices.Equal(got, []string{"a=1", "b=2"}) {
		t.Errorf("Set-Cookie = %v", got)
	}
	if got := h["X-Powered-By"]; !slices.Equal(got, []string{"PHP/7.4.3"}) {
		t.Errorf("X-Powered-By = %v", got)
	}
	if h := technology.HeaderOf("SSH-2.0-OpenSSH_8.9"); h != nil {
		t.Errorf("SSH banner header = %v, want nil", h)
	}
	if h := technology.HeaderOf(""); h != nil {
		t.Errorf("empty banner header = %v, want nil", h)
	}
}

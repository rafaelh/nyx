package cli

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/query"
)

// A finding is one line: what it is, what it concerns, whether it is unconfirmed, its detail with
// line breaks put on one line, and its file.
func TestFindingText(t *testing.T) {
	t.Parallel()
	addr, url, port := "198.51.100.7", "https://a.com/x", 23
	for _, c := range []struct {
		name string
		f    query.Finding
		want string
	}{
		{"a hostname alone", query.Finding{Severity: "high", Category: "email", Type: "spf-all-plus", Hostnames: []string{"a.com"}, File: "risk-email.csv"},
			"high email spf-all-plus on a.com [risk-email.csv]"},
		{"an unconfirmed address and port", query.Finding{Severity: "low", Category: "ports", Type: "risky-port", Address: &addr, Port: &port,
			Unconfirmed: true, Detail: "banner:\ntelnetd  v1", File: "risk-ports.csv"},
			"low ports risky-port on 198.51.100.7 port 23 (unconfirmed: only a third party reports it): banner: telnetd v1 [risk-ports.csv]"},
		{"a URL and its host", query.Finding{Severity: "low", Category: "web-posture", Type: "missing-hsts", Hostnames: []string{"a.com"}, URL: &url,
			File: "risk-web-posture.csv"}, "low web-posture missing-hsts on a.com, https://a.com/x [risk-web-posture.csv]"},
		{"nothing named and no type", query.Finding{Severity: "low", Category: "storage", File: "risk-storage.csv"}, "low storage [risk-storage.csv]"},
	} {
		if got := findingText(c.f); got != c.want {
			t.Errorf("%s: findingText = %q, want %q", c.name, got, c.want)
		}
	}
}

// A verdict sums up in one line: whether HTTP is allowed and how many of the addresses may be
// port-checked.
func TestVerdictSummary(t *testing.T) {
	t.Parallel()
	v := query.Verdict{HTTP: query.Decision{Allowed: true}, Ports: []query.PortDecision{
		{Address: "192.0.2.1", Allowed: true}, {Address: "192.0.2.2"}}}
	if got, want := verdictSummary(v), "http allowed, port checks allowed on 1 of 2 addresses"; got != want {
		t.Errorf("verdictSummary = %q, want %q", got, want)
	}
	if got, want := verdictSummary(query.Verdict{}), "http refused, port checks allowed on 0 of 0 addresses"; got != want {
		t.Errorf("verdictSummary of nothing = %q, want %q", got, want)
	}
}

// The text of a view says an address is known only from DNS history, and says never contacted only
// when the label does.
func TestWriteHistoryText(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	for _, c := range []struct {
		name  string
		label query.Label
		want  []string // substrings, in order; none when empty
		never bool
	}{
		{"a hostname", query.Label{Type: "hostname"}, nil, false},
		{"a current address", query.Label{DNSHistoryOnly: &no, NeverContacted: &no}, nil, false},
		{"history with contact", query.Label{DNSHistoryOnly: &yes, NeverContacted: &no}, []string{"known only from DNS history"}, false},
		{"history without contact", query.Label{DNSHistoryOnly: &yes, NeverContacted: &yes}, []string{"known only from DNS history", "never contacted"}, true},
	} {
		d := &textDoc{}
		writeHistoryText(d, "  ", c.label)
		out := d.String()
		if len(c.want) == 0 && out != "" {
			t.Errorf("%s: wrote %q, want nothing", c.name, out)
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: %q lacks %q", c.name, out, w)
			}
		}
		if got := strings.Contains(out, "never contacted"); got != c.never {
			t.Errorf("%s: says never contacted = %v, want %v", c.name, got, c.never)
		}
	}
}

// The asset asked about is the same asset however it is written, so the assets a view names leave
// out its canonical form as well as the form it was given in.
func TestSameAsset(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		given, name string
		want        bool
	}{
		{"WWW.Example.com.", "www.example.com", true},
		{"::ffff:192.0.2.1", "192.0.2.1", true},
		{"HTTPS://Example.com:443", "https://example.com/", true},
		{"www.example.com", "example.com", false},
		{"192.0.2.1", "192.0.2.2", false},
		{"www.example.com", "https://www.example.com/", false},
	} {
		it, err := query.ParseAsset(c.given)
		if err != nil {
			t.Fatalf("ParseAsset(%q): %v", c.given, err)
		}
		if got := sameAsset(c.name, it); got != c.want {
			t.Errorf("sameAsset(%q, %q) = %v, want %v", c.name, c.given, got, c.want)
		}
	}
}

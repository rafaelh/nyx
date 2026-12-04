package results

import (
	"slices"
	"testing"
)

// A current risk row names every host and address in its host and address columns (each item of
// a list), and the host of each URL, whatever their case; a row no longer current names nothing,
// and a file that is not a risk file gives no findings.
func TestFindingsOf_NameHostsAddressesAndURLHosts(t *testing.T) {
	t.Parallel()
	takeover := csvSection(t, "risk-takeover.csv", defaultHeader(t, "risk-takeover.csv"),
		fields{"severity": "low", "target": "A.example.com", "type": "dangling-alias", "cname": "x.example.net",
			"detail": "a.example.com is an alias of x.example.net", "current": "true"},
		fields{"severity": "high", "target": "old.example.com", "type": "dangling-alias", "current": "false"},
	)
	ports := csvSection(t, "risk-ports.csv", defaultHeader(t, "risk-ports.csv"),
		fields{"severity": "high", "ip": "192.0.2.7", "port": "23", "hostnames": "a.example.com;b.example.com", "current": "true"},
	)
	posture := csvSection(t, "risk-web-posture.csv", defaultHeader(t, "risk-web-posture.csv"),
		fields{"severity": "medium", "url": "https://b.example.com:8443/x", "type": "missing-hsts", "detail": "no HSTS", "current": "true"},
	)
	email := csvSection(t, "risk-email.csv", defaultHeader(t, "risk-email.csv"),
		fields{"severity": "medium", "root": "example.com", "type": "dmarc-missing", "detail": "no DMARC record", "current": "true"},
	)
	resolutions := csvSection(t, "resolutions.csv", defaultHeader(t, "resolutions.csv"),
		fields{"name": "c.example.com", "type": "A", "value": "192.0.2.9", "current": "true"},
	)
	fs := FindingsOf([]Tab{
		{Name: "Hosts", Sections: []Section{resolutions}},
		{Name: "Findings", Sections: []Section{takeover, ports, posture, email}},
	})

	tk := Finding{Severity: "low", What: "takeover dangling-alias", Detail: "a.example.com is an alias of x.example.net"}
	pt := Finding{Severity: "high", What: "ports", Detail: "ip: 192.0.2.7, port: 23, hostnames: a.example.com;b.example.com"}
	wp := Finding{Severity: "medium", What: "web-posture missing-hsts", Detail: "no HSTS"}
	em := Finding{Severity: "medium", What: "email dmarc-missing", Detail: "no DMARC record"}
	for host, want := range map[string][]Finding{
		"a.example.com":   {tk, pt},
		"A.EXAMPLE.COM":   {tk, pt},
		"b.example.com":   {pt, wp},
		"192.0.2.7":       {pt},
		"example.com":     {em},
		"old.example.com": nil,
		"x.example.net":   nil, // cname is not a host column
		"c.example.com":   nil,
		"192.0.2.9":       nil,
	} {
		if got := fs.Of(host); !slices.Equal(got, want) {
			t.Errorf("Of(%q) = %+v, want %+v", host, got, want)
		}
	}
}

func TestWorst_IsTheHighestSeverity(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		sevs []string
		want string
	}{
		{nil, ""},
		{[]string{"low"}, "low"},
		{[]string{"low", "high", "medium"}, "high"},
		{[]string{"info", "medium"}, "medium"},
		{[]string{"info"}, "info"},
	} {
		var fs []Finding
		for _, s := range c.sevs {
			fs = append(fs, Finding{Severity: s})
		}
		if got := Worst(fs); got != c.want {
			t.Errorf("Worst(%v) = %q, want %q", c.sevs, got, c.want)
		}
	}
}

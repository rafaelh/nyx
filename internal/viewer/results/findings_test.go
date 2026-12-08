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

	tk := Finding{Severity: "low", Category: "takeover", What: "takeover dangling-alias", Detail: "a.example.com is an alias of x.example.net",
		Value: finding("takeover A.example.com")}
	pt := Finding{Severity: "high", Category: "ports", What: "ports", Detail: "ip: 192.0.2.7, port: 23, hostnames: a.example.com;b.example.com",
		Value: finding("ports 192.0.2.7:23")}
	wp := Finding{Severity: "medium", Category: "web-posture", What: "web-posture missing-hsts", Detail: "no HSTS",
		Value: finding("web-posture https://b.example.com:8443")}
	em := Finding{Severity: "medium", Category: "email", What: "email dmarc-missing", Detail: "no DMARC record",
		Value: finding("email example.com")}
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

// An end-of-life finding on a web service names the host of its target URL, as the other web
// findings do; one on a banner names the hostnames of its address. A storage finding's bucket
// name is not a host.
func TestFindingsOf_EOLTargetsAndBucketNames(t *testing.T) {
	t.Parallel()
	eol := csvSection(t, "risk-eol-software.csv", defaultHeader(t, "risk-eol-software.csv"),
		fields{"severity": "medium", "target": "https://web.example.com:8443", "type": "eol", "product": "nginx",
			"version": "1.18.0", "seen": "web", "confirmed": "yes", "current": "true"},
		fields{"severity": "medium", "target": "192.0.2.7:22", "hostnames": "ssh.example.com", "type": "eol",
			"product": "OpenSSH", "version": "7.4", "seen": "banner", "confirmed": "yes", "current": "true"},
	)
	storage := csvSection(t, "risk-storage.csv", defaultHeader(t, "risk-storage.csv"),
		fields{"severity": "high", "provider": "s3", "name": "assets.example.com",
			"url": "https://assets.example.com.s3.amazonaws.com/", "exists": "yes", "public": "yes", "current": "true"},
	)
	fs := FindingsOf([]Tab{{Name: "Findings", Sections: []Section{eol, storage}}})
	for host, want := range map[string][]string{
		"web.example.com":                     {"eol-software"},
		"ssh.example.com":                     {"eol-software"},
		"https://web.example.com:8443":        nil,
		"assets.example.com":                  nil,
		"assets.example.com.s3.amazonaws.com": {"storage"},
	} {
		var got []string
		for _, f := range fs.Of(host) {
			got = append(got, f.Category)
		}
		if !slices.Equal(got, want) {
			t.Errorf("Of(%q) are of %q, want %q", host, got, want)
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
		{[]string{"low", "High"}, "High"}, // a person-added risk file may capitalise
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

// A row's findings are those its file's links match: by one column, by address and port, and by a
// URL less its path, whatever their case; a finding no longer current, or of a category the link
// does not name, is about no row.
func TestFindings_AboutMatchesTheLinks(t *testing.T) {
	t.Parallel()
	risk := func(file string, rows ...fields) Section {
		return csvSection(t, file, defaultHeader(t, file), rows...)
	}
	fs := FindingsOf([]Tab{{Name: "Findings", Sections: []Section{
		risk("risk-email.csv",
			fields{"severity": "medium", "root": "Example.com", "type": "dmarc-missing", "detail": "no DMARC record", "current": "true"},
			fields{"severity": "high", "root": "example.com", "type": "spf-missing", "current": "false"}),
		risk("risk-ports.csv",
			fields{"severity": "high", "ip": "192.0.2.7", "port": "23", "current": "true"}),
		risk("risk-eol-software.csv",
			fields{"severity": "high", "target": "192.0.2.7:22", "type": "eol", "product": "OpenSSH", "current": "true"},
			fields{"severity": "medium", "target": "https://a.example.com:443", "type": "eol", "product": "PHP", "current": "true"}),
		risk("risk-web-posture.csv",
			fields{"severity": "low", "url": "https://a.example.com:443", "type": "missing-hsts", "detail": "no HSTS", "current": "true"}),
		risk("risk-sensitive-paths.csv",
			fields{"severity": "high", "url": "https://a.example.com:443/.git/config", "path": "/.git/config", "current": "true"}),
		risk("risk-abusive-network.csv",
			fields{"severity": "medium", "ip": "192.0.2.7", "type": "drop-network", "current": "true"}),
	}}})
	whats := func(file string, row fields) []string {
		sec := csvSection(t, file, defaultHeader(t, file), row)
		var out []string
		for _, f := range fs.About(sec, sec.Rows[0]) {
			out = append(out, f.Severity+" "+f.What)
		}
		return out
	}
	for _, c := range []struct {
		file string
		row  fields
		want []string
	}{
		{"email-posture.csv", fields{"root": "example.com"}, []string{"medium email dmarc-missing"}},
		{"email-posture.csv", fields{"root": "example.org"}, nil},
		{"open-ports.csv", fields{"ip": "192.0.2.7", "port": "23"}, []string{"high ports"}},
		{"open-ports.csv", fields{"ip": "192.0.2.7", "port": "22"}, []string{"high eol-software eol"}},
		{"web-services.csv", fields{"url": "https://A.example.com:443", "host": "a.example.com"}, []string{
			"low web-posture missing-hsts", "medium eol-software eol", "high sensitive-paths",
		}},
		{"ips.csv", fields{"ip": "192.0.2.7"}, []string{"medium abusive-network drop-network"}},
		{"resolutions.csv", fields{"name": "example.com"}, nil}, // its file links none
	} {
		if got := whats(c.file, c.row); !slices.Equal(got, c.want) {
			t.Errorf("About(%s %v) = %q, want %q", c.file, c.row, got, c.want)
		}
	}
}

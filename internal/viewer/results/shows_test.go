package results

import (
	"fmt"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// holds reports whether vs holds w, compared as sameValue does.
func holds(vs []notes.Value, w notes.Value) bool {
	return slices.ContainsFunc(vs, func(g notes.Value) bool { return sameValue(g, w) })
}

// checkHolds checks that got holds each of want.
func checkHolds(t *testing.T, what string, got []notes.Value, want ...notes.Value) {
	t.Helper()
	for _, w := range want {
		if !holds(got, w) {
			t.Errorf("%s shows %s, which lacks %s", what, labels(got), labels([]notes.Value{w}))
		}
	}
}

// checkLacks checks that got holds none of bad.
func checkLacks(t *testing.T, what string, got []notes.Value, bad ...notes.Value) {
	t.Helper()
	for _, b := range bad {
		if holds(got, b) {
			t.Errorf("%s shows %s, which it shouldn't: %s", what, labels([]notes.Value{b}), labels(got))
		}
	}
}

// fileSection is the prepared section of file with rows, each current unless it says
// otherwise.
func fileSection(t *testing.T, file string, rows ...fields) Section {
	t.Helper()
	for _, r := range rows {
		if _, ok := r["current"]; !ok {
			r["current"] = "true"
		}
	}
	return Prepare(csvSection(t, file, defaultHeader(t, file), rows...))
}

// A row whose URL names a host shows the notes on that host, as a hostname or an IP, and a row
// whose IP:port names an IP shows the notes on that IP, where the row has no column of its own
// that names them: the URL rows of the risk files, an end-of-support target and a technology's
// URL.
func TestRowShows_TheHostsOfItsURLsAndTheIPsOfItsPorts(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		file string
		row  fields
		want []notes.Value
	}{
		{"risk-web-posture.csv", fields{"severity": "low", "url": "https://www.example.com/login", "type": "missing-hsts"},
			[]notes.Value{webURL("https://www.example.com/login"), hostname("www.example.com")}},
		{"risk-web-posture.csv", fields{"severity": "low", "url": "https://192.0.2.10:8443/", "type": "missing-hsts"},
			[]notes.Value{webURL("https://192.0.2.10:8443/"), ip("192.0.2.10")}},
		{"risk-web-posture.csv", fields{"severity": "low", "url": "https://[2001:db8::1]/", "type": "missing-hsts"},
			[]notes.Value{ip("2001:db8::1")}},
		{"risk-certificates.csv", fields{"severity": "high", "url": "https://cert.example.com", "type": "expired"},
			[]notes.Value{hostname("cert.example.com")}},
		{"risk-sensitive-paths.csv", fields{"severity": "high", "url": "https://paths.example.com:8443/.git/config", "path": "/.git/config"},
			[]notes.Value{hostname("paths.example.com")}},
		{"risk-storage.csv", fields{"severity": "high", "provider": "aws", "name": "acme-backup", "url": "https://acme-backup.s3.amazonaws.com/"},
			[]notes.Value{hostname("acme-backup.s3.amazonaws.com")}},
		{"risk-eol-software.csv", fields{"severity": "medium", "target": "192.0.2.10:22", "type": "eol", "product": "OpenSSH"},
			[]notes.Value{ipPort("192.0.2.10:22"), ip("192.0.2.10")}},
		{"risk-eol-software.csv", fields{"severity": "medium", "target": "https://eol.example.com", "type": "eol", "product": "nginx"},
			[]notes.Value{hostname("eol.example.com")}},
		// A row that has lost its host keeps its URL.
		{"technologies.csv", fields{"technology": "nginx", "version": "1.18.0", "url": "https://app.example.com", "current": "false"},
			[]notes.Value{hostname("app.example.com")}},
	} {
		sec := fileSection(t, c.file, c.row)
		what := fmt.Sprintf("the %s row %v", c.file, c.row)
		checkHolds(t, what, RowShows(sec, sec.Rows[0], Technologies{}, nil), c.want...)
	}
}

// A row shows what it offers: every row, TXT line and group heading of a fixture with every
// schema file shows each value it offers.
func TestRowShows_WhatItOffers(t *testing.T) {
	t.Parallel()
	r, ts := readOffersFixture(t)
	for _, tab := range r.Tabs {
		for _, sec := range tab.Sections {
			for ri, row := range sec.Rows {
				what := fmt.Sprintf("row %d of %s", ri, sec.File)
				checkHolds(t, what, RowShows(sec, row, ts, nil), RowOffers(sec, row, ts)...)
			}
			for gi := range sec.Groups {
				what := fmt.Sprintf("the %s heading %q", sec.File, sec.Groups[gi].Value.Text)
				checkHolds(t, what, GroupShows(sec, gi), GroupOffers(sec, gi)...)
			}
		}
	}
}

// An IP:port's note never shows on a URL row, and a URL's note never on a row for another path
// of the same service: a URL implies only its host.
func TestRowShows_NoIPPortOnAURLAndNoOtherPath(t *testing.T) {
	t.Parallel()
	urls := fileSection(t, "urls.csv", fields{"url": "https://192.0.2.10:8443/a", "host": "192.0.2.10", "status": "200"})
	got := RowShows(urls, urls.Rows[0], Technologies{}, nil)
	what := "the urls.csv row https://192.0.2.10:8443/a"
	checkHolds(t, what, got, webURL("https://192.0.2.10:8443/a"), ip("192.0.2.10"))
	checkLacks(t, what, got, ipPort("192.0.2.10:8443"), webURL("https://192.0.2.10:8443/"), webURL("https://192.0.2.10:8443/b"))

	posture := fileSection(t, "risk-web-posture.csv", fields{"severity": "low", "url": "https://www.example.com/login", "type": "missing-hsts"})
	got = RowShows(posture, posture.Rows[0], Technologies{}, nil)
	what = "the risk-web-posture.csv row https://www.example.com/login"
	checkHolds(t, what, got, webURL("https://www.example.com/login"))
	for _, v := range got {
		if v.Kind == notes.URL && !sameValue(v, webURL("https://www.example.com/login")) {
			t.Errorf("%s shows %s, another URL than its own", what, labels([]notes.Value{v}))
		}
		if v.Kind == notes.IPPort {
			t.Errorf("%s shows %s, an IP:port", what, labels([]notes.Value{v}))
		}
	}
}

// A row shows the value of each finding its details list, which implies nothing, and a listed
// finding with no asset adds nothing.
func TestRowShows_TheFindingsItsDetailsList(t *testing.T) {
	t.Parallel()
	r, ts := readOffersFixture(t)
	sec := section(t, r, "open-ports.csv")
	row := rowWhere(t, sec, "port", "443")
	listed := []Finding{
		{Severity: "high", Category: "ports", What: "ports", Value: finding("ports 192.0.2.10:3389")},
		{Severity: "low", Category: "takeover", What: "takeover dangling-alias"},
	}
	got := RowShows(sec, row, ts, listed)
	what := "the open-ports.csv row 192.0.2.10:443 with a listed ports finding"
	checkHolds(t, what, got, finding("ports 192.0.2.10:3389"), ipPort("192.0.2.10:443"), ip("192.0.2.10"))
	checkLacks(t, what, got, ipPort("192.0.2.10:3389"))
	for _, v := range got {
		if _, ok := v.Key(); !ok {
			t.Errorf("%s shows %s, which has no key", what, labels([]notes.Value{v}))
		}
	}
	if without := RowShows(sec, row, ts, nil); holds(without, finding("ports 192.0.2.10:3389")) {
		t.Errorf("the row shows %s with no findings listed, want it only from its details", labels(without))
	}
}

// A group heading shows what it offers, and the heading of a change, severity or type shows
// nothing.
func TestGroupShows(t *testing.T) {
	t.Parallel()
	r, _ := readOffersFixture(t)
	for _, c := range []struct {
		file, value string
		want        []notes.Value
	}{
		{"technologies.csv", "nginx", []notes.Value{tech("nginx")}},
		{"web-services.csv", "192.0.2.10", []notes.Value{ip("192.0.2.10")}},
		{"open-ports.csv", "2001:db8::1", []notes.Value{ip("2001:db8::1")}},
		{"resolutions.csv", "www.example.com", []notes.Value{hostname("www.example.com")}},
		{"changes.csv", "new", nil},
		{"risk-takeover.csv", "high", nil},
		{"scope.csv", "root", nil},
	} {
		sec := section(t, r, c.file)
		what := fmt.Sprintf("the %s heading %q", c.file, c.value)
		got := GroupShows(sec, groupWhere(t, sec, c.value))
		checkSet(t, what, got, c.want, nil)
	}
}

// A TXT line shows its hostname.
func TestRowShows_ATXTLine(t *testing.T) {
	t.Parallel()
	sec := NewTXT("subdomains.txt", "www.example.com")
	checkSet(t, "the subdomains.txt line", RowShows(sec, sec.Rows[0], Technologies{}, nil), []notes.Value{hostname("www.example.com")}, nil)
}

// checkSet checks that got holds each of want and nothing else but, optionally, maybe: each once,
// each a value with a key, in any order.
func checkSet(t *testing.T, what string, got, want, maybe []notes.Value) {
	t.Helper()
	for i, g := range got {
		if _, ok := g.Key(); !ok {
			t.Errorf("%s gives %s, which has no key as a value of its kind", what, labels(got[i:i+1]))
		}
		if slices.ContainsFunc(got[:i], func(o notes.Value) bool { return sameValue(o, g) }) {
			t.Errorf("%s gives %s twice: %s", what, labels(got[i:i+1]), labels(got))
		}
	}
	for _, w := range want {
		if !holds(got, w) {
			t.Errorf("%s gives %s, which lacks %s", what, labels(got), labels([]notes.Value{w}))
		}
	}
	allowed := slices.Concat(want, maybe)
	for _, g := range got {
		if !holds(allowed, g) {
			t.Errorf("%s gives %s, which it shouldn't: want %s", what, labels([]notes.Value{g}), labels(want))
		}
	}
}

package ipsource_test

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/ipsource"
)

func TestParseGeolocation(t *testing.T) {
	t.Parallel()
	loc := func(c, city string, pct float64) string {
		return fmt.Sprintf(`{"country":%q,"city":%q,"resources":["x"],"covered_percentage":%v}`, c, city, pct)
	}
	wrap := func(locs ...string) string {
		return `{"status":"ok","data":{"located_resources":[{"locations":[` + strings.Join(locs, ",") + `]}]}}`
	}
	cases := []struct {
		name string
		body string
		want ipsource.Location
	}{
		{"the largest cover wins", wrap(loc("AU", "Sydney", 30), loc("US", "Austin", 70)), ipsource.Location{Country: "US", City: "Austin"}},
		{"the largest cover wins whatever the order", wrap(loc("US", "Austin", 70), loc("AU", "Sydney", 30)), ipsource.Location{Country: "US", City: "Austin"}},
		{"a tie keeps the first", wrap(loc("AU", "Sydney", 50), loc("US", "Austin", 50)), ipsource.Location{Country: "AU", City: "Sydney"}},
		{"unknown country", wrap(loc("?", "", 100)), ipsource.Location{}},
		{"empty country", wrap(loc("", "Nowhere", 100)), ipsource.Location{City: "Nowhere"}},
		{"empty city", wrap(loc("NZ", " ", 100)), ipsource.Location{Country: "NZ"}},
		{"no locations", wrap(), ipsource.Location{}},
		{"no resources", `{"data":{"located_resources":[]}}`, ipsource.Location{}},
		{"no data", `{}`, ipsource.Location{}},
		{"empty body", ``, ipsource.Location{}},
	}
	for _, tc := range cases {
		got, err := ipsource.ParseGeolocation([]byte(tc.body))
		if err != nil || got != tc.want {
			t.Errorf("%s: %+v, %v; want %+v", tc.name, got, err, tc.want)
		}
	}
	for _, bad := range []string{`not json`, `{"data":`, `[1,2]`} {
		if _, err := ipsource.ParseGeolocation([]byte(bad)); err == nil {
			t.Errorf("ParseGeolocation(%q) gave no error", bad)
		}
	}
}

func TestParseInternetDB(t *testing.T) {
	t.Parallel()
	got, err := ipsource.ParseInternetDB([]byte(`{"cpes":["b","a","a"],"hostnames":null,"ip":"1.2.3.4","ports":[443,80,443],"tags":[],"vulns":["CVE-2","CVE-10","CVE-1"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Ports, []int{80, 443}) || !slices.Equal(got.CPEs, []string{"a", "b"}) || !slices.Equal(got.Vulns, []string{"CVE-1", "CVE-10", "CVE-2"}) {
		t.Errorf("parsed = %+v", got)
	}
	if got.Hostnames == nil || got.Tags == nil || len(got.Hostnames)+len(got.Tags) != 0 {
		t.Errorf("empty lists are %#v and %#v, want [] not null", got.Hostnames, got.Tags)
	}
	empty, err := ipsource.ParseInternetDB([]byte(`{}`))
	if err != nil || empty.Ports == nil || empty.Vulns == nil {
		t.Errorf("{} = %+v, %v; want empty lists", empty, err)
	}
	for _, bad := range []string{`nope`, `{"ports":[`, `{"ports":"80"}`, `[]`} {
		if _, err := ipsource.ParseInternetDB([]byte(bad)); err == nil {
			t.Errorf("ParseInternetDB(%q) gave no error", bad)
		}
	}
}

func TestSourceURLs(t *testing.T) {
	t.Parallel()
	a := netip.MustParseAddr("2001:db8::1")
	if got, want := ipsource.GeolocationURL(a), "https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource=2001%3Adb8%3A%3A1&sourceapp=nyx"; got != want {
		t.Errorf("GeolocationURL = %s, want %s", got, want)
	}
	if got, want := ipsource.InternetDBURL(a), "https://internetdb.shodan.io/2001:db8::1"; got != want {
		t.Errorf("InternetDBURL = %s, want %s", got, want)
	}
}

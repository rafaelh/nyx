package cve

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/clierr"
)

const jqueryUI = "cpe:2.3:a:jqueryui:jquery_ui:1.12.1:*:*:*:*:*:*:*"

// page is a search answer listing ids, out of total.
func page(total int, ids ...string) answer {
	var vulns []string
	for _, id := range ids {
		vulns = append(vulns, `{"cve":{"id":"`+id+`"}}`)
	}
	return answer{status: 200, body: fmt.Sprintf(`{"resultsPerPage":%d,"startIndex":0,"totalResults":%d,"vulnerabilities":[%s]}`,
		len(ids), total, strings.Join(vulns, ","))}
}

// searchOf is the query of a search request, failing the test unless it is one.
func searchOf(t *testing.T, rawURL string) url.Values {
	t.Helper()
	base, query, ok := strings.Cut(rawURL, "?")
	if !ok || base != "https://services.nvd.nist.gov/rest/json/cves/2.0" {
		t.Fatalf("request URL %q, want a CVE search", rawURL)
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// A search names the CPE, leaves out rejected CVEs and returns the IDs sorted, using the key when
// one is set.
func TestAffecting_Found(t *testing.T) {
	t.Parallel()
	for _, keyed := range []bool{false, true} {
		c, f := newTestClient(keyed, page(3, "CVE-2021-41184", "CVE-2021-41182", "CVE-2022-31160"))
		got, err := c.Affecting(withTimeout(t, time.Minute), jqueryUI)
		if err != nil {
			t.Fatalf("keyed=%v: %v", keyed, err)
		}
		if want := []string{"CVE-2021-41182", "CVE-2021-41184", "CVE-2022-31160"}; !slices.Equal(got, want) {
			t.Errorf("keyed=%v: IDs %v, want %v", keyed, got, want)
		}
		q := searchOf(t, f.reqs[0].URL)
		if q.Get("cpeName") != jqueryUI || !q.Has("noRejected") || q.Get("startIndex") != "0" {
			t.Errorf("query %v", q)
		}
		if keyed != (f.reqs[0].KeySource == "nvd") {
			t.Errorf("keyed=%v: key source %q", keyed, f.reqs[0].KeySource)
		}
	}
}

// No CVE is an empty list, not a failure.
func TestAffecting_None(t *testing.T) {
	t.Parallel()
	c, _ := newTestClient(false, none)
	got, err := c.Affecting(withTimeout(t, time.Minute), jqueryUI)
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("Affecting = %v, %v, want an empty list", got, err)
	}
}

// A list longer than a page takes a request for each page, starting where the last ended.
func TestAffecting_Pages(t *testing.T) {
	t.Parallel()
	c, f := newTestClient(true, page(3, "CVE-2020-0002", "CVE-2020-0001"), page(3, "CVE-2020-0003"))
	got, err := c.Affecting(withTimeout(t, time.Minute), jqueryUI)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003"}; !slices.Equal(got, want) {
		t.Errorf("IDs %v, want %v", got, want)
	}
	if f.calls() != 2 || searchOf(t, f.reqs[1].URL).Get("startIndex") != "2" {
		t.Errorf("requests %+v, want a second page from index 2", f.reqs)
	}
}

// A search is retried as a lookup is, and an answer that does not decode fails it.
func TestAffecting_Failures(t *testing.T) {
	t.Parallel()
	c, f := newTestClient(false, unavailable, page(1, "CVE-2021-41182"))
	if got, err := c.Affecting(withTimeout(t, time.Minute), jqueryUI); err != nil || !slices.Equal(got, []string{"CVE-2021-41182"}) || f.calls() != 2 {
		t.Errorf("after a 503: %v, %v after %d requests", got, err, f.calls())
	}

	c, f = newTestClient(false, answer{status: 200, body: "<html>"})
	_, err := c.Affecting(withTimeout(t, time.Minute), jqueryUI)
	_ = expectFailure(t, err, f, clierr.UpstreamError, false, 1, "does not decode", "")

	c, f = newTestClient(false, answer{status: 200, body: "{}", trunc: true})
	_, err = c.Affecting(withTimeout(t, time.Minute), jqueryUI)
	_ = expectFailure(t, err, f, clierr.UpstreamError, false, 1, "cut off", "")

	c, f = newTestClient(true, badKey404)
	_, err = c.Affecting(withTimeout(t, time.Minute), jqueryUI)
	_ = expectFailure(t, err, f, clierr.AuthFailed, false, 1, "refused the API key", "keys.nvd")
}

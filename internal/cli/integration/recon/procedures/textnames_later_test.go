package procedures_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// --- Hostnames below a root added later, from the names the web procedures kept ---

// withRoot resumes the same engagement with example.org added as a root, adding args.
func (x *web) withRoot(args ...string) {
	x.t.Helper()
	x.mustRun(append([]string{"--resume", "-e", clitest.Engagement, "example.org"}, args...)...)
}

// keptNames are the names of the text_names records, by record key.
func (x *web) keptNames() map[string][]string {
	x.t.Helper()
	out := map[string][]string{}
	for key, raw := range x.obsAttrs(clitest.Engagement, "text_names") {
		var a struct {
			Names []string `json:"names"`
		}
		if err := json.Unmarshal([]byte(raw), &a); err != nil {
			x.t.Fatalf("%s: %v (%q)", key, err, raw)
		}
		out[key] = a.Names
	}
	return out
}

// A name below a root added after the response was read is taken on the next run, active or
// passive, from the names each web procedure kept, without the page or script being requested
// again.
func TestTextNamesLater_RootAddedLater(t *testing.T) {
	t.Parallel()
	cases := []struct {
		reader, name string
		site         map[string]http.HandlerFunc
	}{
		{"httpprobe", "probe-later.example.org", map[string]http.HandlerFunc{
			"/": page(`<p>see probe-later.example.org</p>`),
		}},
		{"crawl", "crawl-later.example.org", map[string]http.HandlerFunc{
			"/":      page(`<a href="/about">about</a>`),
			"/about": page(`<!-- moved to crawl-later.example.org --><p>about</p>`),
		}},
		{"jsparse", "script-later.example.org", map[string]http.HandlerFunc{
			"/":       page(scriptPage("/app.js")),
			"/app.js": js(`var api = "https://script-later.example.org/v1";`),
		}},
	}
	for _, c := range cases {
		for _, passive := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/passive=%v", c.reader, passive), func(t *testing.T) {
				t.Parallel()
				x := tnWorld(t)
				www := x.plain("203.0.113.5", 80, routes(c.site))
				x.mustRun()
				x.wantNoHostname(c.name, "its root is not an input yet")
				found := false
				for key, names := range x.keptNames() {
					found = found || slices.Contains(names, c.name) && len(key) > len(c.reader) && key[:len(c.reader)+1] == c.reader+"|"
				}
				if !found {
					t.Fatalf("%s kept no record of %s: %v", c.reader, c.name, x.keptNames())
				}

				hits := www.hits()
				var args []string
				if passive {
					args = append(args, "--passive")
				}
				x.withRoot(args...)
				if n := www.hits() - hits; n != 0 {
					t.Errorf("adding the root sent %d requests to the site", n)
				}
				x.wantTaken(c.name, "text-names")
				if got := x.observedBy("hostname", c.reader); slices.Contains(got, c.name) {
					t.Errorf("%s observed %s itself", c.reader, c.name)
				}
			})
		}
	}
}

// Only a name some registrable root could have below it is kept: not a script's property chains,
// not a name an input root is already above, and not the responding host's own name.
func TestTextNamesLater_WhatIsKept(t *testing.T) {
	t.Parallel()
	x, _ := jsFixture(t, []string{"/app.js"}, map[string]http.HandlerFunc{
		"/app.js": js(`if (e.target.value) this.props.children = "api.other.net"; x = "ctl.example.com" + "a.example.com" + "other.net";`),
	})
	x.mustRun()
	var kept []string
	for key, names := range x.keptNames() {
		if len(key) > 8 && key[:8] == "jsparse|" {
			kept = append(kept, names...)
		}
	}
	if want := []string{"api.other.net"}; !slices.Equal(kept, want) {
		t.Errorf("jsparse kept %v, want %v", kept, want)
	}
}

// The names taken for a root added later count against the service's cap, as if the service had
// given them when it was read: the places the first run left are all they get.
func TestTextNamesLater_CountsAgainstTheServiceCap(t *testing.T) {
	t.Parallel()
	first := tnNames("first", 900)
	later := make([]string, 300)
	for i := range later {
		later[i] = fmt.Sprintf("later%05d.example.org", i)
	}
	x := tnWorld(t)
	x.plain("203.0.113.5", 80, routes(map[string]http.HandlerFunc{
		"/": page("<p>" + spaced(first) + " " + spaced(later) + "</p>"),
	}))
	x.mustRun("--crawl-pages", "0")
	if n := x.taken(first); n != 900 {
		t.Fatalf("precondition: %d of the page's 900 names were taken, want all", n)
	}
	x.wantNoCapWarning("every name under an input root fits")

	x.withRoot("--crawl-pages", "0")
	if n := x.taken(later); n != 100 {
		t.Errorf("%d of the 300 names below the added root were taken, want the 100 places left", n)
	}
	if n := len(x.textNames(tnOrigin)); n != 1000 {
		t.Errorf("%d names are kept for %s, want 1,000", n, tnOrigin)
	}
	x.wantCapWarning(tnOrigin, "200")
}

// When the page is read again and no longer names a host, the name taken from what it named
// before stops being current, as one taken from the page directly would.
func TestTextNamesLater_PageReadAgainRetiresItsNames(t *testing.T) {
	t.Parallel()
	body := "<p>see old-later.example.org</p>"
	x := tnWorld(t)
	x.plain("203.0.113.5", 80, func(w http.ResponseWriter, r *http.Request) { page(body)(w, r) })
	x.mustRun("--crawl-pages", "0")
	x.withRoot("--crawl-pages", "0")
	if !currentHostname(x, "old-later.example.org") {
		t.Fatal("precondition: the name below the added root is current")
	}

	body = "<p>see new-later.example.org</p>"
	x.withRoot("--crawl-pages", "0", "--redo", "httpprobe")
	x.wantTaken("new-later.example.org", "httpprobe")
	if currentHostname(x, "old-later.example.org") {
		t.Error("the name the page no longer gives is still current")
	}
}

package results

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

func TestTechnologiesFile_IsInTheSchema(t *testing.T) {
	t.Parallel()
	if _, ok := schema.Lookup(TechnologiesFile); !ok {
		t.Fatalf("the schema has no %s", TechnologiesFile)
	}
}

// techNames are ts as "name version [categories]", for comparing.
func techNames(ts []Technology) string {
	var out []string
	for _, tc := range ts {
		out = append(out, strings.TrimSpace(tc.Name+" "+tc.Version)+" "+strings.Join(tc.Categories, ","))
	}
	return strings.Join(out, " | ")
}

// A row of any file other than the technologies file is about the technologies seen on the hosts
// and addresses it names, on its port when it has one, each name and version once; a row no
// longer current, the technologies file's own, and an unfetched URL's, are about none.
func TestTechnologies_AboutTheHostsARowNames(t *testing.T) {
	t.Parallel()
	techs := csvSection(t, TechnologiesFile, defaultHeader(t, TechnologiesFile),
		fields{"technology": "Nginx", "version": "1.25.3", "categories": "Web servers;Reverse proxies", "host": "www.example.com", "port": "443", "current": "true"},
		fields{"technology": "Nginx", "version": "1.25.3", "categories": "Web servers;Reverse proxies", "host": "www.example.com", "port": "8443", "current": "true"},
		fields{"technology": "jQuery", "version": "3.6.0", "categories": "JavaScript libraries", "host": "WWW.example.com", "port": "8443", "current": "true"},
		fields{"technology": "Apache HTTP Server", "version": "2.4.41", "categories": "Web servers", "host": "192.0.2.7", "port": "80", "current": "true"},
		fields{"technology": "Gone", "host": "www.example.com", "port": "443", "current": "false"},
	)
	resolutions := csvSection(t, "resolutions.csv", defaultHeader(t, "resolutions.csv"),
		fields{"name": "www.example.com", "type": "A", "value": "192.0.2.7", "current": "true"},
		fields{"name": "www.example.com", "type": "A", "value": "192.0.2.7", "current": "false"},
	)
	ports := csvSection(t, "open-ports.csv", defaultHeader(t, "open-ports.csv"),
		fields{"ip": "192.0.2.7", "port": "22", "hostnames": "www.example.com", "current": "true"},
		fields{"ip": "192.0.2.7", "port": "8443", "hostnames": "www.example.com", "current": "true"},
	)
	urls := csvSection(t, "urls.csv", defaultHeader(t, "urls.csv"),
		fields{"url": "https://www.example.com/a", "host": "www.example.com", "current": "true"},
	)
	unfetched := csvSection(t, "unfetched-urls.csv", defaultHeader(t, "unfetched-urls.csv"),
		fields{"url": "https://www.example.com/?sid=1", "host": "www.example.com", "current": "true"},
	)
	ts := TechnologiesOf([]Tab{{Name: "Hosts", Sections: []Section{resolutions}}, {Name: "Web", Sections: []Section{urls, techs, unfetched}}, {Name: "Services", Sections: []Section{ports}}})

	nginx := "Nginx 1.25.3 Web servers,Reverse proxies"
	for _, c := range []struct {
		name string
		sec  Section
		row  int
		want string
	}{
		{"a resolution names its name and address", resolutions, 0, "Apache HTTP Server 2.4.41 Web servers | jQuery 3.6.0 JavaScript libraries | " + nginx},
		{"an old row is about nothing", resolutions, 1, ""},
		{"a port with nothing seen on it", ports, 0, ""},
		{"a port's own technologies", ports, 1, "jQuery 3.6.0 JavaScript libraries | " + nginx},
		{"a URL's host", urls, 0, "jQuery 3.6.0 JavaScript libraries | " + nginx},
		{"the technologies file's own row", techs, 0, ""},
		{"an unfetched URL's host, which nyx has no response from", unfetched, 0, ""},
	} {
		if got := techNames(ts.About(c.sec, c.sec.Rows[c.row])); got != c.want {
			t.Errorf("%s: About = %q, want %q", c.name, got, c.want)
		}
	}
	if got := (Technologies{}).About(urls, urls.Rows[0]); got != nil {
		t.Errorf("no technologies file: About = %v, want none", got)
	}
}

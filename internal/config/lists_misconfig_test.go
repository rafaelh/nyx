package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
)

// The built-in entries for HTTP misconfigurations: debug tools, management endpoints, unfinished
// installers, open sign-up and leftover files. testdata/sensitive-variants/README.md says where
// their samples came from.

// misconfigEntry is one entry's path, severity and the when conditions it sets. Which services
// the server and title conditions pick is pinned by TestMisconfigEntryProducts.
type misconfigEntry struct {
	path, severity string
	server, title  bool   // whether the entry has the condition
	technology     string // the Wappalyzer name, "" for none
}

var misconfigEntries = []misconfigEntry{
	{path: "/actuator/gateway/routes", severity: "high"},
	{path: "/actuator/jolokia", severity: "high"},
	{path: "/_profiler/empty/search/results?limit=10", severity: "high"},
	{path: "/telescope/requests", severity: "high"},
	{path: "/wp-admin/install.php", severity: "high"},
	{path: "/wp-admin/setup-config.php", severity: "high"},
	{path: "/installation/index.php", severity: "high"},
	{path: "/core/install.php", severity: "high"},
	{path: "/index.php/install/", severity: "high"},
	{path: "/_vti_pvt/service.pwd", severity: "high"},
	{path: "/actuator/configprops", severity: "medium"},
	{path: "/actuator/logfile", severity: "medium"},
	{path: "/actuator/httpexchanges", severity: "medium"},
	{path: "/actuator/scheduledtasks", severity: "medium"},
	{path: "/actuator/auditevents", severity: "medium"},
	{path: "/_debugbar/open?op=find", severity: "medium"},
	{path: "/horizon/api/stats", severity: "medium"},
	{path: "/__clockwork/latest", severity: "medium"},
	{path: "/silk/", severity: "medium"},
	{path: "/?pp=env", severity: "medium"},
	{path: "/status?full", severity: "medium"},
	{path: "/fpm-status", severity: "medium"},
	{path: "/apc.php", severity: "medium"},
	{path: "/ocp.php", severity: "medium"},
	{path: "/haproxy?stats", severity: "medium"},
	{path: "/haproxy-status", severity: "medium"},
	{path: "/status/format/json", severity: "medium"},
	{path: "/phpmyadmin/setup/", severity: "medium"},
	{path: "/.well-known/openid-configuration", severity: "medium"},
	{path: "/.bash_history", severity: "medium"},
	{path: "/.zsh_history", severity: "medium"},
	{path: "/.psql_history", severity: "medium"},

	{path: "/config_dump", severity: "high", title: true, technology: "Envoy"},
	{path: "/api/kernels", severity: "high", server: true, title: true},
	{path: "/_all_dbs", severity: "high", server: true, technology: "CouchDB"},
	{path: "/v1/jobs", severity: "high", title: true},
	{path: "/wd/hub/status", severity: "high", title: true},
	{path: "/signup", severity: "medium", title: true, technology: "Grafana"},
	{path: "/user/sign_up", severity: "medium", technology: "Gitea"},
	{path: "/users/sign_in", severity: "medium", technology: "GitLab"},
	{path: "/wp-login.php?action=register", severity: "medium", technology: "WordPress"},
	{path: "/api/v1/targets", severity: "medium", title: true},
	{path: "/api/v2/status", severity: "medium", title: true},
	{path: "/api/rawdata", severity: "medium", title: true},
}

func (m misconfigEntry) product() bool { return m.server || m.title || m.technology != "" }

func builtinPaths(t *testing.T) []config.SensitivePath {
	t.Helper()
	s, err := load(t, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	return s.SensitivePathList()
}

// existingEntries reads the entries the list had before the misconfiguration entries, one per
// line: path, hash, severity and the when server, title and technology, separated by tabs.
func existingEntries(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "sensitive-paths-existing.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) != 285 {
		t.Fatalf("%d existing entries, want 285", len(lines))
	}
	return lines
}

// entryLine is an entry as sensitive-paths-existing.tsv records it.
func entryLine(e config.SensitivePath) string {
	return strings.Join([]string{e.Path, e.Hash(), e.Severity, e.When.Server, e.When.Title, e.When.Technology}, "\t")
}

// addedEntries are the built-in entries that were not in the list before.
func addedEntries(t *testing.T) []config.SensitivePath {
	t.Helper()
	existing := existingEntries(t)
	return slices.DeleteFunc(slices.Clone(builtinPaths(t)), func(e config.SensitivePath) bool {
		return slices.Contains(existing, entryLine(e))
	})
}

// added finds the added entry for a path, reporting an error if there is none.
func added(t *testing.T, entries []config.SensitivePath, path string) (config.SensitivePath, bool) {
	t.Helper()
	i := slices.IndexFunc(entries, func(e config.SensitivePath) bool { return e.Path == path })
	if i < 0 {
		t.Errorf("%s: no new built-in entry", path)
		return config.SensitivePath{}, false
	}
	return entries[i], true
}

// The list gains exactly these entries, with these severities and product conditions, and every
// one is judged by a 200 answer.
func TestMisconfigEntries(t *testing.T) {
	t.Parallel()
	entries := addedEntries(t)
	want := map[string]bool{}
	everywhere := 0
	for _, m := range misconfigEntries {
		want[m.path] = true
		if !m.product() {
			everywhere++
		}
		e, ok := added(t, entries, m.path)
		if !ok {
			continue
		}
		if e.Severity != m.severity || e.Status != 200 {
			t.Errorf("%s: severity %s and status %d, want %s and 200", m.path, e.Severity, e.Status, m.severity)
		}
		if w := e.When; (w.Server != "") != m.server || (w.Title != "") != m.title || w.Technology != m.technology {
			t.Errorf("%s: when = %+v, want server %v, title %v, technology %q", m.path, w, m.server, m.title, m.technology)
		}
	}
	if len(misconfigEntries) != 44 || everywhere != 32 {
		t.Fatalf("the table has %d entries, %d without a condition, want 44 and 32", len(misconfigEntries), everywhere)
	}
	for _, e := range entries {
		if !want[e.Path] {
			t.Errorf("%s: an entry nobody asked for", e.Path)
		}
	}
	if len(entries) != len(misconfigEntries) {
		t.Errorf("%d new entries, want %d", len(entries), len(misconfigEntries))
	}
	if got := config.BuiltinSensitivePathsLabel(); got != "built-in (329 entries)" {
		t.Errorf("label = %q, want built-in (329 entries)", got)
	}
}

// Every entry the list had before is still there, with the same matchers, severity and product
// conditions, so stored hits stay current.
func TestMisconfigEntriesLeaveExistingOnes(t *testing.T) {
	t.Parallel()
	have := map[string]bool{}
	for _, e := range builtinPaths(t) {
		have[entryLine(e)] = true
	}
	for _, line := range existingEntries(t) {
		if !have[line] {
			t.Errorf("existing entry is gone or changed: %q", line)
		}
	}
}

// Real answers beyond each entry's one sample. testdata/sensitive-variants has a directory per
// entry, named as its sample is: the match-* files are other versions and forms of the exposure,
// and the no-match-* files are answers from the same product that expose nothing, or pages that
// only look like it. A no-match file is tried under the entry's own status, whatever status it
// was served with, so that its body alone must rule it out.
func TestMisconfigVariants(t *testing.T) {
	t.Parallel()
	entries := builtinPaths(t)
	byName := map[string]config.SensitivePath{}
	for i, name := range entrySamples(entries) {
		byName[name] = entries[i]
	}
	files, err := filepath.Glob(filepath.Join("testdata", "sensitive-variants", "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no variants")
	}
	for _, f := range files {
		dir, file := filepath.Base(filepath.Dir(f)), filepath.Base(f)
		t.Run(dir+"/"+file, func(t *testing.T) {
			t.Parallel()
			want := strings.HasPrefix(file, "match-")
			if !want && !strings.HasPrefix(file, "no-match-") {
				t.Fatal("the name says neither match- nor no-match-")
			}
			e, ok := byName[dir]
			if !ok {
				t.Fatal("no built-in entry for this path")
			}
			body, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if _, got := e.Match(e.Status, body); got != want {
				t.Errorf("matches = %v, want %v (signature %q)", got, want, e.Signature)
			}
		})
	}
}

// A product entry is for the services that show the product. The facts are what each product's
// own root page gave when its samples were captured, one condition at a time.
func TestMisconfigEntryProducts(t *testing.T) {
	t.Parallel()
	entries := addedEntries(t)
	products := map[string][]config.ServiceFacts{
		"/signup":                       {{Title: "Grafana"}, {Technologies: []string{"Grafana"}}},
		"/user/sign_up":                 {{Technologies: []string{"Gitea"}}},
		"/users/sign_in":                {{Technologies: []string{"GitLab"}}},
		"/wp-login.php?action=register": {{Technologies: []string{"PHP:8.3.38", "WordPress:7.2"}}},
		"/api/v1/targets":               {{Title: "Prometheus Time Series Collection and Processing Server"}},
		"/api/v2/status":                {{Title: "Alertmanager"}},
		"/api/rawdata":                  {{Title: "Traefik Proxy"}, {Title: "Traefik"}},
		"/config_dump":                  {{Title: "Envoy Admin"}, {Server: "envoy", Technologies: []string{"Envoy"}}},
		"/api/kernels": {
			{Server: "TornadoServer/6.6.2", Title: "Home"}, // Notebook 7
			{Title: "Home Page - Select or create a notebook"},
			{Title: "JupyterLab"},
		},
		"/_all_dbs": {
			{Server: "CouchDB/2.3.1 (Erlang OTP/20)"},
			{Server: "CouchDB/3.5.4 (Erlang OTP/28)"},
			{Technologies: []string{"CouchDB:2.3.1"}},
		},
		"/v1/jobs":       {{Title: "Nomad"}},
		"/wd/hub/status": {{Title: "Selenium Grid"}},
	}
	// Pages about a product, for the title conditions that are anchored to the title's start.
	about := map[string]string{
		"/api/v1/targets": "Monitoring with Prometheus",
		"/api/rawdata":    "Routing with Traefik",
		"/config_dump":    "Securing the Envoy Admin interface",
		"/v1/jobs":        "Scheduling with Nomad",
	}
	for _, m := range misconfigEntries {
		facts := products[m.path]
		if m.product() != (len(facts) > 0) {
			t.Errorf("%s: a product entry needs a real service to apply to, and only a product entry does", m.path)
		}
		e, ok := added(t, entries, m.path)
		if !ok {
			continue
		}
		for _, f := range facts {
			if !e.When.Applies(f) {
				t.Errorf("%s: not asked of a service with %+v", m.path, f)
			}
		}
		for _, f := range []config.ServiceFacts{{}, {Server: "nginx/1.28.3", Title: "Welcome", Technologies: []string{"Nginx:1.28.3", "PHP"}}} {
			if got := e.When.Applies(f); got == m.product() {
				t.Errorf("%s: asked of an ordinary service with %+v = %v, want %v", m.path, f, got, !got)
			}
		}
		if title := about[m.path]; title != "" && e.When.Applies(config.ServiceFacts{Title: title}) {
			t.Errorf("%s: asked of a page titled %q", m.path, title)
		}
	}
}

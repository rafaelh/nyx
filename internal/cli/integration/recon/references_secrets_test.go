package recon_test

import (
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// References carry no secret: a key sent to a broker, or a token in a target URL, is masked where
// it stood, in the export and in the engagement's files, whether or not the key is still
// configured when the engagement is exported; and target-supplied text is sanitised.
func TestReferences_NoSecrets(t *testing.T) { // mutation target
	t.Parallel()
	const (
		key   = "shodanKey7Qp2Zx9Lm"
		token = "tokVal4Rz8Kd"
	)
	shodanPath := "/shodan/host/" + refsAddr + "?minify=true"
	w := newRefsWorldWith(t, refsSource{Host: "api.shodan.io", Path: shodanPath, KeySource: "shodan"}, true)
	w.h.SetKey("shodan", key)
	b, _ := w.useBroker()
	w.extraURLs = []string{
		"http://" + refsHost + "/page?token=" + token + "&x=1",
		"http://" + refsHost + "/a%1B%5B31mred%1B%5B0m/\u202eevil",
	}
	w.namesBody = "\x1b[31mred\x1b[0m\u202eevil.a.com\n"
	w.mustRun()

	sent := b.Requests()
	if len(sent) != 1 {
		t.Fatalf("precondition: the broker received %d requests, want 1", len(sent))
	}
	if q, err := url.ParseQuery(sent[0].RawQuery); err != nil || q.Get("key") != key {
		t.Fatalf("precondition: the broker's query %q does not carry the key", sent[0].RawQuery)
	}
	refsNoSecretInFiles(t, w.h.Engagement(refsRoot), key, token)

	e := refsExport(t, w.h, "--kind", "finding", "--current")
	found := refsFindings(t, e)
	refs := refsAll(t, found)

	// The key is masked where it stood, in the order the broker received the parameters.
	masked := strings.ReplaceAll(sent[0].RawQuery, "key="+key, "key=****")
	src := refsOfType(refs, "source")
	if len(src) != 1 {
		t.Fatalf("source references %v, want the one request to the broker", src)
	}
	wantURL := "https://api.shodan.io" + strings.TrimSuffix(shodanPath, "?minify=true") + "?" + masked
	wantBroker := "https://" + sent[0].Host + sent[0].Path + "?" + masked
	if got := src[0].str("url"); got != wantURL {
		t.Errorf("source url = %q, want %q", got, wantURL)
	}
	if got := src[0].str("broker_url"); got != wantBroker {
		t.Errorf("source broker_url = %q, want %q", got, wantBroker)
	}

	// A token in a target URL is masked by its parameter's name, keeping the parameters' order.
	wantToken := "http://" + refsHost + "/page?token=****&x=1"
	if len(refsWhere(refs, func(r refsRef) bool { return r.str("url") == wantToken })) != 1 {
		t.Errorf("no http reference has the URL %q: %v", wantToken, refsOfType(refs, "http"))
	}

	// Target-supplied text keeps its words and loses its controls.
	if len(refsWhere(refs, func(r refsRef) bool {
		u := r.str("url")
		return strings.HasPrefix(u, "http://"+refsHost+"/a") && strings.Contains(u, "red") && strings.Contains(u, "evil")
	})) != 1 {
		t.Errorf("no http reference for the path with control characters: %v", refsOfType(refs, "http"))
	}
	if len(refsWhere(refs, func(r refsRef) bool {
		return r.str("type") == "dns" && strings.Contains(r.name(), "red") && strings.HasSuffix(r.name(), "evil.a.com")
	})) != 1 {
		t.Errorf("no dns reference for the name with control characters: %v", refsOfType(refs, "dns"))
	}
	for _, bad := range refsBad {
		if strings.Contains(e.Stdout, bad) {
			t.Errorf("the export has %q", bad)
		}
	}
	refsNoSecretIn(t, "the export", e.Stdout+e.Stderr, key, token)

	// With the key gone from the config, the export still has neither secret.
	w.h.SetKey("shodan", "")
	again := refsExport(t, w.h, "--kind", "finding", "--current")
	refsNoSecretIn(t, "the export without the key configured", again.Stdout+again.Stderr, key, token)
	if !strings.Contains(again.Stdout, "key=****") {
		t.Errorf("the export without the key configured does not show the masked key: %s", again.Stdout)
	}
}

// refsNoSecretIn fails the test when text holds any of secrets.
func refsNoSecretIn(t *testing.T, what, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Errorf("%s holds the secret %q", what, s)
		}
	}
}

// refsNoSecretInFiles fails the test when any file of the engagement, the state database with its
// -wal and -shm files included, holds any of secrets.
func refsNoSecretInFiles(t *testing.T, dir string, secrets ...string) {
	t.Helper()
	if _, err := os.Stat(schema.StatePath(dir)); err != nil {
		t.Fatalf("precondition: %v", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if b, err := os.ReadFile(schema.StatePath(dir) + suffix); err == nil {
			refsNoSecretIn(t, filepath.Base(schema.StatePath(dir))+suffix, string(b), secrets...)
		}
	}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		refsNoSecretIn(t, p, string(b), secrets...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

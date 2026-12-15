package config_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
)

// Cover sensitive-entry schema, default values and response matching.
func TestSensitivePathEntries(t *testing.T) {
	t.Parallel()
	file := writeFile(t, `
- path: /.git/config
  signature: '\[core\]'
  severity: high
- path: /backup.zip
  magic: 504b0304
  status: 206
- path: /both
  signature: 'world'
  magic: '68656c'
`)
	s, err := load(t, nil, "", "--sensitive-paths", file)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range s.SensitivePathEntries {
		got = append(got, e.Path)
	}
	if !slices.Equal(got, []string{"/.git/config", "/backup.zip", "/both"}) {
		t.Fatalf("entries = %+v", s.SensitivePathEntries)
	}
	git, zip, both := s.SensitivePathEntries[0], s.SensitivePathEntries[1], s.SensitivePathEntries[2]
	if git.Status != 200 || git.Severity != "high" || zip.Severity != "medium" || zip.Status != 206 {
		t.Errorf("defaults: %+v %+v", git, zip)
	}
	if sig, ok := git.Match(200, []byte("[core]\n\trepositoryformatversion = 0")); !ok || sig == "" {
		t.Error("signature should match")
	}
	if _, ok := git.Match(200, []byte("<html>catch-all page</html>")); ok {
		t.Error("a catch-all 200 must not match")
	}
	if _, ok := git.Match(404, []byte("[core]")); ok {
		t.Error("wrong status must not match")
	}
	if _, ok := zip.Match(206, []byte{0x50, 0x4b, 0x03, 0x04, 0x00}); !ok {
		t.Error("magic prefix should match")
	}
	if _, ok := zip.Match(206, []byte{0x00, 0x50, 0x4b, 0x03, 0x04}); ok {
		t.Error("magic is a prefix match only")
	}
	if _, ok := both.Match(200, []byte("hello world")); !ok {
		t.Error("both hold")
	}
	if _, ok := both.Match(200, []byte("hello there")); ok {
		t.Error("when both are given, the signature must hold too")
	}
	if _, ok := both.Match(200, []byte("say world")); ok {
		t.Error("when both are given, the magic must hold too")
	}
	if git.Hash() == zip.Hash() || len(git.Hash()) != 8 {
		t.Errorf("hashes: %q %q", git.Hash(), zip.Hash())
	}
}

// Invalid entries become usage-validation problems.
func TestSensitivePathValidation(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"plain string":      "- /admin\n",
		"no signature":      "- path: /admin\n",
		"relative path":     "- path: admin/.env\n  signature: x\n",
		"bad regex":         "- path: /a\n  signature: '(['\n",
		"bad magic":         "- path: /a\n  magic: zz\n",
		"bad severity":      "- path: /a\n  signature: x\n  severity: critical\n",
		"bad status":        "- path: /a\n  signature: x\n  status: 99\n",
		"missing path":      "- signature: x\n",
		"not a list":        "path: /a\n",
		"unknown field":     "- path: /a\n  signature: x\n  sig: y\n",
		"empty magic bytes": "- path: /a\n  magic: ''\n",
		"empty when":        "- path: /a\n  signature: x\n  when: {}\n",
		"scalar when":       "- path: /a\n  signature: x\n  when: nginx\n",
		"unknown when":      "- path: /a\n  signature: x\n  when:\n    header: x\n",
		"bad when regex":    "- path: /a\n  signature: x\n  when:\n    title: '(['\n",
	}
	for name, body := range cases {
		_, err := load(t, nil, "", "--sensitive-paths", writeFile(t, body))
		if err == nil || !strings.Contains(err.Error(), "sensitive_paths") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// A when condition limits an entry to services showing a product: any condition is enough, the
// regexes ignore case and a technology matches by name at any version. It leaves the hash alone.
func TestSensitivePathWhen(t *testing.T) {
	t.Parallel()
	file := writeFile(t, `
- path: /admin/
  signature: 'admin portal'
  when:
    server: '^OpenVPN-AS'
    title: 'access server'
- path: /manage
  signature: 'Manage Jenkins'
  when:
    technology: jenkins
- path: /admin/
  signature: 'admin portal'
`)
	s, err := load(t, nil, "", "--sensitive-paths", file)
	if err != nil {
		t.Fatal(err)
	}
	vpn, jenkins, everywhere := s.SensitivePathEntries[0], s.SensitivePathEntries[1], s.SensitivePathEntries[2]
	if vpn.When != (config.ProductMatch{Server: "^OpenVPN-AS", Title: "access server"}) || !everywhere.When.IsZero() {
		t.Fatalf("when = %+v, %+v", vpn.When, everywhere.When)
	}
	if vpn.Hash() != everywhere.Hash() {
		t.Error("the when condition changed the hash")
	}
	for _, c := range []struct {
		entry config.SensitivePath
		facts config.ServiceFacts
		want  bool
	}{
		{vpn, config.ServiceFacts{Server: "OpenVPN-AS"}, true},
		{vpn, config.ServiceFacts{Title: "Access server client portal"}, true},
		{vpn, config.ServiceFacts{Server: "nginx", Title: "Welcome"}, false},
		{vpn, config.ServiceFacts{Server: "nginx/OpenVPN-AS"}, false},
		{vpn, config.ServiceFacts{}, false},
		{jenkins, config.ServiceFacts{Technologies: []string{"Java", "Jenkins:2.440"}}, true},
		{jenkins, config.ServiceFacts{Technologies: []string{"Jenkins X"}, Title: "Jenkins"}, false},
		{everywhere, config.ServiceFacts{}, true},
	} {
		if got := c.entry.When.Applies(c.facts); got != c.want {
			t.Errorf("%s with %+v: applies = %v, want %v", c.entry.Path, c.facts, got, c.want)
		}
	}
}

// An entry that is a list is named by number alone, not with an empty quoted value.
func TestSensitivePathNonScalarEntryMessage(t *testing.T) {
	t.Parallel()
	_, err := load(t, nil, "", "--sensitive-paths", writeFile(t, "- [/a, /b]\n"))
	if err == nil || !strings.Contains(err.Error(), "entry 1 is not a mapping") || strings.Contains(err.Error(), `""`) {
		t.Errorf("err = %v, want entry 1 named without an empty value", err)
	}
	_, err = load(t, nil, "", "--sensitive-paths", writeFile(t, "- /admin\n"))
	if err == nil || !strings.Contains(err.Error(), `entry 1 ("/admin") is not a mapping`) {
		t.Errorf("err = %v, want the scalar entry quoted", err)
	}
}

func TestDKIMSelectors(t *testing.T) {
	t.Parallel()
	sel := config.DKIMSelectors()
	for _, want := range []string{"google", "selector1", "selector2", "k1", "k2", "default", "dkim", "mail", "s1", "s2", "smtp", "mandrill"} {
		if !slices.Contains(sel, want) {
			t.Errorf("selector %q missing", want)
		}
	}
	if config.DKIMSelectorHash() == "" || len(config.DKIMSelectorHash()) != 8 {
		t.Errorf("hash = %q", config.DKIMSelectorHash())
	}
}

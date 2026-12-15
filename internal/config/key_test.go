package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
)

// LoadKey reads the named key from keys.<name> alone, matching the name ignoring case, and
// ignores every other setting and key, valid or not.
func TestLoadKey_ReadsOnlyTheNamedKey(t *testing.T) {
	t.Parallel()
	body := "bogus: 1\nconcurrency: abc\nkeys:\n  shodan: shodan-key\n  AbuseCH: abuse-key\negress:\n  socks5: 3\n"
	for _, name := range []string{"abusech", "AbuseCH"} {
		got, err := config.LoadKey(writeFile(t, body), true, relayEnv(t), name)
		if err != nil || got.Reveal() != "abuse-key" {
			t.Errorf("LoadKey(%q) = %q, %v, want the key", name, got.Reveal(), err)
		}
	}
	if got, err := config.LoadKey(writeFile(t, body), true, relayEnv(t), "nvd"); err != nil || !got.Blank() {
		t.Errorf("a key the file lacks: %q, %v", got.Reveal(), err)
	}
}

// A number as a key is read as the text it is written as, as Load reads it.
func TestLoadKey_ANumberIsItsText(t *testing.T) {
	t.Parallel()
	got, err := config.LoadKey(writeFile(t, "keys:\n  abusech: 12345\n"), true, relayEnv(t), "abusech")
	if err != nil || got.Reveal() != "12345" {
		t.Errorf("LoadKey = %q, %v", got.Reveal(), err)
	}
}

// A file with no keys section, an empty one, a blank key, or no file at the default path is no key
// and no error; the environment is never read.
func TestLoadKey_NoKeyIsNotAnError(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"empty file":     "",
		"no keys":        "concurrency: 4\n",
		"null keys":      "keys:\n",
		"a blank key":    "keys:\n  abusech: \"  \"\n",
		"a null key":     "keys:\n  abusech:\n",
		"another's only": "keys:\n  shodan: x\n",
	} {
		got, err := config.LoadKey(writeFile(t, body), true, relayEnv(t), "abusech")
		if err != nil || !got.Blank() {
			t.Errorf("%s: %q, %v, want no key and no error", name, got.Reveal(), err)
		}
	}
	env := config.Env{"HOME=" + t.TempDir(), "XDG_CONFIG_HOME=", "NYX_KEYS_ABUSECH=from-env"}
	if got, err := config.LoadKey("", false, env, "abusech"); err != nil || !got.Blank() {
		t.Errorf("no default file: %q, %v", got.Reveal(), err)
	}
}

// With no path the default file is read, found from XDG_CONFIG_HOME or HOME.
func TestLoadKey_ReadsTheDefaultFile(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "nyx")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("keys:\n  abusech: default-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := config.LoadKey("", false, config.Env{"HOME=" + home, "XDG_CONFIG_HOME="}, "abusech")
	if err != nil || got.Reveal() != "default-key" {
		t.Errorf("LoadKey = %q, %v", got.Reveal(), err)
	}
}

// A missing explicit file, an unparseable file, and a keys section or key of the wrong shape are
// errors; none quotes a key.
func TestLoadKey_Errors(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "absent.yaml")
	if _, err := config.LoadKey(missing, true, relayEnv(t), "abusech"); err == nil || !strings.Contains(err.Error(), missing) {
		t.Errorf("a missing explicit file: %v", err)
	}
	for name, body := range map[string]string{
		"unparseable":          "keys: [secret-one\n  abusech: secret-one",
		"keys is a list":       "keys:\n  - secret-one\n",
		"keys is a value":      "keys: secret-one\n",
		"the key is a list":    "keys:\n  abusech:\n    - secret-one\n",
		"the key is a section": "keys:\n  abusech:\n    value: secret-one\n",
	} {
		got, err := config.LoadKey(writeFile(t, body), true, relayEnv(t), "abusech")
		if err == nil || !got.Blank() {
			t.Errorf("%s: %q, %v, want an error and no key", name, got.Reveal(), err)
			continue
		}
		if strings.Contains(err.Error(), "secret-one") {
			t.Errorf("%s: the error quotes the key: %v", name, err)
		}
	}
}

// A key that is bad in another source's slot is no concern of LoadKey: only keys.<name> and the
// shape of the keys section matter.
func TestLoadKey_IgnoresAnotherSourcesBadKey(t *testing.T) {
	t.Parallel()
	got, err := config.LoadKey(writeFile(t, "keys:\n  shodan: [a, b]\n  abusech: good\n"), true, relayEnv(t), "abusech")
	if err != nil || got.Reveal() != "good" {
		t.Errorf("LoadKey = %q, %v", got.Reveal(), err)
	}
}

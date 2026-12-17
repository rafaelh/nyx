package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
)

// LoadOutputDir reads output_dir alone, expanding ~, and ignores every other setting, valid or not.
func TestLoadOutputDir_ReadsOnlyOutputDir(t *testing.T) {
	t.Parallel()
	env := relayEnv(t)
	home := env.Get("HOME")
	for body, want := range map[string]string{
		"output_dir: /srv/recon\nbogus: 1\nconcurrency: abc\n": "/srv/recon",
		"output_dir: ~/engagements\n":                          filepath.Join(home, "engagements"),
		"output_dir: results\n":                                "results",
	} {
		got, err := config.LoadOutputDir(writeFile(t, body), true, env)
		if err != nil || got != want {
			t.Errorf("%q: %q, %v, want %q", body, got, err, want)
		}
	}
}

// A file without output_dir, or no file at the default path, is the current directory.
func TestLoadOutputDir_DefaultsToTheCurrentDirectory(t *testing.T) {
	t.Parallel()
	if got, err := config.LoadOutputDir(writeFile(t, "concurrency: 4\n"), true, relayEnv(t)); err != nil || got != "." {
		t.Errorf("no output_dir: %q, %v", got, err)
	}
	if got, err := config.LoadOutputDir("", false, relayEnv(t)); err != nil || got != "." {
		t.Errorf("no default file: %q, %v", got, err)
	}
}

// With no path the default file is read, found from XDG_CONFIG_HOME or HOME.
func TestLoadOutputDir_ReadsTheDefaultFile(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "nyx")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("output_dir: /srv/recon\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := config.LoadOutputDir("", false, config.Env{"HOME=" + home, "XDG_CONFIG_HOME="})
	if err != nil || got != "/srv/recon" {
		t.Errorf("LoadOutputDir = %q, %v", got, err)
	}
}

// A missing explicit file, an unparseable file, and an output_dir that is empty or not a single
// value are errors.
func TestLoadOutputDir_Errors(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "absent.yaml")
	if _, err := config.LoadOutputDir(missing, true, relayEnv(t)); err == nil || !strings.Contains(err.Error(), missing) {
		t.Errorf("a missing explicit file: %v", err)
	}
	for name, body := range map[string]string{
		"unparseable": "output_dir: [a\n  b",
		"empty":       "output_dir: \"\"\n",
		"a list":      "output_dir:\n  - a\n",
		"a section":   "output_dir:\n  dir: a\n",
	} {
		if _, err := config.LoadOutputDir(writeFile(t, body), true, relayEnv(t)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
)

// self_update is on unless the file turns it off: by default, with no file, and with a file
// that does not set it, through Load and LoadSelfUpdate alike.
func TestSelfUpdate_IsOnByDefault(t *testing.T) {
	t.Parallel()
	if !config.Defaults().SelfUpdate {
		t.Error("Defaults().SelfUpdate is false, want true")
	}
	env := relayEnv(t)
	if s, err := load(t, env, ""); err != nil || !s.SelfUpdate {
		t.Errorf("Load with no file: SelfUpdate %v, %v; want true", s.SelfUpdate, err)
	}
	without := writeFile(t, "concurrency: 4\n")
	if s, err := load(t, env, without); err != nil || !s.SelfUpdate {
		t.Errorf("Load of a file without self_update: SelfUpdate %v, %v; want true", s.SelfUpdate, err)
	}
	if got, err := config.LoadSelfUpdate("", false, env); err != nil || !got {
		t.Errorf("LoadSelfUpdate with no default file = %v, %v; want true, nil", got, err)
	}
	absent := filepath.Join(t.TempDir(), "config.yaml")
	if got, err := config.LoadSelfUpdate(absent, false, env); err != nil || !got {
		t.Errorf("LoadSelfUpdate of a missing file not named by the user = %v, %v; want true, nil", got, err)
	}
	if got, err := config.LoadSelfUpdate(without, true, env); err != nil || !got {
		t.Errorf("LoadSelfUpdate of a file without self_update = %v, %v; want true, nil", got, err)
	}
}

// mutation target
// self_update is read with strconv.ParseBool, so false, 0 and FALSE turn it off and true, 1 and
// TRUE leave it on, through Load and LoadSelfUpdate alike.
func TestSelfUpdate_ReadsTrueOrFalse(t *testing.T) {
	t.Parallel()
	env := relayEnv(t)
	for _, c := range []struct {
		body string
		want bool
	}{
		{"self_update: false\n", false},
		{"self_update: 0\n", false},
		{"self_update: FALSE\n", false},
		{"self_update: \"false\"\n", false},
		{"self_update: true\n", true},
		{"self_update: 1\n", true},
		{"self_update: TRUE\n", true},
		{"self_update: \"true\"\n", true},
	} {
		path := writeFile(t, c.body)
		if s, err := load(t, env, path); err != nil || s.SelfUpdate != c.want {
			t.Errorf("Load of %q: SelfUpdate %v, %v; want %v", c.body, s.SelfUpdate, err, c.want)
		}
		if got, err := config.LoadSelfUpdate(path, true, env); err != nil || got != c.want {
			t.Errorf("LoadSelfUpdate of %q = %v, %v; want %v, nil", c.body, got, err, c.want)
		}
	}
}

// A value that is not true or false is a problem named self_update whose message names it, from
// Load and Check alike.
func TestSelfUpdate_AnInvalidValueIsAProblemNamedByTheKey(t *testing.T) {
	t.Parallel()
	const body = "self_update: maybe\n"
	env := relayEnv(t)
	path := writeFile(t, body)
	_, lerr := load(t, env, path)
	_, cerr := config.Check([]byte(body), path, env)
	for name, err := range map[string]error{"Load": lerr, "Check": cerr} {
		if err == nil {
			t.Errorf("%s accepted %q", name, body)
			continue
		}
		probs, ok := errors.AsType[clierr.Problems](err)
		if !ok {
			t.Errorf("%s: error %v (%T) is not a clierr.Problems", name, err, err)
			continue
		}
		found := false
		for _, p := range probs {
			if p.Name != "self_update" {
				continue
			}
			found = true
			if !strings.Contains(p.Message, "self_update") {
				t.Errorf("%s: message %q does not name self_update", name, p.Message)
			}
		}
		if !found {
			t.Errorf("%s: problems %+v, want one named self_update", name, probs)
		}
	}
}

// LoadSelfUpdate fails for a value that is not true or false, a list or section, and an explicit
// file that is missing.
func TestLoadSelfUpdate_Errors(t *testing.T) {
	t.Parallel()
	env := relayEnv(t)
	if _, err := config.LoadSelfUpdate(writeFile(t, "self_update: maybe\n"), true, env); err == nil || !strings.Contains(err.Error(), "self_update") {
		t.Errorf("self_update: maybe gives %v, want an error naming self_update", err)
	}
	for name, body := range map[string]string{
		"a list":    "self_update:\n  - true\n",
		"a section": "self_update:\n  on: true\n",
	} {
		if _, err := config.LoadSelfUpdate(writeFile(t, body), true, env); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	missing := filepath.Join(t.TempDir(), "absent.yaml")
	if _, err := config.LoadSelfUpdate(missing, true, env); err == nil {
		t.Error("a missing explicit file: no error")
	}
}

// LoadSelfUpdate reads self_update alone and ignores every other setting, valid, invalid or
// unknown.
func TestLoadSelfUpdate_ReadsOnlySelfUpdate(t *testing.T) {
	t.Parallel()
	env := relayEnv(t)
	for body, want := range map[string]bool{
		"self_update: true\nbogus: 1\nconcurrency: abc\ndns: 53\n": true,
		"bogus: 1\nconcurrency: abc\negress:\n  socks5: nowhere\n": true,
		"self_update: false\nbogus: 1\nconcurrency: abc\n":         false,
	} {
		if got, err := config.LoadSelfUpdate(writeFile(t, body), true, env); err != nil || got != want {
			t.Errorf("%q: %v, %v; want %v, nil", body, got, err, want)
		}
	}
}

// With no path, LoadSelfUpdate reads the default file, found from HOME.
func TestLoadSelfUpdate_ReadsTheDefaultFile(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	env := config.Env{"HOME=" + home, "XDG_CONFIG_HOME="}
	if got, err := config.LoadSelfUpdate("", false, env); err != nil || !got {
		t.Fatalf("before the default file exists: %v, %v; want true, nil", got, err)
	}
	dir := filepath.Join(home, ".config", "nyx")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("self_update: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := config.LoadSelfUpdate("", false, env); err != nil || got {
		t.Errorf("with self_update: false in the default file: %v, %v; want false, nil", got, err)
	}
}

// Setup shows self_update's default as true, and its value as true or false.
func TestSelfUpdate_DefaultTextAndSettingText(t *testing.T) {
	t.Parallel()
	if got := config.DefaultText("self_update"); got != "true" {
		t.Errorf("DefaultText(self_update) = %q, want true", got)
	}
	if got := config.SettingText(config.Settings{SelfUpdate: true}, "self_update"); got != "true" {
		t.Errorf("SettingText of SelfUpdate true = %q, want true", got)
	}
	if got := config.SettingText(config.Settings{SelfUpdate: false}, "self_update"); got != "false" {
		t.Errorf("SettingText of SelfUpdate false = %q, want false", got)
	}
}

// LoadSelfUpdate reports off with every error, so that a caller that misses the error still
// leaves self-update off.
func TestLoadSelfUpdate_ErrorsReportOff(t *testing.T) {
	t.Parallel()
	env := relayEnv(t)
	for name, path := range map[string]string{
		"an invalid value":        writeFile(t, "self_update: maybe\n"),
		"a list":                  writeFile(t, "self_update:\n  - true\n"),
		"an unparseable file":     writeFile(t, "self_update: [\n"),
		"a missing explicit file": filepath.Join(t.TempDir(), "absent.yaml"),
	} {
		if on, err := config.LoadSelfUpdate(path, true, env); err == nil || on {
			t.Errorf("%s: LoadSelfUpdate = %v, %v; want false and an error", name, on, err)
		}
	}
}

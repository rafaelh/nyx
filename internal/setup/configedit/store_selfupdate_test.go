package configedit_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/setup"
)

// self_update is the last row of the Settings tab.
func TestSettingKeys_EndWithSelfUpdate(t *testing.T) {
	t.Parallel()
	if i := slices.Index(setup.SettingKeys, "self_update"); i < 0 || i != len(setup.SettingKeys)-1 {
		t.Errorf("self_update is at %d of SettingKeys %v, want the last", i, setup.SettingKeys)
	}
}

// self_update shows as the loader reads it, true or false however it is spelled, with no problem;
// unset, it shows its default, true, whether or not there is a file.
func TestStore_OpenShowsSelfUpdate(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]setup.Value{
		"self_update: 1\n":         {Text: "true", Set: true, Default: "true"},
		"self_update: TRUE\n":      {Text: "true", Set: true, Default: "true"},
		"self_update: true\n":      {Text: "true", Set: true, Default: "true"},
		"self_update: FALSE\n":     {Text: "false", Set: true, Default: "true"},
		"self_update: 0\n":         {Text: "false", Set: true, Default: "true"},
		"self_update: \"false\"\n": {Text: "false", Set: true, Default: "true"},
		"concurrency: 4\n":         {Default: "true"},
	} {
		w := newWorld(t, &body)
		if got := w.open().Settings["self_update"]; got != want {
			t.Errorf("%q: Settings[self_update] = %+v, want %+v", body, got, want)
		}
	}
	if got, want := newWorld(t, nil).open().Settings["self_update"], (setup.Value{Default: "true"}); got != want {
		t.Errorf("with no file: Settings[self_update] = %+v, want %+v", got, want)
	}
}

// An invalid self_update is marked with recon's message, which names the setting.
func TestStore_OpenMarksAnInvalidSelfUpdate(t *testing.T) {
	t.Parallel()
	body := "self_update: maybe\n"
	w := newWorld(t, &body)
	got := w.open().Settings["self_update"].Problem
	want := messageFor(problems(t, body, w.path, w.opts.Env), "self_update")
	switch {
	case want == "":
		t.Errorf("config.Check has no problem named self_update for %q", body)
	case got != want:
		t.Errorf("self_update problem = %q, want recon's %q", got, want)
	case !strings.Contains(got, "self_update"):
		t.Errorf("self_update problem %q does not name the setting", got)
	}
}

// Setup takes true or false for self_update, and rejects anything else with recon's message.
func TestStore_CheckReadsSelfUpdate(t *testing.T) {
	t.Parallel()
	w := newWorld(t, nil)
	for _, value := range []string{"true", "false"} {
		if got, err := w.store.Check("self_update", value); err != nil || got != value {
			t.Errorf("Check(self_update, %q) = %q, %v", value, got, err)
		}
	}
	_, err := w.store.Check("self_update", "maybe")
	want := messageFor(problems(t, yamlFor("self_update", "maybe"), w.path, w.opts.Env), "self_update")
	switch {
	case want == "":
		t.Error("config.Check has no problem named self_update for maybe")
	case err == nil:
		t.Error("Check(self_update, maybe) accepted it")
	case err.Error() != want:
		t.Errorf("Check(self_update, maybe) = %q, want %q", err.Error(), want)
	}
}

// Turning self_update off in setup saves a file that nyx reads as off.
func TestStore_SaveTurnsSelfUpdateOff(t *testing.T) {
	t.Parallel()
	w := newWorld(t, new("concurrency: 4\n"))
	out := w.save(w.open(), setup.Edits{Set: map[string]string{"self_update": "false"}})
	if got := out.Settings["self_update"]; got.Text != "false" || !got.Set || got.Problem != "" {
		t.Errorf("self_update read back = %+v", got)
	}
	s, err := config.Load(nil, w.path, w.opts.Env)
	if err != nil {
		t.Fatalf("Load of the saved file: %v\n%s", err, w.contents())
	}
	if s.SelfUpdate {
		t.Errorf("Load reads self_update as on from:\n%s", w.contents())
	}
	if on, err := config.LoadSelfUpdate(w.path, false, w.opts.Env); err != nil || on {
		t.Errorf("LoadSelfUpdate of the saved file = %v, %v; want false, nil", on, err)
	}
}

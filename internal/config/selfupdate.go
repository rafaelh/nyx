package config

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/spf13/viper"

	"github.com/rafaelh/nyx/internal/clierr"
)

// The top-level settings of self-update. They are outside the settings table, as no recon flag
// sets them.
const (
	selfUpdateKey     = "self_update"
	selfUpdateRepoKey = "self_update_repo"
)

// DefaultSelfUpdateRepo is the GitHub repository self-update takes releases from when the file
// leaves self_update_repo unset or empty.
const DefaultSelfUpdateRepo = "rafaelh/nyx"

// SelfUpdate holds the settings of nyx's updates of itself in nyx setup and nyx view.
type SelfUpdate struct {
	// Enabled is self_update. It is off unless the file turns it on.
	Enabled bool
	// Repo is self_update_repo, the GitHub repository whose releases nyx installs, as OWNER/NAME.
	Repo string
}

func defaultSelfUpdate() SelfUpdate { return SelfUpdate{Repo: DefaultSelfUpdateRepo} }

// repoPattern is OWNER/NAME in the characters GitHub allows, none of which needs escaping in a URL.
var repoPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,39}/[A-Za-z0-9._-]{1,100}$`)

// LoadSelfUpdate reads only self_update and self_update_repo from the config file at path (the
// default path when explicit is false), as LoadOutputDir reads output_dir. A missing default
// file, or a file without the settings, gives the defaults. An explicit missing file, an
// unreadable or unparseable file, or an invalid value is an error, returned with self-update off
// so that a caller that misses the error still leaves it off.
func LoadSelfUpdate(path string, explicit bool, env Env) (SelfUpdate, error) {
	var probs clierr.Problems
	out := defaultSelfUpdate()
	if v, _ := readYAMLConfig(path, explicit, env, &probs); v != nil {
		for _, key := range []string{selfUpdateKey, selfUpdateRepoKey} {
			if why := shapeValue.problem(v.Get(key)); why != "" {
				probs.Add(key, "", key+": "+why, "")
			}
		}
		out = checkSelfUpdate(v, &probs)
	}
	if err := probs.Err(); err != nil {
		out.Enabled = false
		return out, err
	}
	return out, nil
}

// checkSelfUpdate reads the self-update settings, leaving the default for one that is unset,
// empty or invalid. An invalid value is a problem named by its key. A list or section is left to
// the caller: Load's checkFile reports it as a problem with the whole file, and LoadSelfUpdate
// checks the shapes itself.
func checkSelfUpdate(v *viper.Viper, probs *clierr.Problems) SelfUpdate {
	out := defaultSelfUpdate()
	if text := scalarText(v, selfUpdateKey); text != "" {
		on, err := strconv.ParseBool(text)
		if err != nil {
			probs.Add(selfUpdateKey, text, fmt.Sprintf("%s: invalid value %q: not true or false", selfUpdateKey, text), "")
		}
		out.Enabled = on
	}
	if text := scalarText(v, selfUpdateRepoKey); text != "" {
		if validRepo(text) {
			out.Repo = text
		} else {
			probs.Add(selfUpdateRepoKey, text, fmt.Sprintf("%s: invalid value %q: not a GitHub repository as OWNER/NAME, such as %s",
				selfUpdateRepoKey, text, DefaultSelfUpdateRepo), "")
		}
	}
	return out
}

// scalarText is the trimmed text of the single value at key, or "" when it is unset, a list or a
// section.
func scalarText(v *viper.Viper, key string) string {
	switch val := v.Get(key).(type) {
	case nil, []any, map[string]any:
		return ""
	default:
		return strings.TrimSpace(fmt.Sprint(val))
	}
}

// validRepo reports whether s names a GitHub repository as OWNER/NAME. GitHub allows no
// repository named ".", ".." or with a .git suffix; the first two would also change the path of
// the URLs built from it.
func validRepo(s string) bool {
	_, name, _ := strings.Cut(s, "/")
	return repoPattern.MatchString(s) && name != "." && name != ".." && !strings.HasSuffix(name, ".git")
}

// selfUpdateText is a self-update setting of s as the config file stores it. ok is false for any
// other key.
func selfUpdateText(s SelfUpdate, key string) (text string, ok bool) {
	switch key {
	case selfUpdateKey:
		return strconv.FormatBool(s.Enabled), true
	case selfUpdateRepoKey:
		return s.Repo, true
	}
	return "", false
}

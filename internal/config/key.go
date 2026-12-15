package config

import (
	"fmt"
	"strings"

	"github.com/rafaelh/nyx/internal/clierr"
)

// LoadKey reads the one API key called name (such as "abusech") from the config file at path
// (the default path when explicit is false), by the rules Load uses for keys: it is the file's
// keys.<name>, matched ignoring case, and never an environment variable. A missing default file,
// or a file without the key, gives a blank Secret and no error. An explicit missing file, an
// unreadable or unparseable file, or a keys section or key of the wrong shape is an error. Every
// other setting, including unknown keys and other sources' keys, is ignored. The error is a
// clierr.Problems that quotes no key.
func LoadKey(path string, explicit bool, env Env, name string) (Secret, error) {
	if path == "" && !explicit {
		path = DefaultConfigPath(env)
	}
	var probs clierr.Problems
	v, _ := readYAMLConfig(path, explicit, env, &probs)
	if v == nil {
		return "", probs.Err()
	}
	if section := v.Get("keys"); section != nil {
		if _, ok := section.(map[string]any); !ok {
			probs.Add("config", path, "keys: "+shapeKeys.problem(section), "")
			return "", probs.Err()
		}
	}
	name = strings.ToLower(name)
	val := v.Get("keys." + name)
	if why := shapeValue.problem(val); why != "" {
		probs.Add("config", path, fmt.Sprintf("keys.%s: %s", name, why), "")
		return "", probs.Err()
	}
	if val == nil {
		return "", nil
	}
	return Secret(v.GetString("keys." + name)), nil
}

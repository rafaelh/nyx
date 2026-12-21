package config

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/viper"

	"github.com/rafaelh/nyx/internal/clierr"
)

// selfUpdateKey is the top-level setting that turns self-update off. It is outside the settings
// table, as no recon flag sets it.
const selfUpdateKey = "self_update"

// selfUpdateDefault is self_update when the file leaves it unset or empty.
const selfUpdateDefault = true

// LoadSelfUpdate reads only self_update from the config file at path (the default path when
// explicit is false), as LoadOutputDir reads output_dir. A missing default file, or a file
// without the setting, gives the default, true. An explicit missing file, an unreadable or
// unparseable file, or a value that is not true or false is an error, returned with false so
// that a caller that misses the error still leaves self-update off.
func LoadSelfUpdate(path string, explicit bool, env Env) (bool, error) {
	var probs clierr.Problems
	v, _ := readYAMLConfig(path, explicit, env, &probs)
	if v == nil {
		return len(probs) == 0 && selfUpdateDefault, probs.Err()
	}
	if why := shapeValue.problem(v.Get(selfUpdateKey)); why != "" {
		probs.Add(selfUpdateKey, "", selfUpdateKey+": "+why, "")
		return false, probs.Err()
	}
	return checkSelfUpdate(v, &probs), probs.Err()
}

// checkSelfUpdate reads self_update as an on/off setting, as dns.tcp_only is read, except that
// an unset or empty value is on. A value that is not true or false is a problem and off. A list
// or section is on and is left to the caller: Load's checkFile reports it as a problem with the
// whole file, and LoadSelfUpdate checks its shape first.
func checkSelfUpdate(v *viper.Viper, probs *clierr.Problems) bool {
	var text string
	switch val := v.Get(selfUpdateKey).(type) {
	case nil:
		return selfUpdateDefault
	case bool:
		return val
	case []any, map[string]any:
		return true
	default:
		text = strings.TrimSpace(fmt.Sprint(val))
	}
	if text == "" {
		return selfUpdateDefault
	}
	on, err := strconv.ParseBool(text)
	if err != nil {
		probs.Add(selfUpdateKey, text, fmt.Sprintf("%s: invalid value %q: not true or false", selfUpdateKey, text), "")
		return false
	}
	return on
}

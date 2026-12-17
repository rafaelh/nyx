package config

import (
	"github.com/rafaelh/nyx/internal/clierr"
)

// LoadOutputDir reads only output_dir from the config file at path (the default path when
// explicit is false), checking it and expanding ~ as Load does. A missing default file, or a file
// without the setting, gives the default, the current directory ("."). An explicit missing file,
// an unreadable or unparseable file, or an output_dir that is not a single non-empty value is an
// error. Every other setting, including unknown keys, is ignored.
func LoadOutputDir(path string, explicit bool, env Env) (string, error) {
	sp, _ := lookup("output_dir")
	var s Settings
	sp.kind.setDefault(&s)
	var probs clierr.Problems
	v, _ := readYAMLConfig(path, explicit, env, &probs)
	if v == nil {
		return s.OutputDir, probs.Err()
	}
	if why := sp.kind.shape().problem(v.Get(sp.key)); why != "" {
		probs.Add(sp.key, "", sp.key+": "+why, "")
		return s.OutputDir, probs.Err()
	}
	sp.kind.parse(settingChecker{probs: &probs, v: v, home: env.home()}, sp, &s)
	return s.OutputDir, probs.Err()
}

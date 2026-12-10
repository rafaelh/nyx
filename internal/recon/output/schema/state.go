package schema

import "path/filepath"

// StatePath is the state database of the engagement in dir. The engagement package opens it and
// nyx view looks for it to recognise an engagement, so both read the path from here.
func StatePath(dir string) string { return filepath.Join(dir, ".nyx", "state.db") }

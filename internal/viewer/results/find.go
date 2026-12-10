package results

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// reason is the underlying cause of a file system error, without the path it names.
func reason(err error) error {
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		return pe.Err
	}
	return err
}

// Find looks for results in dir, then in its immediate subdirectories.
func Find(dir string) (Found, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return Found{}, &NotFoundError{Dir: dir, Err: reason(err)}
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		return Found{}, &NotFoundError{Dir: abs, Err: reason(err)}
	}
	if hasStateDB(abs) || holdsKnownFile(abs, entries) {
		return Found{Parent: abs, Dir: abs}, nil
	}
	var choices []string
	for _, e := range entries {
		if !e.IsDir() && e.Type()&fs.ModeSymlink == 0 {
			continue // a file, which ReadDir would only fail on
		}
		// A subdirectory that cannot be listed is skipped, even when it has a state database: its
		// files could not be read.
		sub := filepath.Join(abs, e.Name())
		subEntries, err := os.ReadDir(sub)
		if err != nil {
			continue
		}
		if hasStateDB(sub) || holdsKnownFile(sub, subEntries) {
			choices = append(choices, e.Name())
		}
	}
	switch len(choices) {
	case 0:
		return Found{}, &NotFoundError{Dir: abs}
	case 1:
		return Found{Parent: abs, Dir: filepath.Join(abs, choices[0])}, nil
	}
	return Found{Parent: abs, Choices: choices}, nil
}

// hasStateDB reports whether dir has a state database, a regular file, which is only ever
// stat-ed.
func hasStateDB(dir string) bool {
	return isRegular(schema.StatePath(dir))
}

// holdsKnownFile reports whether dir, listed as entries, has a known output file that is a
// regular file.
func holdsKnownFile(dir string, entries []fs.DirEntry) bool {
	for _, e := range entries {
		if known(e.Name()) && isRegular(filepath.Join(dir, e.Name())) {
			return true
		}
	}
	return false
}

// isRegular reports whether path, with symlinks followed, is a regular file.
func isRegular(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

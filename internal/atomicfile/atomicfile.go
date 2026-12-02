// Package atomicfile replaces a file through a temporary file and a rename, so a reader, or a
// crash, sees the complete old file or the complete new one and never a part of either.
package atomicfile

import (
	"cmp"
	"errors"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/rafaelh/nyx/internal/fault"
)

// Options adjust Write. The zero value writes an owner-only file beside the destination and
// syncs it and its directory to disk.
type Options struct {
	// Perm is the mode a new file is created with, less the umask; 0 means 0o600.
	Perm fs.FileMode
	// KeepPerm gives the new file the permission bits of the file it replaces, if there is one.
	KeepPerm bool
	// TempDir holds the temporary file; "" means the destination's directory. It must be on
	// the destination's file system.
	TempDir string
	// Pattern names the temporary file as os.CreateTemp's pattern does: its last "*" becomes a
	// random string. "" means "." + the destination's name + ".*.tmp".
	Pattern string
	// NoFsync skips syncing the file before the rename and its directory after it.
	NoFsync bool
	// Rename replaces os.Rename, so tests can inject a failure of the final replacement.
	Rename func(oldpath, newpath string) error

	// The fault.Point names reached before any data is written, once half of it is, and once all
	// of it is synced and the rename is next; "" for none. They are for crash tests.
	FaultBeforeWrite, FaultMidWrite, FaultBeforeRename string
}

// Write replaces path with data. On failure path is unchanged and the temporary file removed.
func Write(path string, data []byte, o Options) (err error) {
	dir := cmp.Or(o.TempDir, filepath.Dir(path))
	perm := o.Perm
	if perm == 0 {
		perm = 0o600
	}
	f, err := createTemp(dir, cmp.Or(o.Pattern, "."+filepath.Base(path)+".*.tmp"), perm)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close() // a second close after the deliberate one is harmless
			_ = os.Remove(f.Name())
		}
	}()
	point(o.FaultBeforeWrite)
	half := len(data) / 2
	if _, err = f.Write(data[:half]); err != nil {
		return err
	}
	point(o.FaultMidWrite)
	if _, err = f.Write(data[half:]); err != nil {
		return err
	}
	if o.KeepPerm {
		if fi, serr := os.Stat(path); serr == nil {
			if err = f.Chmod(fi.Mode().Perm()); err != nil {
				return err
			}
		}
	}
	if !o.NoFsync {
		if err = f.Sync(); err != nil {
			return err
		}
	}
	if err = f.Close(); err != nil {
		return err
	}
	point(o.FaultBeforeRename)
	rename := os.Rename
	if o.Rename != nil {
		rename = o.Rename
	}
	if err = rename(f.Name(), path); err != nil {
		return err
	}
	if !o.NoFsync {
		syncDir(filepath.Dir(path))
	}
	return nil
}

// createTemp is os.CreateTemp with the mode given, as os.CreateTemp always uses 0o600.
func createTemp(dir, pattern string, perm fs.FileMode) (*os.File, error) {
	prefix, suffix, found := strings.CutLast(pattern, "*")
	if !found {
		prefix, suffix = pattern, ""
	}
	for range 10000 {
		name := filepath.Join(dir, prefix+strconv.FormatUint(rand.Uint64(), 36)+suffix)
		f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, perm)
		if !errors.Is(err, fs.ErrExist) {
			return f, err
		}
	}
	return nil, &os.PathError{Op: "createtemp", Path: filepath.Join(dir, pattern), Err: fs.ErrExist}
}

// syncDir syncs the rename to disk, best effort.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func point(name string) {
	if name != "" {
		fault.Point(name)
	}
}

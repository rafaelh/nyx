package configedit

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/rafaelh/nyx/internal/atomicfile"
	"github.com/rafaelh/nyx/internal/config"
)

// maxLinkHops bounds symlink resolution at the Linux kernel's 40-hop limit.
const maxLinkHops = 40

// errTooManyLinks uses standard symlink-loop wording.
var errTooManyLinks = errors.New("too many levels of symbolic links")

// SaveOptions supplies file-operation hooks for tests.
type SaveOptions struct {
	// NoFsync avoids costly macOS drive-cache flushes in tests.
	NoFsync bool
	// Rename injects final-replacement failures; nil uses os.Rename.
	Rename func(oldpath, newpath string) error
}

// SaveError preserves the original config path and failure cause.
type SaveError struct {
	Path string
	Err  error
}

func (e *SaveError) Error() string { return "cannot save " + e.Path + ": " + config.ErrorText(e.Err) }
func (e *SaveError) Unwrap() error { return e.Err }

// Reason omits the path for UIs displaying it separately.
func (e *SaveError) Reason() string { return config.ErrorText(e.Err) }

// Save atomically replaces a config file so crashes leave a complete old or new file. Symlinks
// are followed, including dangling links, without replacing the link. Created directories and
// the saved file are owner-only; existing broad file permissions are tightened. Failures leave
// the file unchanged and remove temporary files.
func Save(path string, data []byte, opts SaveOptions) (err error) {
	defer func() {
		if err != nil {
			err = &SaveError{Path: path, Err: err}
		}
	}()
	target, err := resolveLinks(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return atomicfile.Write(target, data, atomicfile.Options{
		NoFsync: opts.NoFsync, Rename: opts.Rename, FaultBeforeWrite: "in-config-save",
	})
}

// resolveLinks follows symlinks relative to each link's directory. A dangling link resolves to
// its intended target path.
func resolveLinks(path string) (string, error) {
	for hops := 0; ; hops++ {
		fi, err := os.Lstat(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return path, nil
		case err != nil:
			return "", err
		case fi.Mode()&os.ModeSymlink == 0:
			return path, nil
		case hops >= maxLinkHops:
			return "", &os.PathError{Op: "readlink", Path: path, Err: errTooManyLinks}
		}
		dest, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(dest) {
			// Resolve the link's directory as the kernel does, so a ".." in dest climbs from
			// where the link really is rather than from a symlinked directory's name.
			dir, err := filepath.EvalSymlinks(filepath.Dir(path))
			if err != nil {
				return "", err
			}
			dest = filepath.Join(dir, dest)
		}
		path = dest
	}
}

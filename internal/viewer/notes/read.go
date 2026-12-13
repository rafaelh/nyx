package notes

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// Read reads notes.md in dir. It gives the notes it could read and the error that stopped the
// file being read, else the first problem in its text. A folder with no notes.md has no notes and
// no error. A notes.md that is not a regular file is not opened, as opening a named pipe waits
// for a writer. It reads the file every time and keeps nothing.
func Read(dir string) (File, error) {
	data, err := readFile(filepath.Join(dir, FileName))
	if errors.Is(err, errNotRegular) {
		return File{}, err
	}
	if err != nil {
		return File{}, errors.New("cannot read " + FileName + ": " + sanitize.Line(reason(err).Error()))
	}
	f := Parse(data)
	return f, f.Err()
}

// errNotRegular refuses a notes.md that is not a regular file.
var errNotRegular = errors.New("cannot read " + FileName + ": not a regular file")

// readFile reads the notes file at path: nil when there is none, and errNotRegular, without
// opening it, when it is not a regular file, as opening a named pipe waits for a writer.
func readFile(path string) ([]byte, error) {
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		return nil, errNotRegular
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// reason is the error without the operation and path that *fs.PathError adds.
func reason(err error) error {
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		return pe.Err
	}
	return err
}

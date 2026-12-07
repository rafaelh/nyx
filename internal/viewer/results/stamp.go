package results

import (
	"context"
	"encoding/binary"
	"hash"
	"hash/fnv"
	"os"
	"path/filepath"
	"strconv"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// Stamp sums up the files Read would read in dir, notes.md included: their names, sizes,
// modification times and modes. It changes when one of them is written, appears or goes, without
// reading any of them. A temporary file of a save of notes.md is none of them.
func Stamp(ctx context.Context, dir string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	order, err := list(dir)
	if err != nil {
		return "", err
	}
	h := fnv.New64a()
	var n [8]byte
	for _, files := range order {
		for _, name := range files {
			stampFile(h, dir, name, n[:0])
		}
	}
	stampFile(h, dir, notes.FileName, n[:0])
	return strconv.FormatUint(h.Sum64(), 16), nil
}

// stampFile adds the name, size, modification time and mode of the file called name in dir to h,
// or that it is gone, using buf as scratch space.
func stampFile(h hash.Hash64, dir, name string, buf []byte) {
	h.Write([]byte(name))
	h.Write([]byte{0})
	info, err := os.Stat(filepath.Join(dir, name))
	if err != nil {
		h.Write([]byte{1}) // gone since it was listed, or never there
		return
	}
	h.Write(binary.LittleEndian.AppendUint64(buf, uint64(info.Size())))
	h.Write(binary.LittleEndian.AppendUint64(buf, uint64(info.ModTime().UnixNano())))
	// A file made readable again changes only its mode.
	h.Write(binary.LittleEndian.AppendUint32(buf, uint32(info.Mode())))
}

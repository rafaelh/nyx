package results

import (
	"context"
	"encoding/binary"
	"hash/fnv"
	"os"
	"path/filepath"
	"strconv"
)

// Stamp sums up the files Read would read in dir: their names, sizes and modification times. It
// changes when one of them is written, appears or goes, without reading any of them.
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
			h.Write([]byte(name))
			h.Write([]byte{0})
			info, err := os.Stat(filepath.Join(dir, name))
			if err != nil {
				h.Write([]byte{1}) // gone since it was listed
				continue
			}
			h.Write(binary.LittleEndian.AppendUint64(n[:0], uint64(info.Size())))
			h.Write(binary.LittleEndian.AppendUint64(n[:0], uint64(info.ModTime().UnixNano())))
			// A file made readable again changes only its mode.
			h.Write(binary.LittleEndian.AppendUint32(n[:0], uint32(info.Mode())))
		}
	}
	return strconv.FormatUint(h.Sum64(), 16), nil
}

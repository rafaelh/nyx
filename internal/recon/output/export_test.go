package output

import "github.com/rafaelh/nyx/internal/recon/output/schema"

// Render renders files once through a new Writer.
func Render(dir string, files []File, snap Snapshot, fsync bool) error {
	return NewWriter(dir, fsync).Render(files, snap)
}

// BindCells exposes bindCells.
var BindCells = bindCells

// CodeMentionRows lists code mentions with cells in f's column order.
func CodeMentionRows(f schema.File) func(Snapshot) []Row {
	return func(s Snapshot) []Row { return codeMentionRowsIn(f, s) }
}

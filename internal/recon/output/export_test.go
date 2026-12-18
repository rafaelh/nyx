package output

// Render renders files once through a new Writer.
func Render(dir string, files []File, snap Snapshot, fsync bool) error {
	return NewWriter(dir, fsync).Render(files, snap)
}

// BindCells exposes bindCells.
var BindCells = bindCells

// CodeMentionRows exposes codeMentionRows.
var CodeMentionRows = codeMentionRows

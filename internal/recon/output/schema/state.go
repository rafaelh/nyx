package schema

import "path/filepath"

// StatePath is the state database of the engagement in dir. The engagement package opens it and
// nyx view looks for it to recognise an engagement, so both read the path from here.
func StatePath(dir string) string { return filepath.Join(dir, ".nyx", "state.db") }

// RunFile is the file in an engagement directory that names the run that last wrote the other
// files, and when. It is not one of the Files: nyx view leaves it out of its tabs.
const RunFile = "run.txt"

// RunFileDoc describes RunFile, which nyx help files shows.
const RunFileDoc = "The run that last wrote the files in this directory, one \"name: value\" line each: run, its " +
	"number as nyx recon changes gives it; started, when that run started; and written, when it last wrote " +
	"the files. The files show what nyx had recorded at that time, so files from an earlier run than the last " +
	"have not caught up with it yet."

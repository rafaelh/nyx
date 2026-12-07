package engagement

import (
	"path/filepath"

	"github.com/rafaelh/nyx/internal/flock"
)

// runningPath is the file Open locks for the length of a run.
func runningPath(dir string) string { return filepath.Join(dir, ".nyx", "running") }

// Running reports whether a recon run holds the engagement in dir: whether another process holds
// the run lock on .nyx/running, which Open takes for the run. It creates and locks nothing, so it
// never delays or blocks a run. A missing directory or lock file means no run is in progress.
func Running(dir string) (bool, error) {
	return flock.RunHeld(runningPath(dir))
}

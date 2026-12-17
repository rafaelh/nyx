package query

import "github.com/rafaelh/nyx/internal/recon/store"

// The statuses of the last run. They are stable: the JSON output carries them.
const (
	StatusInProgress   = "in-progress"
	StatusCompleted    = "completed"
	StatusDidNotFinish = "did-not-finish"
	StatusUnknown      = "unknown"
)

// RunInfo is the last run's id, recorded times and status. A time never recorded is nil, and so
// is the id of a run the change log has not numbered.
type RunInfo struct {
	ID      *int64  `json:"id"`
	Started *string `json:"started"`
	Ended   *string `json:"ended"`
	Status  string  `json:"status"`
}

// newRunInfo reads a run's status from what it recorded and whether a run holds the engagement
// now: in progress while the run lock is held; otherwise did not finish when the run is marked
// unfinished, completed when a start was recorded, and unknown when neither was.
func newRunInfo(rec store.RunRecord, held bool) RunInfo {
	info := RunInfo{Started: textOrNil(rec.Started), Ended: textOrNil(rec.Ended)}
	if rec.ID != 0 {
		info.ID = &rec.ID
	}
	switch {
	case held:
		info.Status = StatusInProgress
	case rec.Unfinished:
		info.Status = StatusDidNotFinish
	case rec.Started != "":
		info.Status = StatusCompleted
	default:
		info.Status = StatusUnknown
	}
	return info
}

func textOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// FilesInfo names the run that last wrote the output files, and when: the files show what nyx had
// recorded then, while a query answers from what it has recorded now.
type FilesInfo struct {
	// Run is the run's id in the change log, and Started its start.
	Run     int64  `json:"run"`
	Started string `json:"started"`
	// Written is when the run last wrote the files.
	Written string `json:"written"`
	// Behind is whether a later run has started and has not written the files yet, so they do
	// not show what it has recorded.
	Behind bool `json:"behind"`
}

// newFilesInfo reads which run last wrote the output files, or nil when no run recorded it.
func newFilesInfo(rec store.RunRecord) *FilesInfo {
	if rec.Output == nil {
		return nil
	}
	o := rec.Output
	return &FilesInfo{Run: o.Run, Started: o.Started, Written: o.Written, Behind: rec.ID > o.Run}
}

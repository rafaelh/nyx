package query

import "github.com/rafaelh/nyx/internal/recon/store"

// The statuses of the last run. They are stable: the JSON output carries them.
const (
	StatusInProgress   = "in-progress"
	StatusCompleted    = "completed"
	StatusDidNotFinish = "did-not-finish"
	StatusUnknown      = "unknown"
)

// RunInfo is the last run's recorded times and status. A time never recorded is nil.
type RunInfo struct {
	Started *string `json:"started"`
	Ended   *string `json:"ended"`
	Status  string  `json:"status"`
}

// newRunInfo reads a run's status from what it recorded and whether a run holds the engagement
// now: in progress while the run lock is held; otherwise did not finish when the run is marked
// unfinished, completed when a start was recorded, and unknown when neither was.
func newRunInfo(rec store.RunRecord, held bool) RunInfo {
	info := RunInfo{Started: textOrNil(rec.Started), Ended: textOrNil(rec.Ended)}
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

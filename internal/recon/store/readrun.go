package store

import "encoding/json"

// RunRecord is what the last run recorded about itself, as a reader sees it. A time or the
// settings an engagement never recorded are "" and nil: an engagement from before runs recorded
// them has none.
type RunRecord struct {
	// ID is the last run's id in the change log, or 0 when none is logged.
	ID int64
	// Started and Ended are RFC 3339 times in UTC, or "".
	Started, Ended string
	// Settings are the settings the run recorded that change what it contacts, or nil.
	Settings *RunSettings
	// Unfinished is whether the last run started did not finish.
	Unfinished bool
	// Output names the run that last wrote the output files, or is nil when none recorded it.
	Output *OutputStamp
}

// RunInfo reads the last run's id, recorded start, end and settings, whether it is unfinished and
// which run last wrote the output files, from this reader's snapshot. Settings or an output stamp
// that cannot be decoded read as not recorded.
func (rd Reader) RunInfo() (RunRecord, error) {
	var out RunRecord
	var err error
	if out.Started, _, err = rd.Meta(metaRunStartedAt); err != nil {
		return RunRecord{}, err
	}
	if out.Ended, _, err = rd.Meta(metaRunEndedAt); err != nil {
		return RunRecord{}, err
	}
	if _, out.Unfinished, err = rd.Meta(metaRunUnfinished); err != nil {
		return RunRecord{}, err
	}
	raw, found, err := rd.Meta(metaRunSettings)
	if err != nil {
		return RunRecord{}, err
	}
	if found {
		var s RunSettings
		if json.Unmarshal([]byte(raw), &s) == nil {
			out.Settings = &s
		}
	}
	if raw, found, err = rd.Meta(metaOutput); err != nil {
		return RunRecord{}, err
	}
	if found {
		var o OutputStamp
		if json.Unmarshal([]byte(raw), &o) == nil && o.Run > 0 {
			out.Output = &o
		}
	}
	if out.ID, err = rd.lastRunID(); err != nil {
		return RunRecord{}, err
	}
	return out, nil
}

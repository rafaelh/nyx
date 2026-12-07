package store

import "encoding/json"

// RunRecord is what the last run recorded about itself, as a reader sees it. A time or the
// settings an engagement never recorded are "" and nil: an engagement from before runs recorded
// them has none.
type RunRecord struct {
	// Started and Ended are RFC 3339 times in UTC, or "".
	Started, Ended string
	// Settings are the settings the run recorded that change what it contacts, or nil.
	Settings *RunSettings
	// Unfinished is whether the last run started did not finish.
	Unfinished bool
}

// RunInfo reads the last run's recorded start, end and settings, and whether it is unfinished,
// from this reader's snapshot. Settings that cannot be decoded read as not recorded.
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
	return out, nil
}

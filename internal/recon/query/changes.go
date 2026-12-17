package query

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// Since selects the logged runs whose changes a ChangeList combines: those after run Run, or those
// started on or after Date (YYYY-MM-DD, UTC). The zero Since selects the last run.
type Since struct {
	Run  int64
	Date string
}

// ParseSince reads a --since value: a run number from 1, or a date as YYYY-MM-DD.
func ParseSince(s string) (Since, error) {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n < 1 {
			return Since{}, errors.New("a run number starts at 1")
		}
		return Since{Run: n}, nil
	}
	if _, err := time.Parse(time.DateOnly, s); err != nil {
		return Since{}, errors.New("give a run number, such as 3, or a date as YYYY-MM-DD")
	}
	return Since{Date: s}, nil
}

// LoggedRun is one run of the change log as the changes command reports it.
type LoggedRun struct {
	Run     int64  `json:"run"`
	Started string `json:"started"`
	// Baseline is whether the run had earlier output to compare with.
	Baseline bool `json:"baseline"`
}

// NetChange is one output entry that differs between the output before the runs combined and the
// output after them. Scope and severity are those the entry last had while shown.
type NetChange struct {
	Change   string `json:"change"`
	Kind     string `json:"kind"`
	Key      string `json:"key"`
	Scope    string `json:"scope"`
	Severity string `json:"severity"`
}

// ChangeList is what changed over a range of logged runs.
type ChangeList struct {
	// Since is the --since value as given, or "" for the last run.
	Since string `json:"since"`
	// Runs are the runs combined, oldest first; Log is every logged run.
	Runs []LoggedRun `json:"runs"`
	Log  []LoggedRun `json:"log"`
	// Changes are sorted new, returned and gone, then by kind and key.
	Changes []NetChange `json:"changes"`
	// Note says why there is nothing to compare, or where the comparison starts when that is not
	// where it was asked to. It is "" otherwise.
	Note string `json:"note"`
}

// UnknownRunError is a --since run the change log does not hold.
type UnknownRunError struct {
	Run       int64
	Available string // the runs it holds, such as "runs 1 to 4", or "no runs"
}

func (e *UnknownRunError) Error() string {
	return fmt.Sprintf("run %d is not in the change log, which holds %s", e.Run, e.Available)
}

// Changes combines the changes of the logged runs since selects. Each run's changes are from the
// output the run before it left, so an entry's first change in the range says whether it was
// shown before the range and its last whether it is shown after: one shown before and after, or
// neither, is no change, however often it went and came back. An entry absent before is new or
// returned as it first was in the range.
func Changes(runs []store.LoggedRun, since Since, given string) (*ChangeList, error) {
	l := &ChangeList{Since: given, Runs: []LoggedRun{}, Log: make([]LoggedRun, 0, len(runs)), Changes: []NetChange{}}
	for _, r := range runs {
		l.Log = append(l.Log, LoggedRun{Run: r.ID, Started: r.Started, Baseline: r.Baseline})
	}
	if len(runs) == 0 {
		if since.Run != 0 {
			return nil, &UnknownRunError{Run: since.Run, Available: "no runs"}
		}
		l.Note = "no run has logged its changes: runs log them from this version of nyx on, so the next run is the first to compare"
		return l, nil
	}
	from, err := firstIncluded(runs, since)
	if err != nil {
		return nil, err
	}
	if from == len(runs) {
		l.Note = "no run has started since " + sinceText(since)
		return l, nil
	}
	sel := runs[from:]
	type span struct{ first, last store.LoggedChange }
	byKey := map[[2]string]*span{}
	for _, r := range sel {
		l.Runs = append(l.Runs, LoggedRun{Run: r.ID, Started: r.Started, Baseline: r.Baseline})
		for _, c := range r.Changes {
			k := [2]string{c.Kind, c.Key}
			if s := byKey[k]; s != nil {
				s.last = c
			} else {
				byKey[k] = &span{first: c, last: c}
			}
		}
	}
	for _, s := range byKey {
		before, after := s.first.Change == output.ChangeGone, s.last.Change != output.ChangeGone
		if before == after {
			continue
		}
		change := s.first.Change
		if before {
			change = output.ChangeGone
		}
		l.Changes = append(l.Changes, NetChange{Change: change, Kind: s.last.Kind, Key: s.last.Key, Scope: s.last.Scope, Severity: s.last.Severity})
	}
	slices.SortFunc(l.Changes, func(a, b NetChange) int {
		return output.CompareChanges(output.Change{Change: a.Change, Kind: a.Kind, Key: a.Key}, output.Change{Change: b.Change, Kind: b.Kind, Key: b.Key})
	})
	l.Note = startNote(runs, from, since)
	return l, nil
}

// firstIncluded is the index of the first run since selects, len(runs) when it selects none.
func firstIncluded(runs []store.LoggedRun, since Since) (int, error) {
	switch {
	case since.Run != 0:
		i, found := slices.BinarySearchFunc(runs, since.Run, func(r store.LoggedRun, id int64) int { return cmp.Compare(r.ID, id) })
		if !found {
			return 0, &UnknownRunError{Run: since.Run, Available: fmt.Sprintf("runs %d to %d", runs[0].ID, runs[len(runs)-1].ID)}
		}
		return i + 1, nil
	case since.Date != "":
		if i := slices.IndexFunc(runs, func(r store.LoggedRun) bool { return startDate(r) >= since.Date }); i >= 0 {
			return i, nil
		}
		return len(runs), nil
	}
	return len(runs) - 1, nil
}

// startNote says where the comparison starts when that is not where it was asked to: at the end of
// a first run, which had nothing to compare with, or at the start of the log, when the runs before
// it, which kept no log, may have started since the date asked for.
func startNote(runs []store.LoggedRun, from int, since Since) string {
	first := runs[from]
	switch {
	case !first.Baseline && from == len(runs)-1:
		return fmt.Sprintf("run %d was the engagement's first, so it had nothing to compare with", first.ID)
	case !first.Baseline:
		return fmt.Sprintf("run %d was the engagement's first, so these are the changes since its output", first.ID)
	case from == 0 && since.Date != "" && since.Date < startDate(first):
		return fmt.Sprintf("the change log starts at run %d on %s; changes before then were not logged", first.ID, startDate(first))
	}
	return ""
}

// startDate is the UTC date a run started.
func startDate(r store.LoggedRun) string {
	if len(r.Started) < len(time.DateOnly) {
		return r.Started
	}
	return r.Started[:len(time.DateOnly)]
}

// sinceText names what since selects from, for a note.
func sinceText(since Since) string {
	if since.Run != 0 {
		return fmt.Sprintf("run %d", since.Run)
	}
	return since.Date
}

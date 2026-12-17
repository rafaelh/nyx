package store

import (
	"database/sql"
	"encoding/json"
	"time"
)

// Metadata keys for the last run's recorded info. An engagement from before they existed has none
// of them, and reads as having unknown run times and settings.
const (
	metaRunStartedAt = "run_started_at"
	metaRunEndedAt   = "run_ended_at"
	metaRunSettings  = "run_settings"
	metaOutput       = "output"
)

// OutputStamp names the run that last wrote the output files, as JSON under the output metadata
// key. The files show what the store held at Written.
type OutputStamp struct {
	// Run is the run's id in the change log, and Started its start.
	Run     int64  `json:"run"`
	Started string `json:"started"`
	// Written is when the run last wrote the files, RFC 3339 in UTC.
	Written string `json:"written"`
}

// StampOutput records that the files were written as o says.
func (s *Store) StampOutput(o OutputStamp) error {
	raw, err := json.Marshal(o)
	if err != nil {
		return err
	}
	return s.update(func(tx *sql.Tx) (changes, error) {
		_, err := tx.Exec(setMetaSQL, metaOutput, string(raw))
		return nil, err
	})
}

// RunSettings are the settings that change what a run contacts, recorded as JSON under the
// run_settings metadata key.
type RunSettings struct {
	Ports []int    `json:"ports"`
	Skip  []string `json:"skip"`
}

// StartRunWith marks a run as unfinished and each procedure in refresh as due a refresh. In the
// same transaction it records the run's start, as StartRunKeeping does.
func (s *Store) StartRunWith(refresh []string, settings RunSettings) error {
	return s.startRun(settings, func(tx *sql.Tx) error {
		if _, err := tx.Exec(setMetaSQL, metaRunUnfinished, s.today()); err != nil {
			return err
		}
		for _, p := range refresh {
			if _, err := tx.Exec(setMetaSQL, metaRefresh+p, s.today()); err != nil {
				return err
			}
		}
		return nil
	})
}

// StartRunKeeping records the run's start time (run_started_at, RFC 3339 in UTC) and settings
// (run_settings), and deletes the previous run's end time (run_ended_at). It leaves the refresh
// bookkeeping as the last run left it: whether that run finished, the refresh marks and the
// backlog. A run that performs only a few named jobs, such as nyx recon verify, starts this way
// and does not call FinishRun, so the next plain run refreshes or continues as it would have.
func (s *Store) StartRunKeeping(settings RunSettings) error {
	return s.startRun(settings, func(*sql.Tx) error { return nil })
}

// startRun records the run's start and settings, after mark has marked what the run is due.
func (s *Store) startRun(settings RunSettings, mark func(*sql.Tx) error) error {
	// A run with no ports or skip list records empty lists, not null.
	if settings.Ports == nil {
		settings.Ports = []int{}
	}
	if settings.Skip == nil {
		settings.Skip = []string{}
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	return s.update(func(tx *sql.Tx) (changes, error) {
		if err := mark(tx); err != nil {
			return nil, err
		}
		if _, err := tx.Exec("DELETE FROM meta WHERE key=?", metaRunEndedAt); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(setMetaSQL, metaRunStartedAt, s.runTime()); err != nil {
			return nil, err
		}
		_, err := tx.Exec(setMetaSQL, metaRunSettings, string(raw))
		return nil, err
	})
}

// EndRun records the time the run ended (run_ended_at, RFC 3339 in UTC). It leaves the run
// unfinished until FinishRun, so a run cut short still reads as not finished.
func (s *Store) EndRun() error {
	return s.update(func(tx *sql.Tx) (changes, error) {
		_, err := tx.Exec(setMetaSQL, metaRunEndedAt, s.runTime())
		return nil, err
	})
}

// runTime is the clock's time as RFC 3339 in UTC.
func (s *Store) runTime() string { return s.clock().UTC().Format(time.RFC3339) }

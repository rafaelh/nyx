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
)

// RunSettings are the settings that change what a run contacts, recorded as JSON under the
// run_settings metadata key.
type RunSettings struct {
	Ports []int    `json:"ports"`
	Skip  []string `json:"skip"`
}

// StartRunWith marks a run as unfinished and each procedure in refresh as due a refresh. In the
// same transaction it records the run's start time (run_started_at, RFC 3339 in UTC) and
// settings (run_settings), and deletes the previous run's end time (run_ended_at).
func (s *Store) StartRunWith(refresh []string, settings RunSettings) error {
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
	return s.update(func(tx *sql.Tx) (map[string]bool, error) {
		if _, err := tx.Exec(setMetaSQL, metaRunUnfinished, s.today()); err != nil {
			return nil, err
		}
		for _, p := range refresh {
			if _, err := tx.Exec(setMetaSQL, metaRefresh+p, s.today()); err != nil {
				return nil, err
			}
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
	return s.update(func(tx *sql.Tx) (map[string]bool, error) {
		_, err := tx.Exec(setMetaSQL, metaRunEndedAt, s.runTime())
		return nil, err
	})
}

// runTime is the clock's time as RFC 3339 in UTC.
func (s *Store) runTime() string { return s.clock().UTC().Format(time.RFC3339) }

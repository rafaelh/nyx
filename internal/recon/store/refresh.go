package store

import (
	"database/sql"
	"strings"
)

// Metadata keys for refresh bookkeeping. A run is unfinished from StartRun until FinishRun, so
// the next run continues it rather than starting a new refresh. A procedure is due a refresh
// from StartRun until its first job pass of a run calls Refresh. A procedure has a backlog when
// the last finished run deferred or abandoned some of its jobs.
const (
	metaRunUnfinished = "run_unfinished"
	metaRefresh       = "refresh:"
	metaBacklog       = "backlog:"
)

// RunUnfinished reports whether the last run started on this engagement did not finish.
func (s *Store) RunUnfinished() (bool, error) {
	_, found, err := s.Meta(metaRunUnfinished)
	return found, err
}

// StartRun marks a run as unfinished and each procedure in refresh as due a refresh.
func (s *Store) StartRun(refresh []string) error {
	return s.update(func(tx *sql.Tx) (map[string]bool, error) {
		if _, err := tx.Exec(setMetaSQL, metaRunUnfinished, s.today()); err != nil {
			return nil, err
		}
		for _, p := range refresh {
			if _, err := tx.Exec(setMetaSQL, metaRefresh+p, s.today()); err != nil {
				return nil, err
			}
		}
		return nil, nil
	})
}

// RefreshDue reports whether procedure is due a refresh.
func (s *Store) RefreshDue(procedure string) (bool, error) {
	_, found, err := s.Meta(metaRefresh + procedure)
	return found, err
}

// Backlog lists the procedures the last finished run left jobs for.
func (s *Store) Backlog() ([]string, error) {
	return s.metaSuffixes(metaBacklog)
}

// Refresh clears procedure's refresh mark and removes the completion markers of its jobs
// completed before the date before, or of all its jobs when before is empty. If it removed any,
// it marks the procedure for a redo sweep, as Redo does.
func (s *Store) Refresh(procedure, before string) error {
	return s.update(func(tx *sql.Tx) (map[string]bool, error) {
		if _, err := tx.Exec("DELETE FROM meta WHERE key=?", metaRefresh+procedure); err != nil {
			return nil, err
		}
		q, args := "DELETE FROM jobs WHERE procedure=?", []any{procedure}
		if before != "" {
			q, args = q+" AND completed_at<?", append(args, before)
		}
		res, err := tx.Exec(q, args...)
		if err != nil {
			return nil, err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return nil, err
		}
		return s.markRedo(tx, procedure)
	})
}

// KeepEarlier clears procedure's refresh mark without removing the completion markers of its jobs,
// and reports whether it has any.
func (s *Store) KeepEarlier(procedure string) (bool, error) {
	var kept bool
	err := s.update(func(tx *sql.Tx) (map[string]bool, error) {
		if _, err := tx.Exec("DELETE FROM meta WHERE key=?", metaRefresh+procedure); err != nil {
			return nil, err
		}
		return nil, tx.QueryRow("SELECT EXISTS(SELECT 1 FROM jobs WHERE procedure=?)", procedure).Scan(&kept)
	})
	return kept, err
}

// FinishRun clears the unfinished mark and every refresh mark, and records backlog as the
// procedures with jobs left over.
func (s *Store) FinishRun(backlog []string) error {
	return s.update(func(tx *sql.Tx) (map[string]bool, error) {
		_, err := tx.Exec("DELETE FROM meta WHERE key=? OR key LIKE ? OR key LIKE ?",
			metaRunUnfinished, metaRefresh+"%", metaBacklog+"%")
		if err != nil {
			return nil, err
		}
		for _, p := range backlog {
			if _, err := tx.Exec(setMetaSQL, metaBacklog+p, s.today()); err != nil {
				return nil, err
			}
		}
		return nil, nil
	})
}

// metaSuffixes lists, in order, what follows prefix in the metadata keys that start with it.
func (s *Store) metaSuffixes(prefix string) ([]string, error) {
	keys, err := queryAll(s.db, scanString, "SELECT key FROM meta WHERE key LIKE ? ORDER BY key", prefix+"%")
	for i, k := range keys {
		keys[i] = strings.TrimPrefix(k, prefix)
	}
	return keys, err
}

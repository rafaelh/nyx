package store

import (
	"cmp"
	"database/sql"
	"slices"
)

// runLogSchema keeps the changes each run reported, so that nyx recon changes can list them
// later, across several runs. Opening an older engagement creates the tables, so it has no runs
// logged from before then.
const runLogSchema = `
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, started_at TEXT NOT NULL, baseline INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS run_changes(run INTEGER NOT NULL, change TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL,
                                       scope TEXT NOT NULL, severity TEXT NOT NULL, PRIMARY KEY(run, kind, key));
`

// LoggedChange is one change a run reported: a changes.csv row without the record's dates.
type LoggedChange struct{ Change, Kind, Key, Scope, Severity string }

// LoggedRun is one run in the change log.
type LoggedRun struct {
	// ID numbers the runs from 1, in the order they started.
	ID int64
	// Started is the run's start, RFC 3339 in UTC.
	Started string
	// Baseline is whether the run had earlier output to compare with. A first run has none,
	// and reports no changes.
	Baseline bool
	// Changes are the changes from the run's baseline at its last render, sorted by kind and key.
	Changes []LoggedChange
}

// RunLog names the logged run whose changes a save replaces. A zero Run logs nothing.
type RunLog struct {
	Run     int64
	Changes []LoggedChange
}

func (l RunLog) equal(o RunLog) bool { return l.Run == o.Run && slices.Equal(l.Changes, o.Changes) }

// LogRun adds a run that starts now to the change log and returns its id. baseline says whether
// the run has earlier output to compare with.
func (s *Store) LogRun(baseline bool) (int64, error) {
	var id int64
	err := s.update(func(tx *sql.Tx) (changes, error) {
		res, err := tx.Exec("INSERT INTO runs(started_at,baseline) VALUES(?,?)", s.runTime(), baseline)
		if err != nil {
			return nil, err
		}
		id, err = res.LastInsertId()
		return nil, err
	})
	return id, err
}

// writeRunLog replaces the changes logged for l.Run.
func writeRunLog(tx *sql.Tx, l RunLog) error {
	if l.Run == 0 {
		return nil
	}
	if _, err := tx.Exec("DELETE FROM run_changes WHERE run=?", l.Run); err != nil {
		return err
	}
	if len(l.Changes) == 0 {
		return nil
	}
	ins, err := tx.Prepare("INSERT OR REPLACE INTO run_changes(run,change,kind,key,scope,severity) VALUES(?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer ins.Close()
	for _, c := range l.Changes {
		if _, err := ins.Exec(l.Run, c.Change, c.Kind, c.Key, c.Scope, c.Severity); err != nil {
			return err
		}
	}
	return nil
}

// Runs reads the change log, oldest run first. An engagement no run has logged to, including
// one whose state predates the log and has not been opened for writing since, has none.
func (rd Reader) Runs() ([]LoggedRun, error) {
	names, err := queryAll(rd.q, scanString, "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('runs','run_changes')")
	if err != nil || len(names) < 2 {
		return nil, err
	}
	runs, err := queryAll(rd.q, func(r *sql.Rows) (l LoggedRun, err error) {
		err = r.Scan(&l.ID, &l.Started, &l.Baseline)
		return l, err
	}, "SELECT id,started_at,baseline FROM runs ORDER BY id")
	if err != nil || len(runs) == 0 {
		return nil, err
	}
	type row struct {
		run int64
		c   LoggedChange
	}
	rows, err := queryAll(rd.q, func(r *sql.Rows) (x row, err error) {
		err = r.Scan(&x.run, &x.c.Change, &x.c.Kind, &x.c.Key, &x.c.Scope, &x.c.Severity)
		return x, err
	}, "SELECT run,change,kind,key,scope,severity FROM run_changes ORDER BY run,kind,key")
	if err != nil {
		return nil, err
	}
	for _, x := range rows {
		i, found := slices.BinarySearchFunc(runs, x.run, func(l LoggedRun, id int64) int { return cmp.Compare(l.ID, id) })
		if found {
			runs[i].Changes = append(runs[i].Changes, x.c)
		}
	}
	return runs, nil
}

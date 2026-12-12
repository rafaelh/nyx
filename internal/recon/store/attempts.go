package store

import (
	"bytes"
	"cmp"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/rafaelh/nyx/internal/egress"
)

// An attempt is one run of a job that ended in Complete or CompleteKeeping. Its requests are
// stored once, as a JSON array, and each observation the job wrote refers to them by the attempt's
// ID. An observation without an attempt was stored by a version of nyx that did not record them,
// or is an analysis's.

// encodeRequests encodes the requests of an attempt that made obs as stored, redacted like the
// observations' attributes so that no configured key reaches the database. A request that cannot be
// encoded is dropped from the attempt, and the failure is the store's error. With no observations
// there is no attempt to store, and it encodes nothing.
func (s *Store) encodeRequests(obs []Obs, reqs []egress.RequestRecord) string {
	if len(obs) == 0 {
		return ""
	}
	out := make([]any, 0, len(reqs))
	for _, r := range reqs {
		b, err := json.Marshal(r)
		if err != nil {
			s.setErr(fmt.Errorf("request %s: %w", r.ID, err))
			continue
		}
		// Redact walks decoded JSON, so a key is masked in every string field whatever field
		// holds it, and keeps its JSON escaping.
		var v map[string]any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			s.setErr(fmt.Errorf("request %s: %w", r.ID, err))
			continue
		}
		out = append(out, s.red.Any(v))
	}
	b, err := json.Marshal(out)
	if err != nil {
		s.setErr(fmt.Errorf("requests: %w", err))
		return "[]"
	}
	return string(b)
}

// insertAttempt stores o's requests as an attempt and returns its ID.
func insertAttempt(st txStmts, o op) (any, error) {
	res, err := st.insertAttempt.Exec(o.reqs)
	if err != nil {
		return nil, err
	}
	return res.LastInsertId()
}

// sweepAttempts deletes the attempts no observation has. Observations are the only way to an
// attempt, so one left between sweeps cannot be reached.
func sweepAttempts(tx *sql.Tx) error {
	_, err := tx.Exec("DELETE FROM attempts WHERE NOT EXISTS (SELECT 1 FROM observations WHERE attempt=attempts.id)")
	return err
}

// hasColumn reports whether the database has table's column, which a version 1 database lacks for
// those added since.
func (rd Reader) hasColumn(table, column string) (bool, error) {
	var found bool
	rows, err := rd.q.Query("SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)", table, column)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	if rows.Next() {
		if err := rows.Scan(&found); err != nil {
			return false, err
		}
	}
	return found, rows.Err()
}

// Evidence returns the stored evidence of each current observation of kind made by an analysis,
// by record key. A key absent from the map has no evidence recorded, as for a record derived by a
// version of nyx that did not record evidence or read from a version 1 database.
func (rd Reader) Evidence(kind string) (map[string][]Ref, error) {
	if ok, err := rd.hasColumn("observations", "evidence"); err != nil || !ok {
		return nil, err
	}
	type row struct{ key, evidence string }
	rows, err := queryAll(rd.q, func(r *sql.Rows) (w row, err error) {
		err = r.Scan(&w.key, &w.evidence)
		return w, err
	}, "SELECT key,evidence FROM observations WHERE kind=? AND evidence IS NOT NULL ORDER BY key,producer,job_key", kind)
	if err != nil {
		return nil, err
	}
	out := map[string][]Ref{}
	for _, w := range rows {
		var stored []Ref
		if err := json.Unmarshal([]byte(w.evidence), &stored); err != nil {
			return nil, fmt.Errorf("evidence of %s/%s: %w", kind, w.key, err)
		}
		out[w.key] = append(out[w.key], stored...)
	}
	for k, refs := range out { // several observations of a record merge
		out[k] = SortRefs(refs)
	}
	return out, nil
}

// attemptsOfSQL lists the attempt of each procedure observation of a record. An observation is a
// procedure's when it has an attempt, when a job of its producer is recorded as complete, or when
// its producer has made an observation with an attempt, or when its producer is marked for a redo:
// a procedure being redone has no job recorded until it runs again, and one migrated from version
// 1 may have no observation with an attempt either. Analyses and the guard have none of these.
// Whatever is not an attempt's requests is NULL.
const attemptsOfSQL = `SELECT o.attempt, a.requests FROM observations o LEFT JOIN attempts a ON a.id=o.attempt
	WHERE o.kind=? AND o.key=?
	AND (o.attempt IS NOT NULL
		OR EXISTS(SELECT 1 FROM jobs j WHERE j.procedure=o.producer)
		OR EXISTS(SELECT 1 FROM meta m WHERE m.key='redo:'||o.producer)
		OR EXISTS(SELECT 1 FROM observations p WHERE p.producer=o.producer AND p.attempt IS NOT NULL))`

// References returns the requests of the attempts behind the current procedure observations of
// refs, each request once, and whether any of those observations has no recorded attempt.
// Analysis observations are skipped. The requests are ordered by when they were sent, then by ID.
func (rd Reader) References(refs []Ref) (reqs []egress.RequestRecord, unreferenced bool, err error) {
	if ok, err := rd.hasColumn("observations", "attempt"); err != nil || !ok {
		return nil, false, err
	}
	type row struct {
		attempt  sql.NullInt64
		requests sql.NullString
	}
	seenAttempt := map[int64]bool{}
	seenRequest := map[string]bool{}
	for _, ref := range SortRefs(slices.Clone(refs)) {
		rows, err := queryAll(rd.q, func(r *sql.Rows) (w row, err error) {
			err = r.Scan(&w.attempt, &w.requests)
			return w, err
		}, attemptsOfSQL, ref.Kind, ref.Key)
		if err != nil {
			return nil, false, err
		}
		for _, w := range rows {
			if !w.attempt.Valid || !w.requests.Valid {
				unreferenced = true
				continue
			}
			if seenAttempt[w.attempt.Int64] {
				continue
			}
			seenAttempt[w.attempt.Int64] = true
			var stored []egress.RequestRecord
			if err := json.Unmarshal([]byte(w.requests.String), &stored); err != nil {
				return nil, false, fmt.Errorf("requests of attempt %d: %w", w.attempt.Int64, err)
			}
			for _, r := range stored {
				if !seenRequest[r.ID] {
					seenRequest[r.ID] = true
					reqs = append(reqs, r)
				}
			}
		}
	}
	slices.SortStableFunc(reqs, func(a, b egress.RequestRecord) int {
		return cmp.Or(a.SentAt.Compare(b.SentAt), cmp.Compare(a.ID, b.ID))
	})
	return reqs, unreferenced, nil
}

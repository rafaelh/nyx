package store

import (
	"context"
	"database/sql"
	"maps"
	"slices"
	"strings"
)

// changes collects the records a write changed, by kind. A kind whose key set is nil may have
// changed in every record, as when a redo clears a procedure's completion markers.
type changes map[string]map[string]bool

// key notes that the record (kind, key) changed.
func (c changes) key(kind, key string) {
	keys, ok := c[kind]
	switch {
	case ok && keys == nil: // already every record
	case !ok:
		c[kind] = map[string]bool{key: true}
	default:
		keys[key] = true
	}
}

// all notes that any record of kind may have changed.
func (c changes) all(kind string) { c[kind] = nil }

// kindLog is one kind's version and which keys each committed write changed, so a reader holding
// the kind's records at one version can read again only the keys changed since.
type kindLog struct {
	ver  uint64
	all  uint64            // the last version whose write did not name its keys
	keys map[string]uint64 // the version that last changed each key, from after all
}

// bump moves the version of every kind in ch and logs its changed keys. The caller holds s.mu.
func (s *Store) bumpLocked(ch changes) {
	for kind, keys := range ch {
		l := s.logs[kind]
		if l == nil {
			l = &kindLog{keys: map[string]uint64{}}
			s.logs[kind] = l
		}
		l.ver++
		if keys == nil {
			// Every key changed, so no earlier key version can be asked about again.
			l.all = l.ver
			clear(l.keys)
			continue
		}
		for k := range keys {
			l.keys[k] = l.ver
		}
	}
}

// Changes returns a kind's version and the sorted keys of the records that writes committed
// after version since changed. ok is false when such a write did not name its keys, so every
// record must be read again. A record's change includes a change in who observes it. Pass a
// version this Store returned: the log starts when the Store opens.
func (s *Store) Changes(kind string, since uint64) (ver uint64, keys []string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.logs[kind]
	if l == nil {
		return 0, nil, true
	}
	if since >= l.ver {
		// No write committed after since, so no key needs the walk below.
		return l.ver, nil, true
	}
	if l.all > since {
		return l.ver, nil, false
	}
	for k, v := range l.keys {
		if v > since {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return l.ver, keys, true
}

// RecordsOf reads the records of a kind with the given keys, sorted by key, as Records reads
// every record of the kind. A key with no record is left out.
func (s *Store) RecordsOf(kind string, keys []string, order []string) ([]Record, error) {
	tx, err := s.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var out []Record
	for c := range slices.Chunk(keys, maxKeys) {
		recs, err := Reader{tx}.records(kind, order, keyIn("key", c))
		if err != nil {
			return nil, err
		}
		out = append(out, recs...)
	}
	slices.SortFunc(out, func(a, b Record) int { return strings.Compare(a.Key, b.Key) })
	return out, nil
}

// ObserversOf lists the completed jobs supporting the records of a kind with the given keys, as
// Observers does for every record of the kind.
func (s *Store) ObserversOf(kind string, keys []string) (map[string][]Observer, error) {
	out := map[string][]Observer{}
	for c := range slices.Chunk(keys, maxKeys) {
		f := keyIn("o.key", c)
		m, err := s.observerMap(observersSQL+f.cond+observersOrder, append([]any{kind}, f.args...)...)
		if err != nil {
			return nil, err
		}
		maps.Copy(out, m)
	}
	return out, nil
}

// maxKeys is how many keys one keyed read binds, well under SQLite's limit on parameters.
const maxKeys = 500

// filter is a condition on a record's key, appended to a query's WHERE clause, and its
// parameters.
type filter struct {
	cond string
	args []any
}

// keyIn matches the given keys in column. They bind as parameters, so any bytes in a key match
// exactly.
func keyIn(column string, keys []string) filter {
	args := make([]any, len(keys))
	for i, k := range keys {
		args[i] = k
	}
	return filter{" AND " + column + " IN (" + strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",") + ")", args}
}

// observersSQL and observersOrder are Observers' query, between which a filter can go.
const (
	observersSQL = `SELECT o.key, o.producer, o.job_key FROM observations o
		JOIN jobs j ON j.procedure = o.producer AND j.key = o.job_key
		WHERE o.kind = ?`
	observersOrder = " ORDER BY o.key, o.producer, o.job_key"
)

// putKey identifies the observations one Put replaces.
type putKey struct{ producer, job string }

// putState is what a Put last stored: the day it wrote and each record's encoded attributes. With
// it, a Put on the same day writes only the observations that differ and drops the ones it no
// longer makes without reading them back.
type putState struct {
	day   string
	blobs map[rk]string
}

// putFor returns what the Put (producer, job) last stored, from this batch's pending states
// first, or nil if it is unknown.
func (s *Store) putFor(pending map[putKey]*putState, k putKey) *putState {
	if p, ok := pending[k]; ok {
		return p
	}
	return s.puts[k]
}

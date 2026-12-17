// Package store persists engagement inputs, completed jobs, observations and record metadata
// in SQLite.
package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/fault"
)

const (
	applicationID = 0x52454331 // "REC1"
	schemaVersion = 2
	maxBatch      = 200
	maxBatchWait  = 100 * time.Millisecond
)

const schema = `
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE inputs(kind TEXT NOT NULL, value TEXT NOT NULL, added_at TEXT NOT NULL, PRIMARY KEY(kind, value));
CREATE TABLE jobs(procedure TEXT NOT NULL, key TEXT NOT NULL, completed_at TEXT NOT NULL, PRIMARY KEY(procedure, key));
CREATE TABLE records(kind TEXT NOT NULL, key TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                     current INTEGER NOT NULL, PRIMARY KEY(kind, key));
CREATE TABLE observations(kind TEXT NOT NULL, key TEXT NOT NULL, producer TEXT NOT NULL, job_key TEXT NOT NULL,
                          attrs TEXT NOT NULL, seen TEXT NOT NULL, attempt INTEGER, evidence TEXT,
                          PRIMARY KEY(kind, key, producer, job_key));
CREATE INDEX observations_job ON observations(producer, job_key);
CREATE TABLE attempts(id INTEGER PRIMARY KEY, requests TEXT NOT NULL);
CREATE INDEX observations_attempt ON observations(attempt);
`

// migrateV2 upgrades a version 1 database: observations gain the attempt that made them and the
// evidence of an analysis's, and attempts holds the requests of each attempt. Observations made
// before have neither. The columns come last in the table, as they do in a database created at
// version 2, which the schema above gives.
var migrateV2 = []string{
	"ALTER TABLE observations ADD COLUMN attempt INTEGER",
	"ALTER TABLE observations ADD COLUMN evidence TEXT",
	"CREATE TABLE attempts(id INTEGER PRIMARY KEY, requests TEXT NOT NULL)",
	"CREATE INDEX observations_attempt ON observations(attempt)",
}

// Options configure a Store.
type Options struct {
	Clock    func() time.Time
	Redactor *config.Redactor
}

// Obs is an observation produced by completing a job.
type Obs struct {
	Kind, Key string
	Attrs     map[string]any
	// Provisional marks an observation made from a response that said nothing about what was
	// asked for, such as a bot challenge. It is stored only when its job has not observed the
	// record before, so it never replaces what an earlier answer showed.
	Provisional bool
	// Evidence names the records an analysis observation was derived from. It is stored with the
	// observation, sorted and unique, and nil stores none.
	Evidence []Ref
}

// Ref names a record by kind and key. Its JSON names are those stored in an observation's evidence.
type Ref struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
}

// SortRefs sorts refs by kind, then key, in place, and returns them without repeats.
func SortRefs(refs []Ref) []Ref {
	slices.SortFunc(refs, func(a, b Ref) int { return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Key, b.Key)) })
	return slices.Compact(refs)
}

// Record combines an entity's metadata with attributes merged from its current observations.
type Record struct {
	Kind, Key           string
	FirstSeen, LastSeen string
	Current             bool // true while any observation of the record exists
	Attrs               map[string]any
	Producers           []string // sorted procedures and analyses currently observing the record
}

// Str returns the string attribute k, or "" if it is absent or not a string.
func (r Record) Str(k string) string { s, _ := r.Attrs[k].(string); return s }

// ObsRow is the record key and job key of one stored observation.
type ObsRow struct{ Key, JobKey string }

// Input is a stored scope input or exclusion.
type Input struct{ Kind, Value, AddedAt string }

// op queues a job completion (Complete), an analysis's or the guard's observations (Put), or a
// flush barrier when done is set.
type op struct {
	producer, job string
	obs           []Obs
	noJob         bool   // a Put: no row in jobs
	keep          bool   // CompleteKeeping: the job's earlier observations stay
	reqs          string // the job's requests as stored, a JSON array; empty for a Put or a job with no observations
	done          chan error
	changed       *bool // PutNow: set to whether the op changed any stored row
}

// Store serialises writes through one goroutine and commits them in batches. Its methods are
// safe for concurrent use.
type Store struct {
	db    *sql.DB
	clock func() time.Time
	red   *config.Redactor

	ch chan op
	wg sync.WaitGroup
	// chMu keeps Close from closing ch while a sender holds a read lock. The writer never
	// takes this lock.
	chMu   sync.RWMutex
	closed bool       // guarded by chMu
	mu     sync.Mutex // guards err, onNew, logs
	err    error
	onNew  func(kind, key string, attrs map[string]any)
	// logs tracks committed changes per record kind, and the keys they changed, for cache
	// invalidation.
	logs  map[string]*kindLog
	once  sync.Once
	stmts writeStmts // the writer's statements, prepared once

	// putMu guards puts, and keeps update from committing between the writer's reading of puts
	// and its commit.
	putMu sync.Mutex
	puts  map[putKey]*putState // what each Put last stored; see putState

	// shown caches the last baseline read or saved; shownKnown indicates whether the cache
	// is valid.
	shownMu    sync.Mutex
	shown      []ShownRow
	shownKnown bool
	logged     RunLog // the run log last saved, under shownMu
}

// writeStmts keeps prepared statements for repeated observation writes, avoiding SQL parsing on
// every commit.
type writeStmts struct {
	insertRecord, touchRecord, upsertObs, jobObs, deleteObs, refresh, complete, hasObs, insertAttempt *sql.Stmt
}

var writeSQL = []string{
	// The insert identifies first sightings; any newly observed record becomes current.
	"INSERT INTO records(kind,key,first_seen,last_seen,current) VALUES(?,?,?,?,1) ON CONFLICT(kind,key) DO NOTHING",
	// The touch and the upsert change no row when nothing differs, so apply can tell an
	// unchanged observation by the rows they affect.
	"UPDATE records SET last_seen=?1, current=1 WHERE kind=?2 AND key=?3 AND (last_seen<>?1 OR current<>1)",
	// An observation also changes when it takes another attempt, so a re-run on the same day that
	// found the same thing references its own requests.
	`INSERT INTO observations(kind,key,producer,job_key,attrs,seen,attempt,evidence) VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(kind,key,producer,job_key) DO UPDATE SET attrs=excluded.attrs, seen=excluded.seen,
		attempt=excluded.attempt, evidence=excluded.evidence
		WHERE attrs<>excluded.attrs OR seen<>excluded.seen OR attempt IS NOT excluded.attempt
		OR evidence IS NOT excluded.evidence`,
	"SELECT kind,key FROM observations WHERE producer=? AND job_key=?",
	"DELETE FROM observations WHERE kind=? AND key=? AND producer=? AND job_key=?",
	refreshSQL,
	"INSERT OR REPLACE INTO jobs(procedure,key,completed_at) VALUES(?,?,?)",
	"SELECT EXISTS(SELECT 1 FROM observations WHERE kind=? AND key=? AND producer=? AND job_key=?)",
	"INSERT INTO attempts(requests) VALUES(?)",
}

func (w *writeStmts) prepare(db *sql.DB) error {
	ptrs := []**sql.Stmt{&w.insertRecord, &w.touchRecord, &w.upsertObs, &w.jobObs, &w.deleteObs, &w.refresh, &w.complete, &w.hasObs, &w.insertAttempt}
	for i, q := range writeSQL {
		st, err := db.Prepare(q)
		if err != nil {
			w.close()
			return err
		}
		*ptrs[i] = st
	}
	return nil
}

func (w *writeStmts) close() {
	for _, st := range []*sql.Stmt{w.insertRecord, w.touchRecord, w.upsertObs, w.jobObs, w.deleteObs, w.refresh, w.complete, w.hasObs, w.insertAttempt} {
		if st != nil {
			_ = st.Close()
		}
	}
}

// txStmts binds the prepared writer statements to one transaction.
type txStmts struct {
	insertRecord, touchRecord, upsertObs, jobObs, deleteObs, refresh, complete, hasObs, insertAttempt *sql.Stmt
}

func (w *writeStmts) in(tx *sql.Tx) txStmts {
	return txStmts{tx.Stmt(w.insertRecord), tx.Stmt(w.touchRecord), tx.Stmt(w.upsertObs), tx.Stmt(w.jobObs),
		tx.Stmt(w.deleteObs), tx.Stmt(w.refresh), tx.Stmt(w.complete), tx.Stmt(w.hasObs), tx.Stmt(w.insertAttempt)}
}

// Open opens or initialises the state database at path.
func Open(path string, o Options) (*Store, error) {
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(10000)")
	q.Add("_pragma", "synchronous(NORMAL)")
	// A write transaction takes the write lock when it begins. A deferred one that reads first
	// fails with SQLITE_BUSY_SNAPSHOT, which the busy timeout does not retry, if another
	// connection commits before its first write. Read-only transactions still begin deferred.
	q.Add("_txlock", "immediate")
	db, err := sql.Open("sqlite", dsn(path, q))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	if err := initDB(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("state database %s: %w", path, err)
	}
	// WAL mode is stored in the file, so it is set only once the file is known to be nyx's:
	// a foreign database is rejected unchanged.
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("state database %s: %w", path, err)
	}
	clock := o.Clock
	if clock == nil {
		clock = time.Now
	}
	s := &Store{db: db, clock: clock, red: o.Redactor, ch: make(chan op, 1024), logs: map[string]*kindLog{},
		puts: map[putKey]*putState{}}
	if err := s.stmts.prepare(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("state database %s: %w", path, err)
	}
	s.wg.Add(1)
	go s.writer()
	return s, nil
}

// dsn escapes the database path before adding URI options. Otherwise SQLite would interpret ?,
// # and percent escapes as URI syntax.
func dsn(path string, q url.Values) string {
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + q.Encode()
}

// ReadOnly opens existing state without a writer, so it cannot queue changes.
type ReadOnly struct {
	path string
	db   *sql.DB
	// stamp detects changes to an immutable-opened database. WAL connections leave it nil.
	stamp *fileStamp
}

type fileStamp struct {
	size int64
	mod  time.Time
}

// OpenReadOnly validates an existing nyx database without creating files or running migrations.
// An existing WAL is read normally. Without a WAL, it uses immutable mode to avoid creating
// -wal and -shm files; View handles a run starting later.
func OpenReadOnly(path string) (*ReadOnly, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Add("mode", "ro")
	var stamp *fileStamp
	if _, err := os.Stat(path + "-wal"); errors.Is(err, os.ErrNotExist) {
		q.Add("immutable", "1")
		stamp = &fileStamp{size: fi.Size(), mod: fi.ModTime()}
	}
	q.Add("_pragma", "busy_timeout(10000)")
	q.Add("_pragma", "query_only(1)")
	db, err := sql.Open("sqlite", dsn(path, q))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	if err := checkDB(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("state database %s: %w", path, err)
	}
	return &ReadOnly{path: path, db: db, stamp: stamp}, nil
}

// View gives fn a consistent read transaction. An immutable connection cannot lock out a run
// that starts during reading, so View reopens and retries if the database changed or a WAL
// appeared. fn must rebuild its result from scratch on every call.
func (r *ReadOnly) View(fn func(Reader) error) error {
	for range 3 {
		err := r.view(fn)
		if !r.moved() {
			return err
		}
		n, oerr := OpenReadOnly(r.path)
		if oerr != nil {
			return oerr
		}
		_ = r.db.Close()
		*r = *n
	}
	return errors.New("the state database changed each time it was read")
}

func (r *ReadOnly) view(fn func(Reader) error) error {
	tx, err := r.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	return fn(Reader{tx})
}

// moved detects a new WAL or a file change since immutable open.
func (r *ReadOnly) moved() bool {
	if r.stamp == nil {
		return false
	}
	if _, err := os.Stat(r.path + "-wal"); !errors.Is(err, os.ErrNotExist) {
		return true
	}
	fi, err := os.Stat(r.path)
	return err != nil || fi.Size() != r.stamp.size || !fi.ModTime().Equal(r.stamp.mod)
}

// Close closes the database.
func (r *ReadOnly) Close() error { return r.db.Close() }

// checkDB validates the database's nyx application ID and supported schema version.
func checkDB(db *sql.DB) error {
	appID, version, err := dbIDs(db)
	if err != nil {
		return err
	}
	return checkIDs(appID, version)
}

// dbIDs reads a database's application id and schema version.
func dbIDs(db *sql.DB) (appID, version int, err error) {
	if err := db.QueryRow("PRAGMA application_id").Scan(&appID); err != nil {
		return 0, 0, err
	}
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return 0, 0, err
	}
	return appID, version, nil
}

// checkIDs validates the application ID and schema version this binary can read.
func checkIDs(appID, version int) error {
	switch {
	case appID != applicationID:
		return errors.New("not a nyx state database")
	case version > schemaVersion:
		return fmt.Errorf("state database version %d is newer than this nyx understands (%d)", version, schemaVersion)
	}
	return nil
}

func initDB(db *sql.DB) error {
	var tables int
	if err := db.QueryRow("SELECT count(*) FROM sqlite_master").Scan(&tables); err != nil {
		return err
	}
	appID, version, err := dbIDs(db)
	if err != nil {
		return err
	}
	if appID == 0 && version == 0 && tables == 0 {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }() // a no-op after Commit
		if _, err := tx.Exec(schema); err != nil {
			return err
		}
		if _, err := tx.Exec(shownSchema + ";" + runLogSchema); err != nil {
			return err
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA application_id=%d", applicationID)); err != nil {
			return err
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version=%d", schemaVersion)); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := checkIDs(appID, version); err != nil { // migrations go after it, keyed on user_version
		return err
	}
	if version < schemaVersion {
		if err := migrate(db); err != nil {
			return err
		}
	}
	_, err = db.Exec(shownSchema + ";" + runLogSchema)
	return err
}

// migrate upgrades a version 1 database to version 2 in one transaction. It reads the version again
// inside the transaction, so a concurrent open that migrated first leaves nothing to do.
func migrate(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // a no-op after Commit
	var version int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version >= schemaVersion {
		return nil
	}
	for _, q := range migrateV2 {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version=%d", schemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) today() string { return s.clock().UTC().Format(time.DateOnly) }

// OnNew registers a writer-goroutine callback for first sightings, called after commit.
func (s *Store) OnNew(fn func(kind, key string, attrs map[string]any)) {
	s.mu.Lock()
	s.onNew = fn
	s.mu.Unlock()
}

// send queues an operation unless the store has closed.
func (s *Store) send(o op) bool {
	s.chMu.RLock()
	defer s.chMu.RUnlock()
	if s.closed {
		return false
	}
	s.ch <- o
	return true
}

// JobKey redacts a key into its stored form. Use this form when comparing Completed results
// or passing valid keys to FinishRedo.
func (s *Store) JobKey(job string) string { return s.red.Redact(job) }

// Complete queues the completion of a job with its observations and the requests of the attempt
// that made them. The observations it writes take that attempt; see CompleteKeeping.
func (s *Store) Complete(procedure, job string, obs []Obs, reqs ...egress.RequestRecord) {
	s.send(op{producer: procedure, job: s.JobKey(job), obs: obs, reqs: s.encodeRequests(obs, reqs)})
}

// CompleteKeeping queues the completion of a job whose answer was in part no answer, such as a
// bot challenge: it stores obs as Complete does, but keeps the observations the job made before
// and did not make again, and a provisional one never replaces the job's earlier observation of
// its record.
func (s *Store) CompleteKeeping(procedure, job string, obs []Obs, reqs ...egress.RequestRecord) {
	s.send(op{producer: procedure, job: s.JobKey(job), obs: obs, keep: true, reqs: s.encodeRequests(obs, reqs)})
}

// Put queues the observations an analysis or the guard produces under (producer, key), without
// recording a completed job. They replace what the last Put under (producer, key) stored. Once
// the Store has made a Put on a day, a repeat that day writes only the observations that differ.
func (s *Store) Put(producer, key string, obs []Obs) {
	s.send(op{producer: producer, job: s.JobKey(key), obs: obs, noJob: true})
}

// PutNow makes a Put and waits for it to commit. It reports whether the Put changed any stored
// observation or record.
func (s *Store) PutNow(producer, key string, obs []Obs) (changed bool, err error) {
	var c bool
	s.send(op{producer: producer, job: s.JobKey(key), obs: obs, noJob: true, changed: &c})
	if err := s.Flush(); err != nil {
		return false, err
	}
	return c, nil // the writer set c before it released the flush
}

// Flush waits until everything queued so far is committed and returns the first write error.
func (s *Store) Flush() error {
	done := make(chan error, 1)
	if !s.send(op{done: done}) {
		return s.firstErr()
	}
	return <-done
}

func (s *Store) firstErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Close flushes and closes the store. It is idempotent.
func (s *Store) Close() error {
	var err error
	s.once.Do(func() {
		err = s.Flush()
		s.chMu.Lock()
		s.closed = true
		close(s.ch)
		s.chMu.Unlock()
		s.wg.Wait()
		if err == nil { // an op queued after the flush may have failed
			err = s.firstErr()
		}
		s.stmts.close()
		if cerr := s.db.Close(); err == nil {
			err = cerr
		}
	})
	return err
}

func (s *Store) writer() {
	defer s.wg.Done()
	for first := range s.ch {
		batch := []op{first}
		if first.done == nil {
			timer := time.NewTimer(maxBatchWait)
		collect:
			for len(batch) < maxBatch {
				select {
				case o, ok := <-s.ch:
					if !ok {
						break collect
					}
					batch = append(batch, o)
					if o.done != nil {
						break collect
					}
				case <-timer.C:
					break collect
				}
			}
			timer.Stop()
		}
		s.commit(batch)
	}
}

// commit saves the batch, announces new records and releases flush barriers. Panics become a
// persistent store error and still release barriers so Flush cannot hang.
func (s *Store) commit(batch []op) {
	defer func() {
		if v := recover(); v != nil {
			s.setErr(fmt.Errorf("store writer: panic: %v", v))
		}
		err := s.firstErr()
		for _, o := range batch {
			if o.done != nil {
				o.done <- err
			}
		}
	}()
	var news []Obs
	if s.firstErr() == nil {
		news = s.commitOps(batch)
	}
	s.mu.Lock()
	cb, err := s.onNew, s.err
	s.mu.Unlock()
	if err == nil && cb != nil {
		for _, n := range news {
			cb(n.Kind, n.Key, n.Attrs)
		}
	}
}

// KindVersion invalidates cached data whenever a committed write changes the kind's
// observations. Flush first to include all queued writes. Changes says which records changed
// between two versions.
func (s *Store) KindVersion(kind string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.logs[kind]; l != nil {
		return l.ver
	}
	return 0
}

func (s *Store) bump(ch changes) {
	s.mu.Lock()
	s.bumpLocked(ch)
	s.mu.Unlock()
}

func (s *Store) setErr(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.mu.Unlock()
}

func (s *Store) commitOps(batch []op) []Obs {
	// A batch of flush barriers alone writes nothing, so it takes no write lock that could
	// fail and leave the store with a persistent error.
	if !slices.ContainsFunc(batch, func(o op) bool { return o.done == nil }) {
		return nil
	}
	s.putMu.Lock()
	defer s.putMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		s.setErr(err)
		return nil
	}
	defer func() { _ = tx.Rollback() }() // a no-op after Commit
	today := s.today()
	var news []Obs
	ch := changes{}
	pending := map[putKey]*putState{} // what the batch's Puts stored, nil where unknown
	wrote := false
	st := s.stmts.in(tx)
	for _, o := range batch {
		if o.done != nil {
			continue
		}
		n, err := s.apply(st, o, today, ch, pending)
		if err != nil {
			s.setErr(err)
			return nil
		}
		news = append(news, n...)
		wrote = true
	}
	if !wrote {
		return nil
	}
	fault.Point("in-job-tx")
	if err := tx.Commit(); err != nil {
		s.setErr(err)
		return nil
	}
	for k, p := range pending {
		if p == nil {
			delete(s.puts, k)
		} else {
			s.puts[k] = p
		}
	}
	s.bump(ch)
	fault.Point("after-commit")
	return news
}

// apply writes one op's observations (and its job, unless noJob), recording in ch the records
// touched, for version updates. A job's records are always touched, as completing it changes who
// observes them. A Put (an analysis or the guard) touches only records it changed, so re-deriving
// the same records on the same day invalidates no cache. What a Put stored goes in pending.
func (s *Store) apply(st txStmts, o op, today string, ch changes, pending map[putKey]*putState) ([]Obs, error) {
	made, order := s.dedupe(o.obs)
	last := s.lastPut(pending, o, today)
	next := &putState{day: today, blobs: make(map[rk]string, len(order))}
	unknown := false // whether an earlier observation that stands is unknown, and so next
	touched := false
	touch := func(k rk) {
		ch.key(k.kind, k.key)
		touched = true
	}
	var news []Obs
	var attempt any // the job's attempt, stored when it first writes an observation; a Put has none
	for _, k := range order {
		ob := made[k]
		attrs, blob, evidence, err := s.encode(ob)
		if err != nil {
			return nil, err
		}
		// What a Put stored last is compared as attributes and evidence together.
		cmpBlob := blob + "\x00" + evidence
		old, known, stands, err := earlierStands(st, o, last, ob, cmpBlob)
		if err != nil {
			return nil, err
		}
		if stands { // and with it the record's last sighting
			if !o.noJob { // completing the job still changes who observes the record
				touch(k)
			}
			next.blobs[k] = old
			unknown = unknown || !known
			continue
		}
		if attempt == nil && !o.noJob {
			if attempt, err = insertAttempt(st, o); err != nil {
				return nil, err
			}
		}
		var ev any
		if evidence != "" {
			ev = evidence
		}
		added, changed, err := writeObs(st, o, k, obsRow{blob, ev, attempt}, today)
		if err != nil {
			return nil, err
		}
		if added {
			news = append(news, Obs{Kind: k.kind, Key: k.key, Attrs: attrs})
		}
		if changed || !o.noJob {
			touch(k)
		}
		next.blobs[k] = cmpBlob
	}
	stored, err := storedObs(st, o, last)
	if err != nil {
		return nil, err
	}
	if err := dropUnmade(st, o, stored, made, touch); err != nil {
		return nil, err
	}
	if unknown {
		next = nil
	}
	s.notePut(pending, o, next)
	if o.changed != nil {
		*o.changed = touched
	}
	return news, s.completeJob(st, o, today)
}

// lastPut returns what the Put o stored before, when the Store knows it and it was stored today,
// as it then matches the rows: an unchanged observation needs no write. It is nil for a job.
func (s *Store) lastPut(pending map[putKey]*putState, o op, today string) *putState {
	if !o.noJob {
		return nil
	}
	if p := s.putFor(pending, putKey{o.producer, o.job}); p != nil && p.day == today {
		return p
	}
	return nil
}

// notePut records in pending what o stored, next, if o is a Put. A job storing observations
// under a Put's producer and key makes what the Put stored unknown.
func (s *Store) notePut(pending map[putKey]*putState, o op, next *putState) {
	pk := putKey{o.producer, o.job}
	switch {
	case o.noJob:
		pending[pk] = next
	case s.putFor(pending, pk) != nil:
		pending[pk] = nil
	}
}

// dedupe redacts each observation's kind and key and keeps one observation per record, in first
// seen order. For duplicates the last value wins, except that a provisional one never replaces
// an ordinary one.
func (s *Store) dedupe(obs []Obs) (map[rk]Obs, []rk) {
	seen := map[rk]Obs{}
	var order []rk
	for _, ob := range obs {
		ob.Kind, ob.Key = s.red.Redact(ob.Kind), s.red.Redact(ob.Key)
		k := rk{ob.Kind, ob.Key}
		prev, ok := seen[k]
		if !ok {
			order = append(order, k)
		} else if ob.Provisional && !prev.Provisional {
			continue
		}
		seen[k] = ob
	}
	return seen, order
}

// encode redacts ob's attributes and encodes them as stored. This is the only encoding an
// observation's attributes get. evidence is ob's evidence, redacted like the keys of the records it
// names, sorted and unique, encoded as stored; it is empty when ob has none.
func (s *Store) encode(ob Obs) (attrs map[string]any, blob, evidence string, err error) {
	attrs = ob.Attrs
	if attrs == nil {
		attrs = map[string]any{}
	}
	attrs, _ = s.red.Any(attrs).(map[string]any)
	b, err := json.Marshal(attrs)
	if err != nil {
		return nil, "", "", fmt.Errorf("observation %s/%s attrs: %w", ob.Kind, ob.Key, err)
	}
	if len(ob.Evidence) > 0 {
		refs := make([]Ref, len(ob.Evidence))
		for i, r := range ob.Evidence {
			refs[i] = Ref{s.red.Redact(r.Kind), s.red.Redact(r.Key)}
		}
		eb, err := json.Marshal(SortRefs(refs))
		if err != nil {
			return nil, "", "", fmt.Errorf("observation %s/%s evidence: %w", ob.Kind, ob.Key, err)
		}
		evidence = string(eb)
	}
	return attrs, string(b), evidence, nil
}

// obsRow is what an observation stores besides its record, producer and job: its attributes as
// encoded, and its evidence and attempt, nil where it has none.
type obsRow struct {
	attrs             string
	evidence, attempt any
}

// writeObs stores o's observation of record k, seen today. added reports a first sighting of
// the record, and changed any change to the record or the observation.
func writeObs(st txStmts, o op, k rk, row obsRow, today string) (added, changed bool, err error) {
	if added, err = affected(st.insertRecord.Exec(k.kind, k.key, today, today)); err != nil {
		return false, false, err
	}
	changed = added
	if !added {
		if changed, err = affected(st.touchRecord.Exec(today, k.kind, k.key)); err != nil {
			return false, false, err
		}
	}
	upserted, err := affected(st.upsertObs.Exec(k.kind, k.key, o.producer, o.job, row.attrs, today, row.attempt, row.evidence))
	return added, changed || upserted, err
}

// storedObs lists the records o's producer and job observed before o: from what the Put last
// stored when that is known, or else from the database.
func storedObs(st txStmts, o op, last *putState) ([]rk, error) {
	if last != nil {
		return slices.Collect(maps.Keys(last.blobs)), nil
	}
	rows, err := st.jobObs.Query(o.producer, o.job)
	return scanAll(rows, err, func(r *sql.Rows) (k rk, err error) {
		err = r.Scan(&k.kind, &k.key)
		return k, err
	})
}

// rk identifies a record.
type rk struct{ kind, key string }

// earlierStands reports whether the observation o's producer and job made of ob's record before
// stands in place of ob, encoded as blob: when ob is provisional, or when what the Put stored
// last says it is unchanged. known reports whether old holds the earlier observation's encoding.
func earlierStands(st txStmts, o op, last *putState, ob Obs, blob string) (old string, known, stands bool, err error) {
	if last != nil {
		old, ok := last.blobs[rk{ob.Kind, ob.Key}]
		return old, true, ok && (old == blob || ob.Provisional), nil
	}
	if !ob.Provisional {
		return "", false, false, nil
	}
	err = st.hasObs.QueryRow(ob.Kind, ob.Key, o.producer, o.job).Scan(&stands)
	return "", false, stands, err
}

// dropUnmade removes the observations o's job made before (stored) and not now (made). It
// refreshes their records, which other jobs may still support. For CompleteKeeping (o.keep) they
// stay, but their records are still touched, as completing the job changes who observes them.
func dropUnmade(st txStmts, o op, stored []rk, made map[rk]Obs, touch func(rk)) error {
	for _, k := range stored {
		if _, ok := made[k]; ok {
			continue
		}
		if o.keep {
			if !o.noJob {
				touch(k)
			}
			continue
		}
		if _, err := st.deleteObs.Exec(k.kind, k.key, o.producer, o.job); err != nil {
			return err
		}
		if _, err := st.refresh.Exec(k.kind, k.key); err != nil {
			return err
		}
		touch(k)
	}
	return nil
}

// completeJob records o's job as completed today, unless o is a Put.
func (s *Store) completeJob(st txStmts, o op, today string) error {
	if o.noJob {
		return nil
	}
	_, err := st.complete.Exec(o.producer, o.job, today)
	return err
}

// affected reports whether a statement changed any row.
func affected(res sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// refreshSQL marks a record current while it has any stored observation.
const refreshSQL = `UPDATE records SET current = EXISTS(SELECT 1 FROM observations o WHERE o.kind=records.kind AND o.key=records.key)
		WHERE kind=? AND key=?`

func refreshCurrent(tx *sql.Tx, kind, key string) error {
	_, err := tx.Exec(refreshSQL, kind, key)
	return err
}

// Completed returns a procedure's completed keys in their stored JobKey form.
func (s *Store) Completed(procedure string) (map[string]struct{}, error) {
	keys, err := queryAll(s.db, scanString, "SELECT key FROM jobs WHERE procedure=?", procedure)
	out := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		out[k] = struct{}{}
	}
	return out, err
}

// querier lets readers use either a database connection or a transaction.
type querier interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// queryAll executes a query and decodes each row with scan.
func queryAll[T any](q querier, scan func(*sql.Rows) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.Query(query, args...)
	return scanAll(rows, err, scan)
}

// scanAll handles a query result and decodes each row with scan.
func scanAll[T any](rows *sql.Rows, err error, scan func(*sql.Rows) (T, error)) ([]T, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func scanString(r *sql.Rows) (s string, err error) {
	err = r.Scan(&s)
	return s, err
}

// Reader exposes committed records, inputs and observations. Store readers see committed state
// at each call; ReadOnly.View readers share one transaction snapshot.
type Reader struct{ q querier }

// Records includes current and non-current records. Current observations merge field by field
// in procedure order, with later procedures winning. Producers not in order (the analyses and the
// guard) sort first, so a procedure wins a field it also sets.
// It reads the records and their observations in one snapshot, so a commit between the two
// queries cannot pair a record's current flag with another moment's observations.
func (s *Store) Records(kind string, order []string) ([]Record, error) {
	tx, err := s.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	return Reader{tx}.Records(kind, order)
}

// Records reads all records of a kind using this reader's snapshot; see Store.Records.
func (rd Reader) Records(kind string, order []string) ([]Record, error) {
	return rd.records(kind, order, filter{})
}

// records reads the records of a kind that match f.
func (rd Reader) records(kind string, order []string, f filter) ([]Record, error) {
	args := append([]any{kind}, f.args...)
	rank := map[string]int{}
	for i, st := range order {
		rank[st] = i + 1
	}
	recs, err := queryAll(rd.q, func(rows *sql.Rows) (r Record, err error) {
		var cur int
		err = rows.Scan(&r.Key, &r.FirstSeen, &r.LastSeen, &cur)
		r.Kind, r.Current = kind, cur == 1
		return r, err
	}, "SELECT key,first_seen,last_seen,current FROM records WHERE kind=?"+f.cond+" ORDER BY key", args...)
	if err != nil {
		return nil, err
	}
	idx := make(map[string]int, len(recs))
	for i, r := range recs {
		idx[r.Key] = i
	}

	type ob struct {
		key, producer, job string
		attrs              map[string]any
	}
	obs, err := queryAll(rd.q, func(rows *sql.Rows) (o ob, err error) {
		var blob string
		if err = rows.Scan(&o.key, &o.producer, &o.job, &blob); err == nil {
			_ = json.Unmarshal([]byte(blob), &o.attrs)
		}
		return o, err
	}, "SELECT key,producer,job_key,attrs FROM observations WHERE kind=?"+f.cond, args...)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(obs, func(a, b ob) int {
		return cmp.Or(cmp.Compare(rank[a.producer], rank[b.producer]), cmp.Compare(a.producer, b.producer), cmp.Compare(a.job, b.job))
	})
	for _, o := range obs {
		i, ok := idx[o.key]
		if !ok {
			continue
		}
		// Each row decodes into a map of its own, so the first one becomes the record's
		// attributes and later ones are merged into it, without copying the usual single one.
		if recs[i].Attrs == nil {
			recs[i].Attrs = o.attrs
		} else {
			maps.Copy(recs[i].Attrs, o.attrs)
		}
		if !slices.Contains(recs[i].Producers, o.producer) {
			recs[i].Producers = append(recs[i].Producers, o.producer)
		}
	}
	for i := range recs {
		if recs[i].Attrs == nil { // no current observation, or attributes that failed to decode
			recs[i].Attrs = map[string]any{}
		}
		slices.Sort(recs[i].Producers)
	}
	return recs, nil
}

// Observations lists the observations of a kind made by a procedure.
func (s *Store) Observations(kind, procedure string) ([]ObsRow, error) {
	return Reader{s.db}.Observations(kind, procedure)
}

// Observations lists the observations of a kind made by a procedure.
func (rd Reader) Observations(kind, procedure string) ([]ObsRow, error) {
	return queryAll(rd.q, func(rows *sql.Rows) (r ObsRow, err error) {
		err = rows.Scan(&r.Key, &r.JobKey)
		return r, err
	}, "SELECT key,job_key FROM observations WHERE kind=? AND producer=? ORDER BY key,job_key", kind, procedure)
}

// Observer is a completed job that observes a record.
type Observer struct{ Procedure, JobKey string }

// Observers lists completed supporting jobs by record key, ordered by procedure and job key.
// Redo removes completion markers before replacing old observations, so those stale
// observations do not count as current support.
func (s *Store) Observers(kind string) (map[string][]Observer, error) {
	return s.observerMap(observersSQL+observersOrder, kind)
}

// Observed lists the producer and job of every stored observation of a kind by record key,
// whether or not the job is still marked complete (a redo clears the marks before its jobs run
// again), ordered by producer and job key.
func (s *Store) Observed(kind string) (map[string][]Observer, error) {
	return s.observerMap("SELECT key, producer, job_key FROM observations WHERE kind = ? ORDER BY key, producer, job_key", kind)
}

// ObserversOf lists the producer and job of every stored observation of the records refs name,
// each once, ordered by producer and job key. Analyses are producers too: a caller that wants
// only jobs keeps the producers that are procedures.
func (rd Reader) ObserversOf(refs []Ref) ([]Observer, error) {
	seen := map[Observer]bool{}
	var out []Observer
	for _, ref := range refs {
		obs, err := queryAll(rd.q, func(r *sql.Rows) (o Observer, err error) {
			err = r.Scan(&o.Procedure, &o.JobKey)
			return o, err
		}, "SELECT DISTINCT producer, job_key FROM observations WHERE kind=? AND key=?", ref.Kind, ref.Key)
		if err != nil {
			return nil, err
		}
		for _, o := range obs {
			if !seen[o] {
				seen[o] = true
				out = append(out, o)
			}
		}
	}
	slices.SortFunc(out, func(a, b Observer) int {
		return cmp.Or(cmp.Compare(a.Procedure, b.Procedure), cmp.Compare(a.JobKey, b.JobKey))
	})
	return out, nil
}

// SetBy lists, by record key, the producers whose own observation of a kind sets the attribute
// attr, in order. A record's attributes merge every observation's, so they cannot say which
// producer set one.
func (s *Store) SetBy(kind, attr string) (map[string][]string, error) {
	rows, err := queryAll(s.db, func(r *sql.Rows) (kp [2]string, err error) {
		err = r.Scan(&kp[0], &kp[1])
		return kp, err
	}, `SELECT DISTINCT key, producer FROM observations
		WHERE kind = ? AND json_type(attrs, '$.' || ?) IS NOT NULL ORDER BY key, producer`, kind, attr)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, kp := range rows {
		out[kp[0]] = append(out[kp[0]], kp[1])
	}
	return out, nil
}

// observerMap groups the (record key, producer, job key) rows query returns by record key.
func (s *Store) observerMap(query string, args ...any) (map[string][]Observer, error) {
	type row struct {
		key string
		o   Observer
	}
	rows, err := queryAll(s.db, func(r *sql.Rows) (w row, err error) {
		err = r.Scan(&w.key, &w.o.Procedure, &w.o.JobKey)
		return w, err
	}, query, args...)
	if err != nil {
		return nil, err
	}
	out := map[string][]Observer{}
	for _, w := range rows {
		out[w.key] = append(out[w.key], w.o)
	}
	return out, nil
}

// Meta reads a metadata value. found is false when the key is absent; err reports a failed read.
func (s *Store) Meta(key string) (value string, found bool, err error) {
	return Reader{s.db}.Meta(key)
}

// Meta reads a metadata value using this reader's snapshot. found is false when the key is
// absent; err reports a failed read.
func (rd Reader) Meta(key string) (value string, found bool, err error) {
	vals, err := queryAll(rd.q, scanString, "SELECT value FROM meta WHERE key=?", key)
	if err != nil || len(vals) == 0 {
		return "", false, err
	}
	return vals[0], true, nil
}

const setMetaSQL = "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"

// SetMeta writes a metadata value.
func (s *Store) SetMeta(key, value string) error {
	_, err := s.db.Exec(setMetaSQL, key, value)
	return err
}

// AddInput stores an input unless it is already stored.
func (s *Store) AddInput(kind, value string) error {
	_, err := s.db.Exec("INSERT OR IGNORE INTO inputs(kind,value,added_at) VALUES(?,?,?)", kind, value, s.today())
	return err
}

// Inputs lists the stored inputs ordered by kind then value.
func (s *Store) Inputs() ([]Input, error) { return Reader{s.db}.Inputs() }

// Inputs lists the stored inputs ordered by kind then value.
func (rd Reader) Inputs() ([]Input, error) {
	return queryAll(rd.q, func(r *sql.Rows) (in Input, err error) {
		err = r.Scan(&in.Kind, &in.Value, &in.AddedAt)
		return in, err
	}, "SELECT kind,value,added_at FROM inputs ORDER BY kind,value")
}

// Redo removes a procedure's completion markers and marks it for a sweep. Old observations remain
// until jobs rerun, but no longer count in Observers. Affected kind versions change to
// invalidate support caches.
func (s *Store) Redo(procedure string) error {
	return s.update(func(tx *sql.Tx) (changes, error) {
		if _, err := tx.Exec("DELETE FROM jobs WHERE procedure=?", procedure); err != nil {
			return nil, err
		}
		return s.markRedo(tx, procedure)
	})
}

// markRedo marks procedure for a redo sweep after its completion markers were removed, and
// returns the kinds it has observed, in any of whose records support may have changed.
func (s *Store) markRedo(tx *sql.Tx, procedure string) (changes, error) {
	names, err := queryAll(tx, scanString, "SELECT DISTINCT kind FROM observations WHERE producer=?", procedure)
	if err != nil {
		return nil, err
	}
	ch := changes{}
	for _, k := range names {
		ch.all(k)
	}
	_, err = tx.Exec(setMetaSQL, "redo:"+procedure, s.today())
	return ch, err
}

// update flushes queued work before running fn in a transaction. After commit it increments
// versions for the records fn changed, and forgets what Puts stored if it changed any.
func (s *Store) update(fn func(*sql.Tx) (changes, error)) error {
	if err := s.Flush(); err != nil {
		return err
	}
	s.putMu.Lock()
	defer s.putMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // a no-op after Commit
	ch, err := fn(tx)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if len(ch) > 0 {
		clear(s.puts)
	}
	s.bump(ch)
	return nil
}

// PendingRedo lists procedures whose redo has not finished.
func (s *Store) PendingRedo() ([]string, error) {
	return s.metaSuffixes("redo:")
}

// FinishRedo removes observations for jobs absent from valid and clears the pending-redo
// marker. valid needs every current job key in stored JobKey form. The result reports
// whether records changed.
func (s *Store) FinishRedo(procedure string, valid map[string]struct{}) (changed bool, err error) {
	err = s.update(func(tx *sql.Tx) (changes, error) {
		ch, err := sweepObservations(tx, procedure, valid)
		if err != nil {
			return nil, err
		}
		changed = len(ch) > 0
		if _, err = tx.Exec("DELETE FROM meta WHERE key=?", "redo:"+procedure); err != nil {
			return nil, err
		}
		return ch, sweepAttempts(tx)
	})
	return changed && err == nil, err
}

// Retire removes obsolete completed jobs and their observations. This makes superseded
// evidence non-current and allows a removed job to run if it reappears. valid needs every
// current key in JobKey form. The result reports whether records changed.
func (s *Store) Retire(procedure string, valid map[string]struct{}) (changed bool, err error) {
	err = s.update(func(tx *sql.Tx) (changes, error) {
		// A retired job's observations are swept with it, so the sweep names every record
		// whose support changes.
		ch, err := sweepObservations(tx, procedure, valid)
		if err != nil {
			return nil, err
		}
		if err := retireJobs(tx, procedure, valid); err != nil {
			return nil, err
		}
		changed = len(ch) > 0
		return ch, sweepAttempts(tx)
	})
	return changed && err == nil, err
}

func retireJobs(tx *sql.Tx, procedure string, valid map[string]struct{}) error {
	keys, err := queryAll(tx, scanString, "SELECT key FROM jobs WHERE procedure=?", procedure)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if _, ok := valid[k]; ok {
			continue
		}
		if _, err := tx.Exec("DELETE FROM jobs WHERE procedure=? AND key=?", procedure, k); err != nil {
			return err
		}
	}
	return nil
}

// sweepObservations removes obsolete observations, refreshes affected records and returns them.
func sweepObservations(tx *sql.Tx, procedure string, valid map[string]struct{}) (changes, error) {
	type obsKey struct{ kind, key, job string }
	all, err := queryAll(tx, func(r *sql.Rows) (o obsKey, err error) {
		err = r.Scan(&o.kind, &o.key, &o.job)
		return o, err
	}, "SELECT kind,key,job_key FROM observations WHERE producer=?", procedure)
	if err != nil {
		return nil, err
	}
	ch := changes{}
	for _, o := range all {
		if _, ok := valid[o.job]; ok {
			continue
		}
		if _, err := tx.Exec("DELETE FROM observations WHERE kind=? AND key=? AND producer=? AND job_key=?", o.kind, o.key, procedure, o.job); err != nil {
			return nil, err
		}
		if err := refreshCurrent(tx, o.kind, o.key); err != nil {
			return nil, err
		}
		ch.key(o.kind, o.key)
	}
	return ch, nil
}

// shownSchema stores the output baseline. Opening an older engagement creates this table if
// needed.
const shownSchema = `CREATE TABLE IF NOT EXISTS shown(kind TEXT NOT NULL, key TEXT NOT NULL, producers TEXT NOT NULL,
                  scope TEXT NOT NULL, severity TEXT NOT NULL, PRIMARY KEY(kind, key))`

// shownMeta records the date a baseline was saved, distinguishing an empty baseline from no
// baseline at all.
const shownMeta = "shown_saved"

// ShownRow preserves one previously visible output entry. Kind and Key identify its changes.csv
// row; producers, scope and severity retain details that non-current records may lose.
type ShownRow struct {
	Kind, Key       string
	Producers       []string
	Scope, Severity string
}

func (r ShownRow) Equal(o ShownRow) bool {
	return r.Kind == o.Kind && r.Key == o.Key && r.Scope == o.Scope && r.Severity == o.Severity && slices.Equal(r.Producers, o.Producers)
}

// SaveShown atomically replaces the baseline. Once a baseline is cached by reading or saving
// it, only changed rows are written, and an unchanged baseline is not written at all. Treat rows
// as immutable after the call.
func (s *Store) SaveShown(rows []ShownRow) error { return s.SaveShownLogging(rows, RunLog{}) }

// SaveShownLogging saves the baseline as SaveShown does and, in the same transaction, replaces
// the changes logged for log.Run, so the log and the baseline cannot disagree about what a run
// reported. Nothing is written when neither changed since the last save.
func (s *Store) SaveShownLogging(rows []ShownRow, log RunLog) error {
	s.shownMu.Lock()
	defer s.shownMu.Unlock()
	sameRows := s.shownKnown && slices.EqualFunc(rows, s.shown, ShownRow.Equal)
	if sameRows && (log.Run == 0 || log.equal(s.logged)) {
		return nil
	}
	err := s.update(func(tx *sql.Tx) (changes, error) {
		var old map[shownKey]ShownRow // unknown baseline: replace all rows
		if s.shownKnown {
			old = make(map[shownKey]ShownRow, len(s.shown))
			for _, r := range s.shown {
				old[shownKey{r.Kind, r.Key}] = r
			}
		} else if _, err := tx.Exec("DELETE FROM shown"); err != nil {
			return nil, err
		}
		if err := writeShown(tx, old, rows); err != nil {
			return nil, err
		}
		if err := writeRunLog(tx, log); err != nil {
			return nil, err
		}
		_, err := tx.Exec(setMetaSQL, shownMeta, s.today())
		return nil, err
	})
	if err != nil {
		s.shown, s.shownKnown, s.logged = nil, false, RunLog{} // force a full rewrite on the next save
		return err
	}
	s.shown, s.shownKnown = rows, true
	if log.Run != 0 {
		s.logged = log
	}
	return nil
}

type shownKey struct{ kind, key string }

// writeShown inserts or updates changed rows and removes rows absent from the new baseline.
func writeShown(tx *sql.Tx, old map[shownKey]ShownRow, rows []ShownRow) error {
	ins, err := tx.Prepare("INSERT OR REPLACE INTO shown(kind,key,producers,scope,severity) VALUES(?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer ins.Close()
	for _, r := range rows {
		k := shownKey{r.Kind, r.Key}
		if o, ok := old[k]; ok {
			delete(old, k)
			if o.Equal(r) {
				continue
			}
		}
		if _, err := ins.Exec(r.Kind, r.Key, strings.Join(r.Producers, ","), r.Scope, r.Severity); err != nil {
			return err
		}
	}
	if len(old) == 0 {
		return nil
	}
	del, err := tx.Prepare("DELETE FROM shown WHERE kind=? AND key=?")
	if err != nil {
		return err
	}
	defer del.Close()
	for k := range old {
		if _, err := del.Exec(k.kind, k.key); err != nil {
			return err
		}
	}
	return nil
}

// Shown returns the baseline sorted by kind and key, plus whether one has ever been saved. An
// empty saved baseline differs from an older engagement with no baseline.
func (s *Store) Shown() (rows []ShownRow, saved bool, err error) {
	// Hold the cache lock while reading, so a concurrent SaveShown cannot commit between the
	// read and the caching and leave a stale baseline cached.
	s.shownMu.Lock()
	defer s.shownMu.Unlock()
	var day string
	switch err := s.db.QueryRow("SELECT value FROM meta WHERE key=?", shownMeta).Scan(&day); {
	case errors.Is(err, sql.ErrNoRows):
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	rows, err = queryAll(s.db, func(q *sql.Rows) (r ShownRow, err error) {
		var producers string
		err = q.Scan(&r.Kind, &r.Key, &producers, &r.Scope, &r.Severity)
		if producers != "" {
			r.Producers = strings.Split(producers, ",")
		}
		return r, err
	}, "SELECT kind,key,producers,scope,severity FROM shown ORDER BY kind,key")
	if err != nil {
		return nil, false, err
	}
	// Copy rows, producers included, so callers cannot change the cached baseline used by
	// SaveShown.
	cached := slices.Clone(rows)
	for i := range cached {
		cached[i].Producers = slices.Clone(cached[i].Producers)
	}
	s.shown, s.shownKnown = cached, true
	return rows, true, nil
}

// HasRecords includes non-current records. A store without any records has never run.
func (s *Store) HasRecords() (bool, error) {
	var one int
	err := s.db.QueryRow("SELECT 1 FROM records LIMIT 1").Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

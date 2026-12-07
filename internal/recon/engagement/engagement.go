// Package engagement recognises engagement directories and manages their single-run lock, scope
// inputs and netblock approval.
package engagement

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/flock"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// NotEngagementError means the directory exists, is non-empty and is not a nyx engagement.
type NotEngagementError struct{ Dir string }

func (e *NotEngagementError) Error() string {
	return fmt.Sprintf("%s exists but is not a nyx engagement (no .nyx directory); refusing to use it", e.Dir)
}

// LockedError means another run holds the engagement.
type LockedError struct{ Dir string }

func (e *LockedError) Error() string {
	return fmt.Sprintf("another nyx run is using the engagement in %s (lock held)", e.Dir)
}

// Options configure Open.
type Options struct {
	Clock    func() time.Time
	Redactor *config.Redactor
}

// Engagement is an open, locked engagement directory.
type Engagement struct {
	dir     string
	lock    *flock.Lock
	running *flock.Lock
	st      *store.Store
	clock   func() time.Time
}

// Open creates or opens the engagement in dir and takes its lock. It then holds the run lock on
// .nyx/running until Close, which is how a query sees that a run is in progress; this is the only
// place that file is opened for writing.
func Open(dir string, o Options) (*Engagement, error) {
	// Probe before creating anything, so a regular file at dir is refused as foreign.
	if state, err := Probe(dir); err != nil {
		return nil, err
	} else if state == Foreign {
		return nil, &NotEngagementError{Dir: dir}
	}
	marker := filepath.Join(dir, ".nyx")
	if err := os.MkdirAll(marker, 0o755); err != nil { // creates dir too
		return nil, err
	}
	lock, err := flock.Try(filepath.Join(marker, "lock"))
	if errors.Is(err, flock.ErrLocked) {
		return nil, &LockedError{Dir: dir}
	} else if err != nil {
		return nil, err
	}
	running, err := flock.TryRun(runningPath(dir))
	if errors.Is(err, flock.ErrLocked) {
		_ = lock.Release()
		return nil, &LockedError{Dir: dir}
	} else if err != nil {
		_ = lock.Release()
		return nil, err
	}
	st, err := store.Open(statePath(dir), store.Options{Clock: o.Clock, Redactor: o.Redactor})
	if err != nil {
		_ = running.Release()
		_ = lock.Release()
		return nil, err
	}
	clock := o.Clock
	if clock == nil {
		clock = time.Now
	}
	return &Engagement{dir: dir, lock: lock, running: running, st: st, clock: clock}, nil
}

// OpenReadOnly opens existing engagement state without creating files or taking a lock,
// including during active runs. Missing directories or state databases are errors.
func OpenReadOnly(dir string) (*store.ReadOnly, error) {
	fi, err := os.Stat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("no engagement in %s", dir)
	case err != nil:
		return nil, err
	case !fi.IsDir():
		return nil, fmt.Errorf("%s is not a nyx engagement (not a directory)", dir)
	}
	// A .nyx that is not a directory holds no state database either.
	if fi, err := os.Stat(filepath.Join(dir, ".nyx")); err == nil && !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a nyx engagement (no .nyx/state.db)", dir)
	}
	st, err := store.OpenReadOnly(statePath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s is not a nyx engagement (no .nyx/state.db)", dir)
	}
	return st, err
}

// State classifies existing directory contents for engagement use.
type State int

// The states Probe reports.
const (
	// Absent: the directory is missing or empty, or has a .nyx with no state
	// database, so an engagement can be started in it.
	Absent State = iota
	// Exists: the directory holds an engagement's state database.
	Exists
	// Foreign: the path is not a directory, or is a directory with entries and
	// no .nyx directory, so nyx will not use it.
	Foreign
)

func (s State) String() string {
	switch s {
	case Exists:
		return "exists"
	case Foreign:
		return "foreign"
	default:
		return "absent"
	}
}

// Probe classifies dir without creating anything. An error is a failure to
// read it, other than its being missing.
func Probe(dir string) (State, error) {
	fi, err := os.Stat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return Absent, nil
	case err != nil:
		return Absent, err
	case !fi.IsDir():
		return Foreign, nil
	}
	switch nyx, err := os.Stat(filepath.Join(dir, ".nyx")); {
	case err == nil && !nyx.IsDir():
		// A .nyx that is not a directory holds no state; stat'ing through it would fail.
		return Foreign, nil
	case err == nil:
		if _, err := os.Stat(statePath(dir)); err == nil {
			return Exists, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return Absent, err
		}
		// A .nyx with no state database is an engagement that never finished
		// being created, which Open adopts.
		return Absent, nil
	case !errors.Is(err, os.ErrNotExist):
		return Absent, err
	}
	// No .nyx directory (a dangling .nyx link is an entry, so foreign below).
	f, err := os.Open(dir)
	if err != nil {
		return Absent, err
	}
	defer f.Close()
	if _, err := f.Readdirnames(1); err == nil {
		return Foreign, nil
	} else if !errors.Is(err, io.EOF) {
		return Absent, err
	}
	return Absent, nil
}

// List returns sorted engagement subdirectories recognised by Probe. Unreadable output
// directories return no names.
func List(outputDir string) []string {
	entries, err := os.ReadDir(outputDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if _, err := os.Stat(statePath(filepath.Join(outputDir, e.Name()))); err == nil {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	return names
}

func statePath(dir string) string { return filepath.Join(dir, ".nyx", "state.db") }

// Dir is the engagement directory.
func (e *Engagement) Dir() string { return e.dir }

// Store is the engagement's state store.
func (e *Engagement) Store() *store.Store { return e.st }

// Close closes the store and releases the locks.
func (e *Engagement) Close() error {
	err := e.st.Close()
	for _, l := range []*flock.Lock{e.running, e.lock} {
		if cerr := l.Release(); err == nil {
			err = cerr
		}
	}
	return err
}

// inputFields pairs each stored input kind with the field of p that holds it.
func inputFields(p *input.Parsed) map[string]*[]string {
	return map[string]*[]string{"root": &p.Roots, "org": &p.Orgs, "asn": &p.ASNs, "cidr": &p.CIDRs, InputExclusion: &p.Exclusions}
}

// MergeInputs adds inputs and exclusions to the stored scope (a union; nothing is removed).
func (e *Engagement) MergeInputs(p input.Parsed) error {
	for kind, vals := range inputFields(&p) {
		for _, v := range *vals {
			if err := e.st.AddInput(kind, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// Inputs returns the stored scope and exclusions.
func (e *Engagement) Inputs() (input.Parsed, error) {
	rows, err := e.st.Inputs()
	if err != nil {
		return input.Parsed{}, err
	}
	return ParseInputs(rows), nil
}

// InputExclusion is the stored input kind of an exclusion.
const InputExclusion = "exclude"

// ParseInputs groups stored inputs by kind, keeping the order of rows within each kind.
func ParseInputs(rows []store.Input) input.Parsed {
	var p input.Parsed
	fields := inputFields(&p)
	for _, r := range rows {
		if f, ok := fields[r.Kind]; ok {
			*f = append(*f, r.Value)
		}
	}
	return p
}

// NetblockApproved is the IPv4 address count the operator approved (0 if none).
func (e *Engagement) NetblockApproved() (int, error) {
	v, _, err := e.st.Meta("netblock_approved")
	if err != nil {
		return 0, err
	}
	n, _ := strconv.Atoi(v)
	return n, nil
}

// SetNetblockApproved remembers an approved IPv4 address count.
func (e *Engagement) SetNetblockApproved(n int) error {
	return e.st.SetMeta("netblock_approved", strconv.Itoa(n))
}

package notes

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rafaelh/nyx/internal/atomicfile"
	"github.com/rafaelh/nyx/internal/flock"
)

const (
	// FileName is the name of the notes file in the engagement directory.
	FileName = "notes.md"

	// lockWait is how long a save waits for another save, and lockPoll how often it
	// looks.
	lockWait = 5 * time.Second
	lockPoll = 50 * time.Millisecond

	// tempPattern names the temporary file a save writes before it replaces notes.md.
	tempPattern = "." + FileName + ".*.tmp"

	// preamble starts a new notes.md.
	preamble = "# Notes\n\n`nyx view` writes this file. You can edit it by hand.\n\n"
)

// Snapshot is a note's entry as a save expects to find it on disk: whether it exists, and its
// text and last-changed time when it does.
type Snapshot struct {
	Exists  bool
	Text    string
	Changed time.Time
}

// Request is one note to save.
type Request struct {
	// Dir is the engagement directory that holds notes.md.
	Dir   string
	Value Value
	// Text is the note's new text. Empty or only whitespace deletes the note.
	Text string
	// Snapshot is the note's entry when editing began. A save whose entry on disk differs from
	// it is a conflict.
	Snapshot Snapshot
	// Overwrite saves over the entry on disk without checking for a conflict.
	Overwrite bool
	// Now is the note's last-changed time.
	Now time.Time
	// Rename replaces os.Rename for the final replacement of notes.md, so tests can make it fail.
	Rename func(oldpath, newpath string) error
}

// ConflictError means the note's entry on disk changed since editing began, so nothing was
// written. Disk is the entry as it is on disk.
type ConflictError struct {
	Disk Snapshot
}

func (e *ConflictError) Error() string {
	return "the note changed in " + FileName + " since you started editing it"
}

// Save writes one note to notes.md in r.Dir, leaving every other byte of the file as it is on
// disk, and returns the file as parsed after the write. It refuses a file with a problem, and
// returns a *ConflictError when the note changed on disk since r.Snapshot. Text that is already
// the note on disk writes nothing.
func Save(ctx context.Context, r Request) (File, error) {
	if err := checkValue(r.Value); err != nil {
		return File{}, err
	}
	text := normaliseText(r.Text)
	return apply(ctx, change{
		dir: r.Dir, value: r.Value, now: r.Now, rename: r.Rename,
		decide: func(cur Entry, exists bool) (string, error) {
			if !r.Overwrite && !r.Snapshot.matches(cur, exists) {
				return "", &ConflictError{Disk: SnapshotOf(cur, exists)}
			}
			return text, nil
		},
	})
}

// checkValue refuses a value that has no key, or that can't be written as a heading.
func checkValue(v Value) error {
	_, ok := v.Key()
	// A heading that isn't valid UTF-8 would be a problem that refuses every later save.
	if !ok || strings.ContainsAny(v.Text, "\r\n") || !utf8.ValidString(v.Text) {
		return fmt.Errorf("%q isn't a valid %s", v.Text, v.Kind)
	}
	return nil
}

// change is one change to one note, for apply.
type change struct {
	dir    string
	value  Value
	now    time.Time
	rename func(oldpath, newpath string) error
	// decide is given the note's entry as it is on disk, under the directory's lock, and gives
	// the text the note is to have: "" deletes it, or leaves it absent. An error stops the change
	// and writes nothing.
	decide func(cur Entry, exists bool) (text string, err error)
}

// apply changes one note in notes.md in c.dir under the directory's lock, leaving every other
// byte of the file as it is on disk, and returns the file as parsed after the change. It refuses
// a notes.md that isn't a regular file, without opening it, and a file with a problem. An
// existing note keeps its value as written on disk. It writes nothing when the text c.decide
// gives is the note's text, or is none for no note.
func apply(ctx context.Context, c change) (File, error) {
	var f File
	err := withFile(ctx, c.dir, c.rename, func(data []byte) ([]byte, error) {
		out, parsed, err := edit(data, c)
		f = parsed
		return out, err
	})
	return f, err
}

// withFile reads notes.md in dir under the directory's lock and writes what change makes of its
// bytes, unless that is nil or an error. It refuses a notes.md that isn't a regular file,
// without opening it.
func withFile(ctx context.Context, dir string, rename func(oldpath, newpath string) error, change func(data []byte) ([]byte, error)) error {
	lock, err := lockDir(ctx, dir)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	removeStale(dir)
	path := filepath.Join(dir, FileName)
	data, err := readFile(path)
	if err != nil {
		return err
	}
	out, err := change(data)
	if err != nil || out == nil {
		return err
	}
	return atomicfile.Write(path, out, atomicfile.Options{Perm: 0o666, KeepPerm: true, Pattern: tempPattern, Rename: rename})
}

// edit makes the change c to the note in data, the bytes of notes.md, leaving every other byte
// as it is. It returns the new bytes, nil when nothing changes, and the file as parsed after the
// change. It refuses a file with a problem.
func edit(data []byte, c change) ([]byte, File, error) {
	key, _ := c.value.Key()
	disk, spans := parse(data)
	if len(disk.Problems) > 0 {
		return nil, File{}, disk.Problems[0]
	}
	cur, exists := disk.Lookup(c.value)
	text, err := c.decide(cur, exists)
	if err != nil {
		return nil, File{}, err
	}
	if (text == "" && !exists) || (text != "" && exists && cur.Text == text) {
		return nil, disk, nil
	}
	var out []byte
	switch {
	case exists:
		sp := spanOf(spans, key)
		out = append(out, data[:sp.start]...)
		if text != "" {
			out = append(out, render(cur.Value, c.now, text)...)
		}
		out = append(out, data[sp.end:]...)
	default:
		out = appendEntry(data, render(c.value, c.now, text))
	}
	return out, Parse(out), nil
}

// Edit is one change to one note for EditAll: Text is given the note's text, "" when there is
// none, and gives the text it is to have, "" to delete it or leave it absent.
type Edit struct {
	Value Value
	Text  func(cur string, exists bool) string
}

// EditAll makes every edit to notes.md in dir under one lock and in one write, leaving every
// other byte of the file as it is on disk, and returns what each did: Created, Replaced,
// Unchanged, Deleted or Absent. Edits of one value, by key, see the text the edits before them
// gave. It refuses a value that can't be written and a file with a problem, writing nothing.
// Each note it changes is given the last-changed time now.
func EditAll(ctx context.Context, dir string, now time.Time, edits []Edit) ([]Outcome, error) {
	for _, e := range edits {
		if err := checkValue(e.Value); err != nil {
			return nil, err
		}
	}
	outcomes := make([]Outcome, len(edits))
	err := withFile(ctx, dir, nil, func(data []byte) ([]byte, error) {
		changed := false
		for i, e := range edits {
			c := change{dir: dir, value: e.Value, now: now, decide: func(cur Entry, exists bool) (string, error) {
				text := normaliseText(e.Text(cur.Text, exists))
				outcomes[i] = outcomeOf(cur.Text, exists, text)
				return text, nil
			}}
			out, _, err := edit(data, c)
			if err != nil {
				return nil, err
			}
			if out != nil {
				data, changed = out, true
			}
		}
		if !changed {
			return nil, nil
		}
		return data, nil
	})
	if err != nil {
		return nil, err
	}
	return outcomes, nil
}

// outcomeOf is what giving a note whose text is cur, when it exists, the text next does.
func outcomeOf(cur string, exists bool, next string) Outcome {
	switch {
	case !exists && next == "":
		return Absent
	case !exists:
		return Created
	case next == "":
		return Deleted
	case next == cur:
		return Unchanged
	}
	return Replaced
}

// matches reports whether the entry on disk is the snapshot's.
func (s Snapshot) matches(cur Entry, exists bool) bool {
	if s.Exists != exists {
		return false
	}
	return !exists || (s.Text == cur.Text && s.Changed.Equal(cur.Changed))
}

// SnapshotOf is the snapshot of entry e, or of no entry when exists is false.
func SnapshotOf(e Entry, exists bool) Snapshot {
	if !exists {
		return Snapshot{}
	}
	return Snapshot{Exists: true, Text: e.Text, Changed: e.Changed}
}

// spanOf is the span of the entry with key. The entry was found in the file, so it has one, and
// key, a valid value's, is never the empty key of a span with none.
func spanOf(spans []span, key Key) span {
	for _, sp := range spans {
		if sp.key == key {
			return sp
		}
	}
	return span{}
}

// appendEntry adds an entry to the end of the file's data, after a line ending and a blank line
// if there isn't one, or after the preamble of a new file.
func appendEntry(data []byte, entry string) []byte {
	if len(data) == 0 {
		return []byte(preamble + entry)
	}
	out := bytes.Clone(data)
	if out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	if lines := splitLines(out); strings.TrimSpace(lines[len(lines)-1].content) != "" {
		out = append(out, '\n')
	}
	return append(out, entry...)
}

// lockDir takes the directory's lock, waiting a few seconds for another save to finish.
func lockDir(ctx context.Context, dir string) (*flock.Lock, error) {
	wait, cancel := context.WithTimeout(ctx, lockWait)
	defer cancel()
	lock, err := flock.WaitDir(wait, dir, lockPoll)
	switch {
	case err == nil:
		return lock, nil
	case ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded):
		return nil, ErrLocked
	default:
		return nil, err
	}
}

// removeStale removes the temporary files that a save which crashed left. Only a holder of the
// directory's lock creates one, so any found is stale. Failing to remove one is not an error: a
// save that can't write fails at the write.
func removeStale(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if stale, _ := filepath.Match(tempPattern, e.Name()); stale {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// Op is what Update does to a note.
type Op int

// The operations Update does.
const (
	// Append adds the text after the note's text, separated by a blank line, creating the note
	// when there is none.
	Append Op = iota + 1
	// Replace replaces the note's text, creating the note when there is none.
	Replace
	// Delete deletes the note.
	Delete
)

// Outcome is what Update did.
type Outcome int

// The outcomes of Update.
const (
	Created Outcome = iota + 1
	Appended
	Replaced
	Deleted
	// Unchanged means Replace found the note's text already on disk and wrote nothing.
	Unchanged
	// Absent means Delete found no note and wrote nothing.
	Absent
)

// ErrLocked means another save held the directory's lock for longer than a save waits, so
// nothing was written.
var ErrLocked = errors.New("another nyx is saving " + FileName)

// ErrNoNote means Update was asked not to create the note and there was none, so nothing was
// written.
var ErrNoNote = errors.New("there is no note on that value")

// UpdateRequest is one change to one note.
type UpdateRequest struct {
	// Dir is the engagement directory that holds notes.md.
	Dir   string
	Value Value
	Op    Op
	// Text is the text to append or replace with. Delete takes none.
	Text string
	// Now is the note's last-changed time.
	Now time.Time
	// Rename replaces os.Rename for the final replacement of notes.md, so tests can make it fail.
	Rename func(oldpath, newpath string) error
	// MustExist refuses to create the note: Update returns ErrNoNote when there is none.
	MustExist bool
}

// Update changes one note in notes.md in r.Dir, leaving every other byte of the file as it is on
// disk. It returns the note as it now is, its value as stored, and what it did.
func Update(ctx context.Context, r UpdateRequest) (Entry, Outcome, error) {
	if err := checkValue(r.Value); err != nil {
		return Entry{}, 0, err
	}
	var text string
	switch r.Op {
	case Append, Replace:
		if text = normaliseText(r.Text); text == "" {
			return Entry{}, 0, errors.New("the text is empty")
		}
	case Delete:
	default:
		return Entry{}, 0, fmt.Errorf("unknown operation %d", int(r.Op))
	}

	var outcome Outcome
	var deleted Value // the deleted note's value as it was on disk
	f, err := apply(ctx, change{
		dir: r.Dir, value: r.Value, now: r.Now, rename: r.Rename,
		decide: func(cur Entry, exists bool) (string, error) {
			switch {
			case r.Op == Delete && !exists:
				outcome = Absent
				return "", nil
			case r.Op == Delete:
				outcome, deleted = Deleted, cur.Value
				return "", nil
			case !exists && r.MustExist:
				return "", ErrNoNote
			case !exists:
				outcome = Created
			case r.Op == Replace && cur.Text == text:
				outcome = Unchanged
			case r.Op == Replace:
				outcome = Replaced
			default:
				outcome = Appended
				if cur.Text != "" { // a heading with no text takes the text alone
					return cur.Text + "\n\n" + text, nil
				}
			}
			return text, nil
		},
	})
	switch {
	case err != nil:
		return Entry{}, 0, err
	case outcome == Deleted:
		return Entry{Value: deleted}, outcome, nil
	case outcome == Absent:
		return Entry{Value: r.Value}, outcome, nil
	}
	e, _ := f.Lookup(r.Value)
	return e, outcome, nil
}

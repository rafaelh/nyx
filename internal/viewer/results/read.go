package results

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// Reader reads results directories as Read does, and keeps what it read: reading the same
// directory again parses only the files whose size or modification time has changed since, and a
// tab whose files have not changed is the Tab it gave before, Version and all. A file that could
// not be read, or was modified within racyWindow of being read, is read again every time. Read
// may be called from several goroutines; the reads take turns. The zero Reader is ready to use.
type Reader struct {
	mu    sync.Mutex
	dir   string            // the directory files and tabs are from
	files map[string]parsed // by file name
	tabs  map[string]kept   // by tab name
}

// parsed is a file as parsed, before foldVariants and Prepare, and the size and modification time
// it had just before it was read.
type parsed struct {
	sec   Section
	id    uint64 // tells this parse apart from every other
	size  int64
	mod   time.Time
	reuse bool // whether the file was read and its size and time known, so the parse can be reused
}

// kept is a tab as read, and the parses it was made from.
type kept struct {
	from []uint64
	tab  Tab
}

// ids gives each parse, and each tab made from new parses, its own number; 0 is none.
var ids atomic.Uint64

// maxParsers is the most files Read reads and parses at once.
const maxParsers = 8

// Read reads every output file directly in dir, in the schema's order, checking ctx before each
// file.
func Read(ctx context.Context, dir string) (Results, error) {
	return new(Reader).Read(ctx, dir)
}

// Read reads every output file directly in dir, as the function Read does, parsing again only
// what has changed since its last read of dir.
func (r *Reader) Read(ctx context.Context, dir string) (Results, error) {
	return r.read(ctx, dir, nil)
}

// read is Read with a hook for tests: afterList, when not nil, runs once dir has been listed and
// before any file is read.
func (r *Reader) read(ctx context.Context, dir string, afterList func()) (Results, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Results{}, err
	}
	order, err := list(dir)
	if err != nil {
		return Results{}, err
	}
	if afterList != nil {
		afterList()
	}
	if dir != r.dir {
		r.dir, r.files, r.tabs = dir, nil, nil
	}

	var names []string
	for _, files := range order {
		names = append(names, files...)
	}
	got, err := r.parseAll(ctx, dir, names)
	if err != nil {
		return Results{}, err
	}

	files := make(map[string]parsed, len(names))
	tabs := make(map[string]kept, len(order))
	tabNames := TabNames()
	var res Results
	at := 0
	for i, fileNames := range order {
		var secs []Section
		var from []uint64
		for range fileNames {
			if p := got[at]; p.id != 0 { // else gone since it was listed
				files[names[at]] = p
				secs = append(secs, p.sec)
				from = append(from, p.id)
			}
			at++
		}
		name := tabNames[i]
		k, same := r.tabs[name]
		if !same || !slices.Equal(k.from, from) {
			k = kept{from: from, tab: prepareTab(name, secs)}
		}
		tabs[name] = k
		if i == len(order)-1 && len(secs) == 0 {
			break // Other is shown only when it has files
		}
		res.Tabs = append(res.Tabs, k.tab)
	}
	r.files, r.tabs = files, tabs
	res.Notes, res.NotesProblem = readNotes(dir)
	if len(res.Notes.Entries) > 0 {
		res.Shown = shownKeys(res.Tabs)
	}
	return res, nil
}

// shownKeys are the keys of the values that some row, TXT line or group heading of the files in
// tabs shows (RowShows, GroupShows), as a new map. The Other tab's files show none. It only
// reads the tabs' sections, which a Reader may give again to a later read.
func shownKeys(tabs []Tab) map[notes.Key]bool {
	shown := map[notes.Key]bool{}
	add := func(vs []notes.Value) {
		for _, v := range vs {
			if k, ok := v.Key(); ok {
				shown[k] = true
			}
		}
	}
	ts := TechnologiesOf(tabs)
	for _, tab := range tabs {
		if tab.Name == otherTab {
			continue
		}
		for _, sec := range tab.Sections {
			for _, row := range sec.Rows {
				add(RowShows(sec, row, ts, nil))
			}
			for gi := range sec.Groups {
				add(GroupShows(sec, gi))
			}
		}
	}
	return shown
}

// readNotes reads notes.md in dir, every time and without keeping it. It gives the notes it could
// read and why the file can't be saved over: the error that stopped it being read when it exists
// but can't be, else the first problem in its text. A folder with no notes.md has no notes and
// no problem. A notes.md that is not a regular file is not opened, as opening a named pipe waits
// for a writer.
func readNotes(dir string) (notes.File, error) {
	path := filepath.Join(dir, notes.FileName)
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return notes.File{}, nil
	}
	if err == nil && !info.Mode().IsRegular() {
		return notes.File{}, errors.New("cannot read " + notes.FileName + ": not a regular file")
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return notes.File{}, nil
	}
	if err != nil {
		return notes.File{}, errors.New("cannot read " + notes.FileName + ": " + sanitize.Line(reason(err).Error()))
	}
	f := notes.Parse(data)
	return f, f.Err()
}

// prepareTab is the tab called name of the files parsed as secs, their variants folded and each
// prepared, with a new Version.
func prepareTab(name string, secs []Section) Tab {
	tab := Tab{Name: name, Sections: secs, Version: ids.Add(1)}
	foldVariants(tab.Sections)
	for si := range tab.Sections {
		tab.Sections[si] = Prepare(tab.Sections[si])
	}
	return tab
}

// parseAll parses the files names in dir, a few at a time and in order, reusing the parses of
// those unchanged since the last read. A file gone since it was listed has a zero parsed. It
// checks ctx before each file and returns its error once those under way are done.
func (r *Reader) parseAll(ctx context.Context, dir string, names []string) ([]parsed, error) {
	out := make([]parsed, len(names))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(maxParsers, runtime.GOMAXPROCS(0), len(names)) {
		wg.Go(func() {
			for i := range next {
				out[i] = r.parse(dir, names[i])
			}
		})
	}
	for i := range names {
		if ctx.Err() != nil {
			break
		}
		next <- i
	}
	close(next)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// parse is file name in dir as parsed, the last read's parse when its size and modification time
// are as they were, or a zero parsed when it has gone or is no longer a regular file. It only
// reads r.files, which no read changes until its parses are done.
func (r *Reader) parse(dir, name string) parsed {
	info, statErr := os.Stat(filepath.Join(dir, name))
	if errors.Is(statErr, fs.ErrNotExist) || statErr == nil && !info.Mode().IsRegular() {
		return parsed{}
	}
	if old, ok := r.files[name]; ok && statErr == nil && old.reuse &&
		old.size == info.Size() && old.mod.Equal(info.ModTime()) {
		return old
	}
	s, readOK, ok := readFile(dir, name)
	if !ok {
		return parsed{}
	}
	p := parsed{sec: s, id: ids.Add(1)}
	if statErr == nil && readOK && time.Since(info.ModTime()) >= racyWindow {
		p.size, p.mod, p.reuse = info.Size(), info.ModTime(), true
	}
	return p
}

// racyWindow is how long after its modification time a file's parse can be reused. A file
// written again sooner, within its file system's timestamp granularity and at the same size,
// would look unchanged, so it is read again until it is older than this.
const racyWindow = 2 * time.Second

// list names the files to read in dir for each tab, in order: the schema's tabs, then Other.
// Dot-names, directories and anything that is not a regular file are left out.
func list(dir string) ([][]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	present := map[string]bool{}
	var others, risks []string
	for _, e := range entries {
		name := e.Name()
		isKnown := known(name)
		var into *[]string
		switch {
		case strings.HasPrefix(name, "."):
			continue
		case isKnown:
		case schema.IsRiskFile(name):
			into = &risks
		case strings.HasSuffix(name, ".csv") || strings.HasSuffix(name, ".txt"):
			into = &others
		default:
			continue
		}
		if !isRegular(filepath.Join(dir, name)) {
			continue
		}
		if isKnown {
			present[name] = true
		} else {
			*into = append(*into, name)
		}
	}
	slices.Sort(risks)
	slices.Sort(others)
	tabs := schema.Tabs()
	order := make([][]string, 0, len(tabs)+1)
	for _, t := range tabs {
		var files []string
		for i, f := range t.Files {
			if present[f.Name] {
				files = append(files, f.Name)
			}
			// The risk files the schema does not know follow the last one it does.
			if schema.IsRiskFile(f.Name) && (i+1 == len(t.Files) || !schema.IsRiskFile(t.Files[i+1].Name)) {
				files = append(files, risks...)
			}
		}
		order = append(order, files)
	}
	return append(order, others), nil
}

// readFile reads and parses one file, which read then prepares (Prepare). ok is false when the
// file has gone since it was listed, and read false when it could not be read.
func readFile(dir, name string) (s Section, read, ok bool) {
	s = Section{File: sanitize.Line(name), Format: CSV}
	if strings.HasSuffix(name, ".txt") {
		s.Format = TXT
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return Section{}, false, false
	}
	if err != nil {
		s.Problem = "cannot read: " + sanitize.Line(reason(err).Error())
		return s, false, true
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if s.Format == TXT {
		parseTXT(&s, data)
	} else {
		parseCSV(&s, data)
	}
	return s, true, true
}

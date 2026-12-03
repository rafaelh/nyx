// Package results finds a directory of nyx recon results and reads its output files into the
// sections nyx view shows. It does file I/O and no terminal work: it lists directories, stats
// files and reads the .csv and .txt files directly in a results directory, and never opens the
// state database, takes a lock or writes anything.
package results

import (
	"context"
	"fmt"

	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// Found is what Find found.
type Found struct {
	// Parent is the absolute directory Find was given.
	Parent string
	// Dir is the absolute results directory to open: Parent itself or its one results
	// subdirectory. It is empty when Choices is set.
	Dir string
	// Choices are the names of Parent's immediate subdirectories that are results directories,
	// in byte order, when there are several.
	Choices []string
}

// NotFoundError is Find's error: dir holds no results, or (Err set) could not be read.
type NotFoundError struct {
	Dir string // the absolute directory
	Err error  // why it could not be read; nil when it was read and holds no results
}

func (e *NotFoundError) Error() string {
	if e.Err == nil {
		return "no nyx recon results in " + sanitize.Line(e.Dir)
	}
	return fmt.Sprintf("cannot read %s: %s", sanitize.Line(e.Dir), sanitize.Line(e.Err.Error()))
}

func (e *NotFoundError) Unwrap() error { return e.Err }

// Format is how a section's file is laid out.
type Format int

// The formats of an output file.
const (
	CSV Format = iota
	TXT
)

// Cell is one sanitised value and its width in terminal cells.
type Cell struct {
	Text  string
	Width int
}

// Section is one file of a tab.
type Section struct {
	File   string // the file's name, sanitised
	Format Format
	Header []Cell   // a CSV's header row; nil for a TXT file and an empty CSV
	Rows   [][]Cell // a CSV's rows, or a TXT file's lines (one cell each)
	// Problem replaces the rows when the file could not be read or parsed:
	// "cannot read: <reason>" or "cannot parse: <reason>".
	Problem string
}

// Tab is one tab and the sections of the files it shows that exist.
type Tab struct {
	Name     string
	Sections []Section
}

// Results are the tabs to show: the first seven always, Other only when it has files.
type Results struct {
	Tabs []Tab
}

// Read reads every output file directly in dir, in the tab table's order, checking ctx between
// files.
func Read(ctx context.Context, dir string) (Results, error) {
	return read(ctx, dir, nil)
}

package query

import (
	"path/filepath"

	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// ListInput is a stored input of an engagement: its type (root, org, asn or cidr) and value.
type ListInput struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// ListEntry is one engagement of the list: its inputs and exclusions, its last run, and its
// current finding counts by severity. An engagement whose state can't be read has only a Name
// and an Error.
type ListEntry struct {
	Name       string         `json:"name"`
	Inputs     []ListInput    `json:"inputs"`
	Exclusions []string       `json:"exclusions"`
	Run        *RunInfo       `json:"run"`
	Files      *FilesInfo     `json:"files"`
	Findings   map[string]int `json:"findings"`
	// Error is why the state can't be read; "" when it can.
	Error string `json:"error"`
}

// List reads each engagement in outputDir, in name order, with only its inputs, its recorded run
// info and its current finding records. It writes and locks nothing, and an engagement it can't
// read is listed with its error. A missing or empty directory lists nothing.
func List(outputDir string) []ListEntry {
	entries := []ListEntry{}
	for _, name := range engagement.List(outputDir) {
		entries = append(entries, readListEntry(filepath.Join(outputDir, name), name))
	}
	return entries
}

// readListEntry reads one engagement, naming it name.
func readListEntry(dir, name string) ListEntry {
	e := ListEntry{Name: name}
	db, err := engagement.OpenReadOnly(dir)
	if err != nil {
		e.Error = err.Error()
		return e
	}
	defer db.Close()
	if err := db.View(func(r store.Reader) error {
		e = ListEntry{Name: name} // View may call again
		return fillListEntry(&e, r, dir)
	}); err != nil {
		return ListEntry{Name: name, Error: err.Error()}
	}
	return e
}

// fillListEntry reads the entry's contents in one view of the engagement.
func fillListEntry(e *ListEntry, r store.Reader, dir string) error {
	// The lock is read before the data and again after it, as Build reads it.
	heldBefore, err := engagement.Running(dir)
	if err != nil {
		return err
	}
	rows, err := r.Inputs()
	if err != nil {
		return err
	}
	e.Inputs, e.Exclusions = []ListInput{}, []string{}
	for _, in := range rows {
		if in.Kind == engagement.InputExclusion {
			e.Exclusions = append(e.Exclusions, in.Value)
		} else {
			e.Inputs = append(e.Inputs, ListInput{Type: in.Kind, Value: in.Value})
		}
	}
	rec, err := r.RunInfo()
	if err != nil {
		return err
	}
	if e.Findings, err = FindingCounts(r); err != nil {
		return err
	}
	held, err := engagement.Running(dir)
	if err != nil {
		return err
	}
	info := newRunInfo(rec, heldBefore || held)
	e.Run = &info
	e.Files = newFilesInfo(rec)
	return nil
}

// FindingCounts counts the current finding records by severity, storage-unattributed ones
// included, so they equal the findings list's unfiltered total. High, medium and low are always
// present.
func FindingCounts(r store.Reader) (map[string]int, error) {
	recs, err := r.Records(kinds.Finding.Name(), nil)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, s := range FindingSeverities {
		counts[s] = 0
	}
	for _, rec := range recs {
		if sev := rec.Str("severity"); rec.Current && sev != "" {
			counts[sev]++
		}
	}
	return counts, nil
}

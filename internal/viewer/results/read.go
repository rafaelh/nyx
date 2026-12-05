package results

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// read is Read with a hook for tests: afterList, when not nil, runs once dir has been listed and
// before any file is read.
func read(ctx context.Context, dir string, afterList func()) (Results, error) {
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

	names := TabNames()
	var res Results
	for i, files := range order {
		tab := Tab{Name: names[i]}
		for _, name := range files {
			if err := ctx.Err(); err != nil {
				return Results{}, err
			}
			if s, ok := readFile(dir, name); ok {
				tab.Sections = append(tab.Sections, s)
			}
		}
		foldVariants(tab.Sections)
		for si := range tab.Sections {
			tab.Sections[si] = Prepare(tab.Sections[si])
		}
		if i == len(order)-1 && len(tab.Sections) == 0 {
			break // Other is shown only when it has files
		}
		res.Tabs = append(res.Tabs, tab)
	}
	return res, nil
}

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

// readFile reads and parses one file, which read then prepares (Prepare). It reports false when
// the file has gone since it was listed.
func readFile(dir, name string) (Section, bool) {
	s := Section{File: sanitize.Line(name), Format: CSV}
	if strings.HasSuffix(name, ".txt") {
		s.Format = TXT
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return Section{}, false
	}
	if err != nil {
		s.Problem = "cannot read: " + sanitize.Line(reason(err).Error())
		return s, true
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if s.Format == TXT {
		parseTXT(&s, data)
	} else {
		parseCSV(&s, data)
	}
	return s, true
}

package results

import (
	"cmp"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// TechnologiesFile is the file whose rows say which technologies each host and port shows.
const TechnologiesFile = "technologies.csv"

// Technology is a current row of the technologies file, as nyx view shows it in the detail of a
// row that names its host.
type Technology struct {
	Name, Version string
	Categories    []string
	ports         []string // the ports it was seen on, as nyx view combines them
}

// Technologies are the current technologies, by the host or address they were seen on.
type Technologies struct {
	hosts map[string][]Technology // by lower-cased host or address
}

// TechnologiesOf are the current rows of the technologies file in tabs.
func TechnologiesOf(tabs []Tab) Technologies {
	out := Technologies{hosts: map[string][]Technology{}}
	for _, t := range tabs {
		for _, sec := range t.Sections {
			if sec.File != TechnologiesFile || sec.Problem != "" || sec.Format != CSV {
				continue
			}
			at := func(row []Cell, name string) string { return CellAt(row, ColumnIndex(sec.Header, name)).Text }
			for _, row := range sec.Rows {
				host := strings.ToLower(at(row, "host"))
				if IsOld(sec, row) || at(row, "technology") == "" || host == "" {
					continue
				}
				out.hosts[host] = append(out.hosts[host], Technology{
					Name: at(row, "technology"), Version: at(row, "version"),
					Categories: items(at(row, "categories"), ListSeparator(sec.File, "categories")),
					ports:      items(at(row, "port"), ListSeparator(sec.File, "port")),
				})
			}
		}
	}
	return out
}

// About are the technologies seen on the hosts and addresses row of sec names (the values of its
// host and address columns and the hosts of its URL columns), and only on its port when it has
// a port column with a value, and in the resolutions file only those that fit its record type
// (fitsRecord): each name and version once, sorted. A row no longer current, a row of the
// technologies file itself, and a row of a file the schema marks NoTechnologies, has none.
func (t Technologies) About(sec Section, row []Cell) []Technology {
	if len(t.hosts) == 0 || sec.Format != CSV || sec.File == TechnologiesFile || IsOld(sec, row) {
		return nil
	}
	if f, ok := schema.Lookup(sec.File); ok && f.NoTechnologies {
		return nil
	}
	port := CellAt(row, ColumnIndex(sec.Header, "port")).Text
	var out []Technology
	for _, h := range namedHosts(sec, row) {
		for _, tc := range t.hosts[h] {
			if port != "" && !slices.Contains(tc.ports, port) || !tc.fitsRecord(sec, row) {
				continue
			}
			if !slices.ContainsFunc(out, func(o Technology) bool { return o.Name == tc.Name && o.Version == tc.Version }) {
				out = append(out, tc)
			}
		}
	}
	slices.SortFunc(out, func(a, b Technology) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.Version, b.Version))
	})
	return out
}

// items are the items of the list v joined with sep, or nil when v is empty.
func items(v, sep string) []string {
	if v == "" {
		return nil
	}
	if sep == "" {
		return []string{v}
	}
	return strings.Split(v, sep)
}

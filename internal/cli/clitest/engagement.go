package clitest

import (
	"database/sql"
	"encoding/csv"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	_ "modernc.org/sqlite"
)

func (h *Harness) Engagement(name string) string { return filepath.Join(h.OutputDir, name) }

func (h *Harness) ReadOut(name, file string) string {
	h.T.Helper()
	b, err := os.ReadFile(filepath.Join(h.OutputDir, name, file))
	if os.IsNotExist(err) {
		return "" // a file with no rows is not written
	}
	if err != nil {
		h.T.Fatal(err)
	}
	return string(b)
}

// OpenDB lazily opens committed engagement state for the test lifetime. Idle connections do not
// retain the run lock.
func (h *Harness) OpenDB(name string) *sql.DB {
	h.T.Helper()
	path := schema.StatePath(h.Engagement(name))
	h.dbMu.Lock()
	defer h.dbMu.Unlock()
	if db, ok := h.dbs[path]; ok {
		return db
	}
	if h.dbs == nil {
		h.dbs = map[string]*sql.DB{}
	}
	db := OpenDatabase(h.T, path)
	h.dbs[path] = db
	return db
}

func OpenDatabase(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func QueryStrings(t *testing.T, db *sql.DB, q string, args ...any) []string {
	t.Helper()
	rows, err := db.Query(q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

func (h *Harness) Completed(name, procedure string) []string {
	return QueryStrings(h.T, h.OpenDB(name), "SELECT key FROM jobs WHERE procedure=?", procedure)
}

func WriteFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Exported is the result of one export.
type Exported struct {
	Code           int
	Stdout, Stderr string
}

// Export runs `nyx recon export` through the harness and returns what it wrote.
func Export(h *Harness, args ...string) Exported {
	h.T.Helper()
	code := h.ExportExec(args...)
	return Exported{code, h.Stdout.String(), h.Stderr.String()}
}

// ExLine is one exported line.
type ExLine = Event

func (l ExLine) Attrs() map[string]any {
	m, _ := l["attrs"].(map[string]any)
	return m
}

// Procedures is the line's procedures list, nil when the line has none or it is not a list of
// names.
func (l ExLine) Procedures() []string {
	list, _ := l["procedures"].([]any)
	var out []string
	for _, s := range list {
		name, ok := s.(string)
		if !ok {
			return nil
		}
		out = append(out, name)
	}
	return out
}

// HasProcedures reports whether the line has a procedures key holding a list, empty or not.
func (l ExLine) HasProcedures() bool {
	_, ok := l["procedures"].([]any)
	return ok
}

func (e Exported) Lines(t *testing.T) []ExLine {
	t.Helper()
	return jsonLines(t, e.Stdout)
}

// ExportLine returns the one line of the kind and key.
func ExportLine(t *testing.T, lines []ExLine, kind, key string) ExLine {
	t.Helper()
	var got []ExLine
	for _, l := range lines {
		if l.StringValue("kind") == kind && l.StringValue("key") == key {
			got = append(got, l)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want one %s %q line, got %d", kind, key, len(got))
	}
	return got[0]
}

func SnapshotDir(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			out[rel+"/"] = ""
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[rel] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// ExportExec runs nyx recon export through the harness, so its stdout and stderr are the
// harness's, which h.Failed checks.
func (h *Harness) ExportExec(args ...string) int {
	h.T.Helper()
	return h.Run(append([]string{"recon", "export", "--output-dir", h.OutputDir}, args...)...)
}

func Find(rows []map[string]string, col, val string) map[string]string {
	for _, r := range rows {
		if r[col] == val {
			return r
		}
	}
	return nil
}

const Engagement = "example.com"

// End-of-life tests derive findings from stored web/banner versions and the current date.

const EOLFile = "risk-eol-software.csv"

func CSVRows(t *testing.T, body string) [][]string {
	t.Helper()
	r, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("csv: %v\n%s", err, body)
	}
	return r
}

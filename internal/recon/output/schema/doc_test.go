package schema_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// oneLine reports whether doc is a description of one line: not blank, and with no line break.
func oneLine(doc string) bool {
	return strings.TrimSpace(doc) != "" && !strings.ContainsAny(doc, "\r\n")
}

// Every file, and every column of every file, has a one-line description for nyx help files.
func TestFiles_EveryFileAndColumnIsDescribed(t *testing.T) {
	t.Parallel()
	for _, f := range schema.Files() {
		if !oneLine(f.Doc) {
			t.Errorf("%s: Doc = %q, want one line describing the file", f.Name, f.Doc)
		}
		for _, c := range f.Columns {
			if !oneLine(c.Doc) {
				t.Errorf("%s %s: Doc = %q, want one line describing the column", f.Name, c.Name, c.Doc)
			}
		}
	}
}

// joinKeys are the asset keys a join group may have.
var joinKeys = []string{"hostname", "address", "address:port", "origin", "url"}

// Every join group is one asset key of its own, and lists the columns of at least two files. Each
// member names a file the schema knows and columns of that file, and says in one line how a value
// becomes the key.
func TestJoins_NameExistingFilesAndColumns(t *testing.T) {
	t.Parallel()
	joins := schema.Joins()
	if len(joins) == 0 {
		t.Fatal("the schema has no join groups")
	}
	seen := map[string]bool{}
	for _, j := range joins {
		if !slices.Contains(joinKeys, j.Key) {
			t.Errorf("join group key %q is not one of %v", j.Key, joinKeys)
		}
		if seen[j.Key] {
			t.Errorf("there are two join groups for the key %q", j.Key)
		}
		seen[j.Key] = true
		files := map[string]bool{}
		for _, m := range j.Members {
			files[m.File] = true
			f, ok := schema.Lookup(m.File)
			if !ok {
				t.Errorf("%s: member file %q is not in the schema", j.Key, m.File)
				continue
			}
			if len(m.Columns) == 0 {
				t.Errorf("%s: the member of %s names no column", j.Key, m.File)
			}
			for _, c := range m.Columns {
				if _, ok := f.Column(c); !ok {
					t.Errorf("%s: member %s names column %q, which it lacks", j.Key, m.File, c)
				}
			}
			if !oneLine(m.How) {
				t.Errorf("%s: member %s %v: How = %q, want one line saying how a value becomes the key", j.Key, m.File, m.Columns, m.How)
			}
		}
		if len(files) < 2 {
			t.Errorf("join group %q lists the columns of %d file(s), want at least two", j.Key, len(files))
		}
	}
}

// Every link between a file's rows and a findings category is a join: the row's key columns and
// the finding's are members of one group.
func TestJoins_HoldEveryFindingsLink(t *testing.T) {
	t.Parallel()
	joins := schema.Joins()
	has := func(j schema.Join, file string, columns []string) bool {
		return slices.ContainsFunc(j.Members, func(m schema.JoinMember) bool {
			return m.File == file && slices.Equal(m.Columns, columns)
		})
	}
	links := 0
	for _, f := range schema.Files() {
		for _, ln := range f.Findings {
			links++
			risk := schema.RiskFile(ln.Category)
			if !slices.ContainsFunc(joins, func(j schema.Join) bool {
				return has(j, f.Name, ln.Row.Columns()) && has(j, risk, ln.Finding.Columns())
			}) {
				t.Errorf("no join group holds both %s %v and %s %v", f.Name, ln.Row.Columns(), risk, ln.Finding.Columns())
			}
		}
	}
	if links == 0 {
		t.Fatal("the schema has no findings links")
	}
}

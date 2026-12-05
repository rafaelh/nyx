package output_test

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"slices"

	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/store"
)

// cmURL is the match URL of a test repository.
func cmURL(repo string) string { return "https://github.com/acme/" + repo + "/blob/main/f.yml" }

// cmRec is a code-mention record of kind, first seen on first.
func cmRec(kind, repo string, current bool, first string) store.Record {
	r := srec(kind, cmURL(repo), current)
	if current {
		r.Attrs = map[string]any{"root": "example.com", "repository": "acme/" + repo, "path": "f.yml", "hostnames": ""}
	}
	r.FirstSeen = first
	return r
}

// code-mentions.csv lists public mentions whether current or not, a legacy mention only while it
// is current and no public record has its URL, and one row for a URL both kinds hold, first seen
// when the earlier of the two was.
func TestCodeMentionsFile_LegacyAndPublic(t *testing.T) {
	t.Parallel()
	outside := srec("code_mention", cmURL("outside"), true, "root", "other.org", "repository", "acme/outside", "path", "f.yml", "hostnames", "")
	both := cmRec("public_code_mention", "both", true, "2026-11-01")
	both.Attrs["repository"] = "acme/both-public"
	snap := snapshot(map[string][]store.Record{
		"public_code_mention": {
			cmRec("public_code_mention", "pub", true, "2026-10-01"),
			cmRec("public_code_mention", "pub-gone", false, "2026-10-01"),
			both,
			cmRec("public_code_mention", "both-gone", false, "2026-10-20"),
		},
		"code_mention": {
			cmRec("code_mention", "legacy", true, "2026-10-01"),
			cmRec("code_mention", "legacy-gone", false, "2026-10-01"),
			cmRec("code_mention", "both", true, "2026-09-01"),
			cmRec("code_mention", "both-gone", true, "2026-09-15"),
			outside,
		},
	})
	f := file(t, "code-mentions.csv")
	byURL := map[string][]map[string]string{}
	for _, r := range f.Rows(snap) {
		m := cellMap(f, r)
		m["current"] = map[bool]string{true: "true", false: "false"}[r.Current]
		m["first_seen"] = r.FirstSeen
		byURL[m["url"]] = append(byURL[m["url"]], m)
	}
	one := func(repo string) map[string]string {
		t.Helper()
		rows := byURL[cmURL(repo)]
		if len(rows) != 1 {
			t.Errorf("%s: %d rows, want 1: %v", repo, len(rows), rows)
			return nil
		}
		return rows[0]
	}
	if r := one("pub"); r != nil && (r["current"] != "true" || r["repository"] != "acme/pub" || r["root"] != "example.com") {
		t.Errorf("public row = %v", r)
	}
	if r := one("pub-gone"); r != nil && r["current"] != "false" {
		t.Errorf("public row no longer current = %v", r)
	}
	if r := one("legacy"); r != nil && (r["current"] != "true" || r["repository"] != "acme/legacy" || r["root"] != "example.com") {
		t.Errorf("current legacy row = %v", r)
	}
	if rows := byURL[cmURL("legacy-gone")]; len(rows) != 0 {
		t.Errorf("a legacy mention no longer current is listed: %v", rows)
	}
	if rows := byURL[cmURL("outside")]; len(rows) != 0 {
		t.Errorf("a legacy mention of a root out of scope is listed: %v", rows)
	}
	if r := one("both"); r != nil && (r["current"] != "true" || r["repository"] != "acme/both-public" || r["first_seen"] != "2026-09-01") {
		t.Errorf("row of a URL both kinds hold = %v, want the public row, first seen 2026-09-01", r)
	}
	one("both-gone") // a public record holds the URL, so the legacy row is not listed beside it
	if n := len(byURL); n != 5 {
		t.Errorf("%d URLs listed, want 5: %v", n, byURL)
	}
}

// A mention lists the line it was found on, and whether its repository is archived: true, false,
// or empty when GitHub was not asked, as for a mention recorded before nyx asked.
func TestCodeMentionsFile_SnippetAndArchived(t *testing.T) {
	t.Parallel()
	archived := cmRec("public_code_mention", "old", true, "2026-12-01")
	archived.Attrs["archived"] = true
	archived.Attrs["snippet"] = `<a href="https://www.example.com/x">`
	live := cmRec("public_code_mention", "live", true, "2026-12-01")
	live.Attrs["archived"] = false
	snap := snapshot(map[string][]store.Record{"public_code_mention": {
		archived, live, cmRec("public_code_mention", "earlier", true, "2026-10-01"),
	}})
	f := file(t, "code-mentions.csv")
	got := map[string]map[string]string{}
	for _, r := range f.Rows(snap) {
		m := cellMap(f, r)
		got[m["url"]] = m
	}
	for repo, want := range map[string][2]string{
		"old":     {"true", `<a href="https://www.example.com/x">`},
		"live":    {"false", ""},
		"earlier": {"", ""},
	} {
		if m := got[cmURL(repo)]; m["archived"] != want[0] || m["snippet"] != want[1] {
			t.Errorf("%s: archived %q snippet %q, want %q %q", repo, m["archived"], m["snippet"], want[0], want[1])
		}
	}
}

// cmCSVSnapshot holds a mention whose neighbouring fields all differ, and one recorded before nyx
// asked GitHub whether a repository is archived or kept the matched lines.
func cmCSVSnapshot() output.Snapshot {
	full := cmRec("public_code_mention", "full", true, "2026-10-01")
	full.Attrs["path"] = "deploy/values.yml"
	full.Attrs["hostnames"] = "a.example.com;b.example.com"
	full.Attrs["archived"] = true
	full.Attrs["snippet"] = "host: a.example.com"
	return snapshot(map[string][]store.Record{"public_code_mention": {
		full, cmRec("public_code_mention", "older", true, "2026-09-01"),
	}})
}

// renderCSV writes f's rows of snap and returns its header and records.
func renderCSV(t *testing.T, f output.File, snap output.Snapshot) (header []string, records [][]string) {
	t.Helper()
	dir := t.TempDir()
	if err := output.Render(dir, []output.File{f}, snap, false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, f.Name))
	if err != nil {
		t.Fatal(err)
	}
	all, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil || len(all) == 0 {
		t.Fatalf("read %s: %v, %d lines", f.Name, err, len(all))
	}
	return all[0], all[1:]
}

// code-mentions.csv keeps the header and rows it had when its values were placed by position.
func TestCodeMentionsCSV_Production(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := output.Render(dir, []output.File{file(t, "code-mentions.csv")}, cmCSVSnapshot(), false); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "code-mentions.csv"))
	if err != nil {
		t.Fatal(err)
	}
	want := "repository,path,url,hostnames,root,archived,snippet,current,first_seen,last_seen\n" +
		"acme/full,deploy/values.yml,https://github.com/acme/full/blob/main/f.yml,a.example.com;b.example.com,example.com,true,host: a.example.com,true,2026-10-01,2026-11-01\n" +
		"acme/older,f.yml,https://github.com/acme/older/blob/main/f.yml,,example.com,,,true,2026-09-01,2026-11-01\n"
	if string(got) != want {
		t.Errorf("code-mentions.csv =\n%s\nwant\n%s", got, want)
	}
}

// Each value of code-mentions.csv stays under its own header when the schema orders the columns
// differently, and an older record leaves its optional fields empty.
func TestCodeMentionsCSV_Reordered(t *testing.T) {
	t.Parallel()
	sf := schema.MustLookup("code-mentions.csv")
	sf.Columns = slices.Clone(sf.Columns)
	slices.Reverse(sf.Columns)
	f := output.File{Name: sf.Name, Format: output.CSV, Columns: sf.Names(), Rows: output.CodeMentionRows(sf)}
	header, records := renderCSV(t, f, cmCSVSnapshot())
	if want := append(sf.Names(), schema.RunColumns...); !slices.Equal(header, want) {
		t.Fatalf("header = %v, want %v", header, want)
	}
	byRepo := map[string]map[string]string{}
	for _, rec := range records {
		m := map[string]string{}
		for i, h := range header {
			m[h] = rec[i]
		}
		byRepo[m["repository"]] = m
	}
	for repo, want := range map[string]map[string]string{
		"acme/full": {
			"path": "deploy/values.yml", "url": cmURL("full"), "hostnames": "a.example.com;b.example.com",
			"root": "example.com", "archived": "true", "snippet": "host: a.example.com",
			"current": "true", "first_seen": "2026-10-01", "last_seen": "2026-11-01",
		},
		"acme/older": {
			"path": "f.yml", "url": cmURL("older"), "hostnames": "", "root": "example.com", "archived": "", "snippet": "",
			"current": "true", "first_seen": "2026-09-01", "last_seen": "2026-11-01",
		},
	} {
		got := byRepo[repo]
		for col, v := range want {
			if got[col] != v {
				t.Errorf("%s: %s = %q, want %q", repo, col, got[col], v)
			}
		}
	}
}

// Binding a value to a column the file does not have, a run column included, or leaving a column
// out panics, and an empty value is kept.
func TestBindCells(t *testing.T) {
	t.Parallel()
	f := schema.File{Name: "t.csv", Columns: []schema.Column{{Name: "a"}, {Name: "b"}}}
	if got := output.BindCells(f, map[string]string{"b": "B", "a": ""}); !slices.Equal(got, []string{"", "B"}) {
		t.Errorf("cells = %q, want [\"\" \"B\"]", got)
	}
	for name, values := range map[string]map[string]string{
		"unknown": {"a": "A", "b": "B", "c": "C"},
		"run":     {"a": "A", "b": "B", "current": "true"},
		"missing": {"a": "A"},
		"swapped": {"a": "A", "c": "B"},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			output.BindCells(f, values)
		}()
	}
}

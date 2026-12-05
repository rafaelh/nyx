package output_test

import (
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

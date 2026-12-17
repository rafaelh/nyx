package findings_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// mentionURL is the GitHub link of path in repo.
func mentionURL(repo, path string) string { return "https://github.com/" + repo + "/blob/main/" + path }

// mention seeds a current code mention of kind for root, of path in repo, with snippet and
// hostnames, and returns its URL.
func (f *fixture) mention(kind, root, repo, path, snippet, hostnames string) string {
	u := mentionURL(repo, path)
	f.add(rec(kind, u, "root", root, "repository", repo, "path", path, "hostnames", hostnames, "snippet", snippet))
	return u
}

// codeSecrets are the code-secret findings among fs.
func codeSecrets(fs []findings.Finding) []findings.Finding {
	var out []findings.Finding
	for _, x := range fs {
		if x.Category == findings.CodeSecret {
			out = append(out, x)
		}
	}
	return out
}

// A public file whose lines around the root hold a password is one medium finding on the file's
// URL. It names the file, repository and root, and states the lines that hold a secret as found,
// so a reviewer can check the value without opening the file.
func TestCodeSecret(t *testing.T) {
	t.Parallel()
	f := newFixture()
	u := f.mention("public_code_mention", "example.com", "acme/deploy", "env/prod.env",
		"DB_HOST=db.example.com\nACME_DB_PASS=hunter2-prod\nAPI_TOKEN='tok_abcd1234'", "db.example.com")
	got := codeSecrets(f.derive(t))
	wantSet(t, got, "code-secret/secret=medium")
	if len(got) != 1 {
		return
	}
	x := got[0]
	if x.Key() != "code-secret|secret|"+u || x.Target != u || x.Attrs["url"] != u {
		t.Errorf("key %q, target %q, url %v", x.Key(), x.Target, x.Attrs["url"])
	}
	if s, _ := x.Attrs["secret_types"].([]string); !slices.Equal(s, []string{"password", "token"}) {
		t.Errorf("secret_types = %v", x.Attrs["secret_types"])
	}
	if x.Attrs["repository"] != "acme/deploy" || x.Attrs["path"] != "env/prod.env" || x.Attrs["root"] != "example.com" {
		t.Errorf("attrs = %v", x.Attrs)
	}
	if h, _ := x.Attrs["hostnames"].([]string); !slices.Equal(h, []string{"db.example.com"}) {
		t.Errorf("hostnames = %v", x.Attrs["hostnames"])
	}
	if want := "DB_HOST=db.example.com\nACME_DB_PASS=hunter2-prod\nAPI_TOKEN='tok_abcd1234'"; x.Attrs["snippet"] != want {
		t.Errorf("snippet = %q, want %q", x.Attrs["snippet"], want)
	}
	if want := "env/prod.env in the public repository acme/deploy, next to example.com, appears to hold a secret " +
		"(password, token): ACME_DB_PASS=hunter2-prod / API_TOKEN='tok_abcd1234'. Check whether the value is real; if it is, " +
		"rotate it, as removing it from the file leaves it in the repository's history"; x.Detail != want {
		t.Errorf("detail = %q\nwant     %q", x.Detail, want)
	}
	if !slices.Equal(x.Evidence, []kinds.Ref{kinds.RefTo(kinds.CodeMention, u)}) {
		t.Errorf("evidence = %v", x.Evidence)
	}
	if text := x.FoundText(); text != "possible password, token in public code "+u {
		t.Errorf("found text = %q", text)
	}
}

// An archived repository is still public, and the detail says so.
func TestCodeSecret_Archived(t *testing.T) {
	t.Parallel()
	f := newFixture()
	u := f.mention("public_code_mention", "example.com", "acme/old", "id_rsa",
		"# vpn.example.com\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA", "vpn.example.com")
	f.recs["public_code_mention"][0].Attrs["archived"] = true
	got := codeSecrets(f.derive(t))
	wantSet(t, got, "code-secret/secret=medium")
	if len(got) == 1 {
		x := got[0]
		if x.Target != u || !strings.Contains(x.Detail, "The repository is archived, but anyone can still read it.") ||
			!strings.Contains(x.Detail, "(private-key): -----BEGIN OPENSSH PRIVATE KEY-----.") {
			t.Errorf("finding = %q %q", x.Target, x.Detail)
		}
	}
}

// Only a current public mention, of a root in scope, whose snippet holds a likely secret is a
// finding.
func TestCodeSecret_Not(t *testing.T) {
	t.Parallel()
	for name, mod := range map[string]func(*fixture){
		"no secret": func(f *fixture) {
			f.mention("public_code_mention", "example.com", "acme/a", "a.yml", "host: www.example.com", "www.example.com")
		},
		"a placeholder": func(f *fixture) {
			f.mention("public_code_mention", "example.com", "acme/a", "a.yml", "host: db.example.com\npassword: ${DB_PASS}", "")
		},
		"no snippet": func(f *fixture) {
			f.mention("public_code_mention", "example.com", "acme/a", "a.yml", "", "")
		},
		"a legacy mention": func(f *fixture) {
			f.mention("code_mention", "example.com", "acme/a", "a.env", "DB_PASS=hunter2-prod", "")
		},
		"no longer current": func(f *fixture) {
			f.mention("public_code_mention", "example.com", "acme/a", "a.env", "DB_PASS=hunter2-prod", "")
			f.recs["public_code_mention"][0].Current = false
		},
		"a root out of scope": func(f *fixture) {
			f.mention("public_code_mention", "other.org", "acme/a", "a.env", "DB_PASS=hunter2-prod", "")
		},
	} {
		f := newFixture()
		mod(f)
		if got := codeSecrets(f.derive(t)); len(got) != 0 {
			t.Errorf("%s: unexpected %v", name, got)
		}
	}
}

package procedures_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// A public file whose lines around the root hold a database password is a medium finding in
// risk-code-secret.csv, on the file's URL. It and code-mentions.csv show the lines as GitHub gave
// them, value and all, so a reviewer can check the value is real before rotating it.
func TestCodeSecretFindings_FromCodeSearch(t *testing.T) {
	t.Parallel()
	const value = "hunter2-Pr0dValue"
	u := ghURL("octocat/infra", "deploy/prod.env")
	g := newGH(map[string][]ghFile{"example.com": {
		{repo: "octocat/infra", path: "deploy/prod.env", fragments: []string{
			"DB_HOST=db.example.com\nACME_DB_PASS=" + value + "\nDB_USER=app",
		}},
		{repo: "octocat/docs", path: "README.md", fragments: []string{"see www.example.com\npassword: <your password>"}},
	}})
	w := ghWorld(t, g)
	if code := w.run("--passive", "--no-permutations", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	rows := current(w.table(clitest.Engagement, "risk-code-secret.csv"))
	if len(rows) != 1 {
		t.Fatalf("risk-code-secret.csv has %d current rows, want 1\n%s", len(rows), w.file(clitest.Engagement, "risk-code-secret.csv"))
	}
	r := rows[0]
	got := r["severity"] + " " + r["type"] + " " + r["url"] + " [" + r["secret_types"] + "] " + r["repository"] + " " + r["path"] + " " + r["root"]
	if want := "medium secret " + u + " [password] octocat/infra deploy/prod.env example.com"; got != want {
		t.Errorf("row = %q, want %q", got, want)
	}
	if r["snippet"] != "DB_HOST=db.example.com\nACME_DB_PASS="+value+"\nDB_USER=app" || !strings.Contains(r["detail"], "ACME_DB_PASS="+value) {
		t.Errorf("row = %v", r)
	}
	mentions := w.table(clitest.Engagement, "code-mentions.csv")
	if m := clitest.Find(mentions, "url", u); m == nil || m["snippet"] != "DB_HOST=db.example.com\nACME_DB_PASS="+value+"\nDB_USER=app" {
		t.Errorf("code-mentions.csv row = %v", m)
	}
}

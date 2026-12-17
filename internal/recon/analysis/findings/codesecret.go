package findings

import (
	"fmt"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/secret"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// codeSecrets derives one finding per public GitHub file whose snippet, the lines around an
// in-scope root, holds a likely secret: a password, secret or token assignment, an AWS access key
// ID or a private-key header (secret.Scan). The finding states the lines that hold one as GitHub
// gave them, value and all: the file is public, so the value needs rotating whatever nyx shows, and
// seeing it lets a reviewer check whether it is real. Legacy mentions, recorded before nyx checked
// that a repository was public, are left out.
func (d *calc) codeSecrets() []Finding {
	var out []Finding
	for _, r := range d.current(kinds.CodeMention) {
		if !d.vis.Shown(kinds.CodeMention, r) {
			continue
		}
		a := kinds.CodeMention.Attrs(r)
		res := secret.Scan(a.Snippet)
		if res.Kinds == nil {
			continue
		}
		what := strings.Join(res.Kinds, ", ")
		archived := ""
		if a.Archived != nil && *a.Archived {
			archived = " The repository is archived, but anyone can still read it."
		}
		detail := fmt.Sprintf("%s in the public repository %s, next to %s, appears to hold a secret (%s): %s.%s "+
			"Check whether the value is real; if it is, rotate it, as removing it from the file leaves it in the repository's history",
			a.Path, a.Repository, a.Root, what, strings.Join(res.Lines, " / "), archived)
		out = append(out, newFinding(CodeSecret, "secret", Severity(CodeSecret, "secret"), r.Key, detail,
			map[string]any{"url": r.Key, "secret_types": res.Kinds, "repository": a.Repository, "path": a.Path,
				"root": a.Root, "hostnames": splitList(a.Hostnames), "snippet": a.Snippet},
			kinds.RefTo(kinds.CodeMention, r.Key)))
	}
	return out
}

// splitList is the values of a ";"-separated list, or nil for none.
func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ";")
}

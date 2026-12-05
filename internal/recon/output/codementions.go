package output

import (
	"strconv"

	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

var codeMentionsFile = schema.MustLookup("code-mentions.csv")

// codeMentionRows lists mentions for in-scope roots in code-mentions.csv's columns.
func codeMentionRows(s Snapshot) []Row { return codeMentionRowsIn(codeMentionsFile, s) }

// codeMentionRowsIn lists mentions for in-scope roots, with cells in f's column order. Non-current
// records have lost root attributes, so only their URL key is listed. archived is true or false, or
// empty when GitHub was not asked (a mention recorded before nyx asked) or did not say.
//
// A mention of a public repository is listed whether or not it is current. A legacy mention,
// recorded before nyx checked that a repository was public, is listed only while it is current
// and no public record, current or not, has its URL. A URL both kinds hold is one row, first seen
// when the earlier of the two was, so a match a redo finds again keeps its date
// (kinds.MergeSuperseded).
func codeMentionRowsIn(f schema.File, s Snapshot) []Row {
	var rows []Row
	vis := s.vis()
	for _, r := range kinds.MergeSuperseded(s.of(kinds.LegacyCodeMention), s.of(kinds.CodeMention)) {
		if k, _ := kinds.Lookup(r.Kind); r.Current && !vis.Shown(k, r) {
			continue
		}
		a := kinds.CodeMention.Attrs(r) // both kinds hold CodeMentionAttrs
		archived := ""
		if a.Archived != nil {
			archived = strconv.FormatBool(*a.Archived)
		}
		rows = append(rows, recordRow(r, bindCells(f, map[string]string{
			"repository": a.Repository, "path": a.Path, "url": r.Key, "hostnames": a.Hostnames,
			"root": a.Root, "archived": archived, "snippet": a.Snippet,
		})...))
	}
	return rows
}

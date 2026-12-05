package kinds

// CodeMention records a public GitHub file mentioning an in-scope root. It stores the match URL and
// the lines of GitHub's fragment around the root, and remains visible while its root is in scope. It replaces
// LegacyCodeMention, which also held matches in repositories that were not public.
var CodeMention = define[CodeMentionAttrs](Kind{
	Name: "public_code_mention", Singular: "code mention", Category: "code mentions",
	HostAttr: "root", Change: "code mention",
})

// LegacyCodeMention is a code mention recorded before nyx checked that a repository was public. It
// keeps its stored name. CodeMention supersedes it.
var LegacyCodeMention = define[CodeMentionAttrs](Kind{
	Name: "code_mention", Singular: "code mention", Category: "code mentions",
	HostAttr: "root", Change: "code mention", SupersededBy: "public_code_mention",
})

// CodeMentionAttrs describes the searched root, repository, file path and semicolon-separated
// matching hostnames. Hostnames is written even when empty so merged matches keep it paired
// with the same search's root. Snippet is the line the root was matched on, cut around the match,
// with up to three lines either side joined by "\n", or "" when no fragment held it; one recorded
// before nyx kept those lines is the matched line alone. Archived is whether GitHub reported the
// repository archived, or nil when it did not say (a mention recorded before nyx asked).
// Non-current records lose these attributes; the URL key still identifies the repository and path.
type CodeMentionAttrs struct {
	Root       string `json:"root"`
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Hostnames  string `json:"hostnames"`
	Snippet    string `json:"snippet,omitempty"`
	Archived   *bool  `json:"archived,omitempty"`
}

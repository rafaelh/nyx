// Package github is the github procedure: public repositories that mention an
// in-scope root domain.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rafaelh/nyx/internal/egress"
	scopeinput "github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/procedures/httpsrc"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/scope"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

const (
	// maxWait bounds waitable rate limits. Later resets abort this procedure for the run.
	maxWait = 60 * time.Second
	// maxWaits bounds repeated waits so a persistent limit cannot stall one page
	// indefinitely.
	maxWaits = 5
	perPage  = 100
	// lastPage enforces GitHub's 1,000-result ceiling even when pages contain fewer than
	// perPage results.
	lastPage = 1000 / perPage
)

// Procedure searches GitHub code for each quoted in-scope input root. It stores repository/file
// locations, whether each repository is archived, the line each match was found on and matching
// in-scope hostnames, never whole fragments or inferred secrets.
//
// Jobs include root and result cap, so cap changes rerun searches. Other refreshes, including
// extracting names under roots added later, require --redo github because scope is not in the
// key.
type Procedure struct{}

// New returns the github procedure.
func New() *Procedure { return &Procedure{} }

func (*Procedure) Name() string         { return "github" }
func (*Procedure) Contact() run.Contact { return run.ThirdParty }
func (*Procedure) Sources() []string    { return []string{"api.github.com"} }

func (*Procedure) Describe() run.Description {
	return run.Description{Does: "Public code on GitHub that mentions an in-scope root", Key: "github"}
}

// Configured: only the key Describe names gates it, which is keys.github or, when that is blank,
// the token the gh sign-in supplies: GitHub's code search does not answer unauthenticated
// requests.
func (*Procedure) Configured(run.Env) (bool, string) { return true, "" }

// GHSignInKey names the key source the gh sign-in can fill when keys.github is blank.
func (*Procedure) GHSignInKey() string { return "github" }

// Evidence is the root searched. The item leaves out the cap, so changing
// github.max_results does not count a name twice.
func (*Procedure) Evidence(jobKey string) (source, item string) {
	root, _, _ := strings.Cut(jobKey, "|")
	return "github", root
}

// input carries scope and roots so Run can extract in-scope subdomains while excluding root
// names themselves. keyFrom says where the key came from when the config file did not hold it
// ("gh"), which Run has no other way to learn.
type input struct {
	root    string
	max     int
	roots   []string
	sc      *scope.Scope
	keyFrom string
}

// Jobs yields one job per in-scope input root, keyed "<root>|max=<n>".
func (*Procedure) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	limit := v.Settings().GitHub.MaxResults
	roots := v.InScopeRoots()
	keyFrom := v.KeyFrom("github")
	return run.JobsOf(roots, func(r string) run.Job {
		return run.Job{Key: fmt.Sprintf("%s|max=%d", r, limit),
			Input: input{root: r, max: limit, roots: roots, sc: v.Scope(), keyFrom: keyFrom}}
	})
}

// searchResult is the part of a code search page that the procedure reads.
type searchResult struct {
	Total int `json:"total_count"`
	// Items is nil when the answer has no "items" array, which is unreadable.
	Items []match `json:"items"`
}

// match is one file that matched.
type match struct {
	Path       string `json:"path"`
	HTMLURL    string `json:"html_url"`
	Repository struct {
		FullName string `json:"full_name"`
		// Private is nil when GitHub did not report it, which is not public.
		Private *bool `json:"private"`
	} `json:"repository"`
	TextMatches []struct {
		// Property is "content" for a fragment of the file's text and "path" for one of its
		// path; "" is taken as content.
		Property string `json:"property"`
		Fragment string `json:"fragment"`
	} `json:"text_matches"`
}

// Run reads the root's result pages until the cap of public matches, the total, an empty page or
// the last page GitHub serves. Only a match in a repository GitHub reports as public is recorded:
// any other is dropped, with its hostnames, and does not count towards the cap. Then it asks
// whether each recorded match's repository is archived, which code search does not say.
func (s *Procedure) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	in := c.Input.(input)
	found, err := in.matches(ctx, e)
	if err != nil {
		return nil, fmt.Errorf("github %s: %w", in.root, err)
	}
	var repos []string
	for _, k := range found {
		if k.url != "" {
			repos = append(repos, k.attrs.Repository)
		}
	}
	archived, err := archivedRepos(ctx, e, repos, in.keyFrom)
	if err != nil {
		return nil, fmt.Errorf("github %s: archived repositories: %w", in.root, err)
	}
	var obs []run.Observation
	named := map[string]bool{} // hostnames already observed
	for _, k := range found {
		if k.url != "" { // a match without a URL has no row, but its names are still names
			k.attrs.Hostnames = strings.Join(k.names, ";")
			if a, ok := archived[k.attrs.Repository]; ok {
				k.attrs.Archived = &a
			}
			obs = append(obs, kinds.CodeMention.Obs(k.url, k.attrs))
		}
		for _, n := range k.names {
			if !named[n] {
				named[n] = true
				obs = append(obs, kinds.Hostname.Obs(n, kinds.HostnameAttrs{}))
			}
		}
	}
	return obs, nil
}

// kept is a public match to record: its URL ("" for a match without one, which has no row), its
// attributes but for hostnames and archived, and the in-scope hostnames it names.
type kept struct {
	url   string
	attrs kinds.CodeMentionAttrs
	names []string
}

// matches reads the root's result pages until the cap of public matches, the total, an empty page
// or the last page GitHub serves, keeping each public match once.
func (in input) matches(ctx context.Context, e egress.Clients) ([]kept, error) {
	var found []kept
	seen := map[string]bool{} // match URLs
	items := 0                // every item read
	for page := 1; len(found) < in.max && page <= lastPage; page++ {
		res, err := search(ctx, e, in.root, page, in.keyFrom)
		if err != nil {
			return nil, err
		}
		if len(res.Items) == 0 {
			break
		}
		items += len(res.Items)
		for _, it := range res.Items {
			if len(found) >= in.max {
				break
			}
			if p := it.Repository.Private; p == nil || *p {
				continue
			}
			u := sanitize.Text(it.HTMLURL)
			if seen[u] {
				continue // a repeat of a match already recorded is not recorded again, nor counted
			}
			if u != "" {
				seen[u] = true
			}
			found = append(found, kept{url: u, names: in.hostnames(it), attrs: kinds.CodeMentionAttrs{
				Root: in.root, Repository: sanitize.Text(it.Repository.FullName), Path: sanitize.Text(it.Path),
				Snippet: snippet(in.root, it),
			}})
		}
		if items >= res.Total {
			break
		}
	}
	return found, nil
}

// search asks for one page of root's code search results.
func search(ctx context.Context, e egress.Clients, root string, page int, keyFrom string) (searchResult, error) {
	q := url.Values{"q": {`"` + root + `"`}, "per_page": {strconv.Itoa(perPage)}, "page": {strconv.Itoa(page)}}
	body, err := fetch(ctx, e, egress.ThirdPartyRequest{
		Method: "GET", URL: "https://api.github.com/search/code?" + q.Encode(),
		KeySource: "github",
		Accept:    "application/vnd.github.text-match+json",
	}, keyFrom)
	if err != nil {
		return searchResult{}, err
	}
	var res searchResult
	if err := json.Unmarshal(body, &res); err != nil || res.Items == nil {
		return searchResult{}, errors.New("unreadable response")
	}
	return res, nil
}

// fetch retries the same request for rate limits lifting within maxWait. A 401 or unhandled
// 403/429 aborts the procedure, and a 401 or a refusal that is no rate limit says so when the
// token came from gh. Other statuses, truncation and invalid responses remain retryable job
// failures.
func fetch(ctx context.Context, e egress.Clients, req egress.ThirdPartyRequest, keyFrom string) ([]byte, error) {
	for waits := 0; ; waits++ {
		resp, err := e.ThirdParty.Do(ctx, req)
		if err != nil {
			return nil, err
		}
		switch resp.Status {
		case 401:
			warnRefusedGH(ctx, keyFrom, resp.Status)
			return nil, fmt.Errorf("HTTP 401 (key rejected): %w", run.ErrKeyRejected)
		case 403, 429:
			wait, ok := resetWait(resp, time.Now())
			if !ok && !bytes.Contains(bytes.ToLower(resp.Body), []byte("rate limit")) {
				warnRefusedGH(ctx, keyFrom, resp.Status) // a refusal, not a rate limit
			}
			if !ok || wait > maxWait || waits == maxWaits {
				return nil, fmt.Errorf("HTTP %d (key rejected, or rate limit not lifting within %v): %w", resp.Status, maxWait, run.ErrAbortProcedure)
			}
			if err := httpsrc.Sleep(ctx, wait); err != nil {
				return nil, err
			}
			continue
		}
		return httpsrc.Body(req, resp)
	}
}

// warnRefusedGH says that GitHub refused a token that came from gh. A key from the config file
// has no such advice.
func warnRefusedGH(ctx context.Context, keyFrom string, status int) {
	if keyFrom == run.KeyFromGH {
		run.Warnf(ctx, "github: GitHub refused the token from gh (HTTP %d); run gh auth login", status)
	}
}

// resetWait reads Retry-After or an exhausted quota's reset timestamp, with a one-second
// minimum. Without either signal, the refusal is not treated as a waitable limit.
func resetWait(resp egress.ThirdPartyResponse, now time.Time) (wait time.Duration, ok bool) {
	if v := resp.HeaderValue("Retry-After"); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
			// Capped before the multiplication, which would overflow to a short wait.
			return max(time.Duration(min(secs, math.MaxInt32))*time.Second, time.Second), true
		}
	}
	if resp.HeaderValue("X-RateLimit-Remaining") != "0" {
		return 0, false
	}
	reset, err := strconv.ParseInt(resp.HeaderValue("X-RateLimit-Reset"), 10, 64)
	if err != nil {
		return 0, false
	}
	return max(time.Unix(reset, 0).Sub(now), time.Second), true
}

// tokens includes underscores/wildcards so invalid names are rejected as a whole instead of
// yielding a misleading valid suffix.
var tokens = regexp.MustCompile(`[A-Za-z0-9_*.-]+`)

// hostnames extracts sorted in-scope subdomains from response fragments without retaining the
// fragments. Root names are omitted because the search already implies them.
func (in input) hostnames(it match) []string {
	set := map[string]bool{}
	for _, m := range it.TextMatches {
		for _, loc := range tokens.FindAllStringIndex(m.Fragment, -1) {
			tok := unescaped(m.Fragment, loc[0], m.Fragment[loc[0]:loc[1]])
			if !strings.Contains(tok, ".") { // a plain word; no name under a root
				continue
			}
			// A token that runs on from a non-ASCII letter, as "cher.example.com" in
			// "bücher.example.com", is the tail of a longer name, not a name.
			if r, _ := utf8.DecodeLastRuneInString(m.Fragment[:loc[0]]); r >= utf8.RuneSelf &&
				(unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)) {
				continue
			}
			n := scopeinput.CleanName(strings.Trim(tok, ".-"))
			if n != "" && !slices.Contains(in.roots, n) && in.sc.NameInScope(n) {
				set[n] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// unescaped removes escape tails accidentally included at the start of a hostname token, such
// as "2F" in "%2Fapi.example.com" or the letter after a backslash. Escaped backslashes do not
// escape the following hostname.
func unescaped(s string, i int, tok string) string {
	if i == 0 {
		return tok
	}
	switch s[i-1] {
	case '%':
		if hexRun(tok, 0, 2) {
			return tok[2:]
		}
	case '\\':
		slashes := 0
		for j := i - 1; j >= 0 && s[j] == '\\'; j-- {
			slashes++
		}
		switch {
		case slashes%2 == 0:
		case tok[0] == 'x' && hexRun(tok, 1, 2):
			return tok[3:]
		case tok[0] == 'u' && hexRun(tok, 1, 4):
			return tok[5:]
		case tok[0] == 'n' || tok[0] == 'r' || tok[0] == 't':
			return tok[1:]
		}
	}
	return tok
}

// hexRun reports whether tok[from:from+n] exists and is all hex digits.
func hexRun(tok string, from, n int) bool {
	if len(tok) < from+n {
		return false
	}
	return strings.Trim(tok[from:from+n], "0123456789abcdefABCDEF") == ""
}

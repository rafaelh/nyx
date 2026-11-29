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
// locations and matching in-scope hostnames, never fragments or inferred secrets.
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

// Configured needs a key for github, which is keys.github or, when that is blank, the token the
// gh sign-in supplies: GitHub's code search does not answer unauthenticated requests. A key of
// only whitespace is no key.
func (*Procedure) Configured(e run.Env) (bool, string) {
	if k, ok := e.Key("github"); !ok || k.Blank() {
		return false, run.ReasonNoKey
	}
	return true, ""
}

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
		Fragment string `json:"fragment"`
	} `json:"text_matches"`
}

// Run reads the root's result pages until the cap of public matches, the total, an empty page or
// the last page GitHub serves. Only a match in a repository GitHub reports as public is recorded:
// any other is dropped, with its hostnames, and does not count towards the cap.
func (s *Procedure) Run(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
	in := c.Input.(input)
	var obs []run.Observation
	seen := map[string]bool{}  // match URLs
	named := map[string]bool{} // hostnames already observed
	recorded, items := 0, 0    // public matches kept, and every item read
	for page := 1; recorded < in.max && page <= lastPage; page++ {
		res, err := search(ctx, e, in.root, page, in.keyFrom)
		if err != nil {
			return nil, fmt.Errorf("github %s: %w", in.root, err)
		}
		if len(res.Items) == 0 {
			break
		}
		items += len(res.Items)
		for _, it := range res.Items {
			if recorded >= in.max {
				break
			}
			if p := it.Repository.Private; p == nil || *p {
				continue
			}
			u := sanitize.Text(it.HTMLURL)
			if seen[u] {
				continue // a repeat of a match already recorded is not recorded again, nor counted
			}
			recorded++
			names := in.hostnames(it)
			if u != "" { // a match without a URL has no row, but its names are still names
				seen[u] = true
				obs = append(obs, kinds.CodeMention.Obs(u, kinds.CodeMentionAttrs{
					Root: in.root, Repository: sanitize.Text(it.Repository.FullName), Path: sanitize.Text(it.Path),
					Hostnames: strings.Join(names, ";"),
				}))
			}
			for _, n := range names {
				if !named[n] {
					named[n] = true
					obs = append(obs, kinds.Hostname.Obs(n, kinds.HostnameAttrs{}))
				}
			}
		}
		if items >= res.Total {
			break
		}
	}
	return obs, nil
}

// search retries the same page for rate limits lifting within maxWait. A 401 or unhandled
// 403/429 aborts the procedure, and a 401 or a refusal that is no rate limit says so when the
// token came from gh. Other statuses, truncation and invalid responses remain retryable job
// failures.
func search(ctx context.Context, e egress.Clients, root string, page int, keyFrom string) (searchResult, error) {
	q := url.Values{"q": {`"` + root + `"`}, "per_page": {strconv.Itoa(perPage)}, "page": {strconv.Itoa(page)}}
	req := egress.ThirdPartyRequest{
		Method: "GET", URL: "https://api.github.com/search/code?" + q.Encode(),
		KeySource: "github", KeyHeader: "Authorization", KeyPrefix: "Bearer ",
		Accept: "application/vnd.github.text-match+json",
	}
	for waits := 0; ; waits++ {
		resp, err := e.ThirdParty.Do(ctx, req)
		if err != nil {
			return searchResult{}, err
		}
		switch {
		case resp.Status == 401:
			warnRefusedGH(ctx, keyFrom, resp.Status)
			return searchResult{}, fmt.Errorf("HTTP 401 (key rejected): %w", run.ErrKeyRejected)
		case resp.Status == 403 || resp.Status == 429:
			wait, ok := resetWait(resp, time.Now())
			if !ok && !bytes.Contains(bytes.ToLower(resp.Body), []byte("rate limit")) {
				warnRefusedGH(ctx, keyFrom, resp.Status) // a refusal, not a rate limit
			}
			if !ok || wait > maxWait || waits == maxWaits {
				return searchResult{}, fmt.Errorf("HTTP %d (key rejected, or rate limit not lifting within %v): %w", resp.Status, maxWait, run.ErrAbortProcedure)
			}
			if err := httpsrc.Sleep(ctx, wait); err != nil {
				return searchResult{}, err
			}
			continue
		case resp.Status != 200:
			return searchResult{}, fmt.Errorf("HTTP %d", resp.Status)
		case resp.Truncated:
			return searchResult{}, errors.New("response was larger than the 10 MiB limit")
		}
		var res searchResult
		if err := json.Unmarshal(resp.Body, &res); err != nil || res.Items == nil {
			return searchResult{}, errors.New("unreadable response")
		}
		return res, nil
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

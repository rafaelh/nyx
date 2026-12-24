package web

import (
	"bytes"
	"context"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/digest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/challenge"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/scope"
	"github.com/rafaelh/nyx/internal/term/layout"
)

const (
	// maxEndpointsPerScript caps the URLs recorded from one script.
	maxEndpointsPerScript = 500
	// parserVersion versions extraction changes not represented by patterns or caps.
	parserVersion = 3
)

// parserHash versions job keys when extraction rules change.
var parserHash = func() string {
	return digest.Short(fmt.Appendf(nil, "%d|%s|%d|%d", parserVersion, endpointPattern, maxEndpointsPerScript, egress.MaxScriptBody), 4)
}()

// JSParse fetches recorded in-scope scripts and extracts URLs/hostnames. Extracted endpoints
// are recorded without requests: Jobs selects only the script URLs the crawl recorded, and the
// crawl follows page links rather than parsed script endpoints.
type JSParse struct{}

// NewJSParse returns the jsparse procedure.
func NewJSParse() *JSParse { return &JSParse{} }

func (*JSParse) Name() string                      { return "jsparse" }
func (*JSParse) Contact() run.Contact              { return run.Target }
func (*JSParse) Sources() []string                 { return nil }
func (*JSParse) Configured(run.Env) (bool, string) { return true, "" }

func (*JSParse) Describe() run.Description {
	return run.Description{Does: "URLs and hostnames named in the scripts the crawl found"}
}

// RetiresUnlistedJobs removes evidence from scripts no longer referenced by crawling. Parser
// changes create new jobs for remaining scripts.
func (*JSParse) RetiresUnlistedJobs() {}

// Evidence uses the script URL independently of parser-version job keys, avoiding duplicate
// support after parser changes.
func (*JSParse) Evidence(jobKey string) (source, item string) {
	item, _, _ = strings.CutLast(jobKey, "|p=") // the URL's own query may hold "|p="
	return "jsparse", item
}

type scriptInput struct {
	url  string
	sc   *scope.Scope
	unit textUnit // the cap of the origin that serves the script
}

// Jobs selects current scripts on eligible probe hosts or in-scope IPs, excluding SaaS.
// Per-origin caps prefer already-read scripts so newly sorted URLs cannot evict existing work.
// Parser version is keyed; scope is not: the names under a root added later are text-names' to
// take, from the record each job keeps. A script's names count against the origin that serves
// it, whichever pages reference it.
func (*JSParse) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return func(yield func(run.Job, error) bool) {
		taken := v.TextHostnames()
		parsed := map[string]bool{}
		for _, rec := range v.Records(kinds.ScriptParsed) {
			parsed[rec.Key] = true
		}
		byOrigin := scriptsByOrigin(v)
		limit := v.Settings().JSParse.MaxScripts
		for _, origin := range slices.Sorted(maps.Keys(byOrigin)) {
			urls, skipped := capScripts(byOrigin[origin], parsed, limit)
			if skipped > 0 {
				v.Warn("jsparse: %d %s of %s not read: at most %d are read per origin (jsparse.max_scripts)",
					skipped, layout.Plural(skipped, "script", "scripts"), origin, limit)
			}
			for _, u := range urls {
				if !yield(run.Job{Key: u + "|p=" + parserHash, Input: scriptInput{url: u, sc: v.Scope(), unit: serviceUnit(origin, taken)}}, nil) {
					return
				}
			}
		}
	}
}

// scriptsByOrigin groups eligible non-SaaS scripts by origin.
func scriptsByOrigin(v run.View) map[string][]string {
	probe := map[string]bool{}
	for _, h := range v.ProbeHostnames() {
		probe[h] = true
	}
	byOrigin := map[string][]string{}
	for _, rec := range v.Records(kinds.Script) {
		host := weburl.HostOfURL(rec.Key)
		if !fetchableHost(v, probe, host) || v.SaaSServed(host) {
			continue
		}
		o := weburl.OriginOfURL(rec.Key)
		byOrigin[o] = append(byOrigin[o], rec.Key)
	}
	return byOrigin
}

// capScripts prioritises already-read scripts, fills remaining slots in URL order, then returns
// sorted selections and the omitted count.
func capScripts(urls []string, parsed map[string]bool, limit int) ([]string, int) {
	slices.Sort(urls)
	skipped := len(urls) - limit
	if skipped <= 0 {
		return urls, 0
	}
	var read, unread []string
	for _, u := range urls {
		if parsed[u] {
			read = append(read, u)
		} else {
			unread = append(unread, u)
		}
	}
	urls = append(read, unread...)[:limit]
	slices.Sort(urls)
	return urls, skipped
}

// fetchableHost accepts probe hostnames or non-excluded in-scope IP literals.
func fetchableHost(v run.View, probe map[string]bool, host string) bool {
	if _, isIP := input.IPLiteral(host); isIP {
		return v.Scope().WebHostInScope(host)
	}
	return probe[host]
}

// Run marks completed script jobs with script_parsed even for empty/unusable responses.
// Timeouts remain transient and uncompleted. A bot challenge in place of the script keeps the
// URLs read from it before: see run.Challenged. Once the script's origin has answered this run
// with one, the script is not requested.
func (*JSParse) Run(ctx context.Context, chk run.Job, e egress.Clients) ([]run.Observation, error) {
	in := chk.Input.(scriptInput)
	if p := run.ChallengeAt(ctx, weburl.OriginOfURL(in.url)); p != "" {
		return nil, &run.Challenged{Provider: p}
	}
	obs := []run.Observation{kinds.ScriptParsed.Obs(in.url)}
	scriptHost := weburl.HostOfURL(in.url)
	names, keep := &textNames{later: laterRule(in.sc, scriptHost)}, takeable(in.sc, scriptHost)
	in.unit.later = laterKey("jsparse", chk.Key)
	resp, ok, err := fetchScript(ctx, e, in.url, scriptHost, func(r egress.Response) { names.read(r, keep) })
	if err != nil {
		return nil, fmt.Errorf("%s: %w", chk.Key, err)
	}
	// The names in every response the fetch received are taken, whether or not it was a script.
	obs = append(obs, commitText(ctx, names, in.unit)...)
	if p := challenge.Detect(resp.Header, resp.Body); p != "" {
		run.NoteChallenge(ctx, weburl.OriginOfURL(in.url), p)
		provisional(obs)
		return obs, &run.Challenged{Provider: p}
	}
	if !ok || isMarkup(resp) {
		return obs, nil
	}
	refs := newObsSet()
	firebaseRefs(ctx, refs, resp)
	obs = append(obs, refs.list...)
	if resp.Truncated {
		run.Warnf(ctx, "jsparse: %s is longer than %d MiB: truncated, only the first %d MiB was read", in.url, egress.MaxScriptBody>>20, egress.MaxScriptBody>>20)
	}
	found := ExtractEndpoints(resp.Body, weburl.OriginOfURL(resp.URL()), resp.Truncated)
	recorded, more := 0, false
	for _, u := range found {
		host := weburl.HostOfURL(u)
		if !in.sc.WebHostInScope(host) || names.leftOut(host, keep) {
			continue
		}
		if recorded == maxEndpointsPerScript {
			more = true
			continue
		}
		recorded++
		obs = append(obs, kinds.URL.Obs(u, kinds.URLAttrs{URL: u, Host: host}))
	}
	if more {
		run.Warnf(ctx, "jsparse: %s names more than %d URLs in scope: only the first %d are recorded", in.url, maxEndpointsPerScript, maxEndpointsPerScript)
	}
	return obs, nil
}

// fetchScript follows same-host redirects, handing every response it receives to seen. Non-2xx,
// external redirects and policy refusals return ok=false.
func fetchScript(ctx context.Context, e egress.Clients, scriptURL, host string, seen func(egress.Response)) (egress.Response, bool, error) {
	req := egress.Script(scriptURL)
	visited := map[string]bool{scriptURL: true}
	for hop := 0; ; hop++ {
		res, err := e.HTTP.Get(ctx, req)
		if err != nil {
			return egress.Response{}, false, err
		}
		switch r := res.(type) {
		case egress.NoService:
			if r.Reason == egress.NoServiceTimeout {
				return egress.Response{}, false, egress.ErrHTTPTimeout
			}
			return egress.Response{}, false, nil
		case egress.Response:
			seen(r)
			if !isRedirect(r.Status) {
				return r, r.Status >= 200 && r.Status < 300, nil
			}
			target, _ := redirectTarget(r) // "", which has no host, when it cannot be resolved
			if r.Location == "" || weburl.HostOfURL(target) != host || visited[target] || hop >= maxHops {
				return egress.Response{}, false, nil
			}
			visited[target] = true
			if req, err = egress.Redirect(r); err != nil {
				return egress.Response{}, false, nil //nolint:nilerr // a redirect that cannot be followed means there is no script to parse
			}
		default: // refused
			return egress.Response{}, false, nil
		}
	}
}

// isMarkup rejects script responses declaring HTML or starting with markup.
func isMarkup(r egress.Response) bool {
	if r.ContentType() == "text/html" {
		return true
	}
	body := bytes.TrimPrefix(r.Body, []byte("\xef\xbb\xbf")) // a UTF-8 byte order mark
	body = bytes.TrimLeft(body, " \t\r\n")
	return len(body) > 0 && body[0] == '<'
}

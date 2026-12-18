package web

import (
	"context"
	"fmt"
	"iter"
	"maps"
	"net/url"
	"slices"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/term/layout"
)

// ArchivedPages requests the pages that public web archives list on a current web service, once
// each and without the query, which archives record in many variations long out of use. It
// follows same-origin redirects as the crawl does, but no links: the crawl reads a service's
// links. A page another procedure has fetched is left to it.
type ArchivedPages struct{}

// NewArchivedPages returns the archived-pages procedure.
func NewArchivedPages() *ArchivedPages { return &ArchivedPages{} }

func (*ArchivedPages) Name() string                      { return "archived-pages" }
func (*ArchivedPages) Contact() run.Contact              { return run.Target }
func (*ArchivedPages) Sources() []string                 { return nil }
func (*ArchivedPages) Configured(run.Env) (bool, string) { return true, "" }

func (*ArchivedPages) Describe() run.Description {
	return run.Description{Does: "One GET of each page web archives list on a current web service, without its query"}
}

// RetiresUnlistedJobs drops the evidence of a page no longer listed, or now fetched by another
// procedure.
func (*ArchivedPages) RetiresUnlistedJobs() {}

type archivedInput struct {
	crawl crawlInput // a crawl of the one page, which follows no link
}

// Jobs yields, for each origin in key order, its archived pages in URL order: a job's key is the
// page's URL, so the cap, which keeps the pages already requested, is not in it.
func (*ArchivedPages) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return func(yield func(run.Job, error) bool) {
		services := map[string]run.WebService{}
		for _, ws := range v.WebServices() {
			services[ws.Key] = ws
		}
		byOrigin := archivedPages(v, services)
		limit, sc, taken := v.Settings().ArchivedPages.MaxPerOrigin, v.Scope(), v.TextHostnames()
		for _, origin := range slices.Sorted(maps.Keys(byOrigin)) {
			pages, skipped := capPages(v, byOrigin[origin], limit)
			if skipped > 0 {
				v.Warn("archived-pages: %d archived %s of %s not requested: at most %d are requested per origin (archived_pages.max_per_origin)",
					skipped, layout.Plural(skipped, "page", "pages"), origin, limit)
			}
			svc := services[origin].Svc
			for _, p := range pages {
				in := crawlInput{sc: sc, host: svc.Host, scheme: svc.Scheme, port: svc.Port, pages: maxHops + 1, origin: origin,
					start: p, unit: serviceUnit(origin, taken)}
				if !yield(run.Job{Key: p, Input: archivedInput{crawl: in}}, nil) {
					return
				}
			}
		}
	}
}

// archivedPages groups by origin the pages to request: each path an archive lists on a host,
// on the host's HTTPS service on its default port if it has one, or else on the archived URL's
// own origin if that is a current service. A page whose URL another procedure has fetched is
// left out: one whose own observation has a status, since a URL's merged status may be this
// procedure's, and taking it for another's would retire the page and request it again each pass.
func archivedPages(v run.View, services map[string]run.WebService) map[string][]string {
	archives := v.URLArchives()
	mine := append(slices.Clone(archives), "archived-pages")
	fetched := map[string]bool{}
	for key, producers := range v.SetBy(kinds.URL, "status") {
		fetched[key] = slices.ContainsFunc(producers, func(p string) bool { return !slices.Contains(mine, p) })
	}
	var listed []string
	for _, rec := range v.Records(kinds.URL) {
		if slices.ContainsFunc(rec.Producers, func(p string) bool { return slices.Contains(archives, p) }) {
			listed = append(listed, rec.Key)
		}
	}
	byOrigin := map[string][]string{}
	seen := map[string]bool{}
	for _, raw := range listed {
		u, err := url.Parse(raw)
		if err != nil || weburl.IsStaticAsset(u.Path) {
			continue
		}
		host := weburl.HostOfURL(raw)
		origin := weburl.Origin("https", host, weburl.DefaultPort("https"))
		if _, ok := services[origin]; !ok {
			if origin = weburl.OriginOfURL(raw); origin == "" {
				continue
			}
			if _, ok := services[origin]; !ok {
				continue
			}
		}
		p, ok := weburl.NormaliseURL(origin + u.EscapedPath())
		if !ok || seen[p] || fetched[p] {
			continue
		}
		seen[p] = true
		byOrigin[origin] = append(byOrigin[origin], p)
	}
	return byOrigin
}

// capPages keeps up to limit of an origin's pages, those requested before first and then the
// rest in URL order, and returns them in URL order with how many it left out.
func capPages(v run.View, pages []string, limit int) ([]string, int) {
	slices.Sort(pages)
	skipped := len(pages) - limit
	if skipped <= 0 {
		return pages, 0
	}
	var done, rest []string
	for _, p := range pages {
		if v.Done(p) {
			done = append(done, p)
		} else {
			rest = append(rest, p)
		}
	}
	pages = append(done, rest...)[:limit]
	slices.Sort(pages)
	return pages, skipped
}

// Run requests the page, following same-origin redirects, and records its status, title and
// technologies, and the names in the responses. A bot challenge in place of the page keeps what
// the job found before: see run.Challenged. Once its origin has answered this run with one, the
// page is not requested.
func (*ArchivedPages) Run(ctx context.Context, chk run.Job, e egress.Clients) ([]run.Observation, error) {
	in := chk.Input.(archivedInput).crawl
	if p := run.ChallengeAt(ctx, in.origin); p != "" {
		return nil, &run.Challenged{Provider: p}
	}
	in.unit.later = laterKey("archived-pages", chk.Key)
	c := newCrawler(ctx, in, e)
	c.record(in.start)
	resp, scan, err := c.fetchPage(egress.URL(in.start), in.start)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", chk.Key, err)
	}
	if scan && resp.ContentType() == "text/html" {
		if pg, ok := parsePage(resp.Body); ok {
			c.title(resp, pg)
		}
	}
	return c.result()
}

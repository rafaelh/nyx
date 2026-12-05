package web

import (
	"context"
	"fmt"
	"iter"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/challenge"
	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/knowledge/technology"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/scope"
)

// urlsPerPage bounds recorded URLs relative to page budget, preventing calendars/faceted search
// from flooding output.
const urlsPerPage = 20

// Crawl performs a breadth-first GET-only walk within one service origin. It reads robots.txt
// and sitemaps as URL sources without applying robots exclusion rules or submitting forms.
type Crawl struct{}

// NewCrawl returns the crawl procedure.
func NewCrawl() *Crawl { return &Crawl{} }

func (*Crawl) Name() string { return "crawl" }

func (*Crawl) Describe() run.Description {
	return run.Description{Does: "GET-only walk of each web service's own pages, robots.txt and sitemaps, taking the hostnames they name"}
}

// CandidateSources: the crawl is a family of its own.
func (*Crawl) CandidateSources() map[string]string { return map[string]string{"crawl": "crawl"} }
func (*Crawl) Contact() run.Contact                { return run.Target }
func (*Crawl) Sources() []string                   { return nil }

// Configured: crawl.max_pages 0 turns the crawl off.
func (*Crawl) Configured(e run.Env) (bool, string) {
	if e.Settings.Crawl.MaxPages == 0 {
		return false, "disabled"
	}
	return true, ""
}

// Evidence identifies the crawled service independently of limit-bearing job keys, so limit
// changes do not count as new candidate support.
func (*Crawl) Evidence(jobKey string) (source, item string) {
	item, _, _ = strings.Cut(jobKey, "|")
	return "crawl", item
}

type crawlInput struct {
	sc            *scope.Scope
	host, scheme  string
	port          int
	depth, pages  int
	origin, start string
	unit          textUnit // the service's cap on names taken from its text
}

// Jobs versions each in-scope current service by crawl limits so changing limits creates new
// work.
func (*Crawl) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	set, sc, taken := v.Settings().Crawl, v.Scope(), v.TextHostnames()
	return run.JobsOf(v.WebServices(), func(ws run.WebService) run.Job { // in key order
		svc := ws.Svc
		in := crawlInput{sc: sc, host: svc.Host, scheme: svc.Scheme, port: svc.Port, depth: set.MaxDepth, pages: set.MaxPages, origin: ws.Key, unit: serviceUnit(ws.Key, taken)}
		in.start, _ = weburl.NormaliseURL(ws.Key + "/")
		key := fmt.Sprintf("%s|depth=%d|pages=%d", ws.Key, set.MaxDepth, set.MaxPages)
		return run.Job{Key: key, Input: in}
	})
}

type recordedURL struct {
	url, host, title string
	status           int
	techs            []string // the technologies the fetched response showed
	challenge        string   // the provider whose bot challenge answered in place of the page
}

type queued struct {
	url   string
	depth int
}

type crawler struct {
	ctx context.Context
	in  crawlInput
	e   egress.Clients

	gets    int
	visited map[string]bool
	// challenged names the provider of the first bot challenge met, after which the crawl stops:
	// the pages it would ask for next would get one too.
	challenged string
	recorded   map[string]int
	urls       []recordedURL
	queue      []queued

	storage     map[string]*storageRef // "page|url" -> reference, for the cloud-storage jobs
	storageKeys []string               // in first-seen order

	scripts map[string]bool // normalised URLs of the <script src> elements seen, on any host

	ids *identifierSet // the identifiers the scanned pages name

	// names gathers the hostnames in every response, links included; keep is which are taken,
	// and names.later which are kept for a root added later.
	names textNames
	keep  func(string) bool
}

// storageRef is a storage URL a page links to or loads.
type storageRef struct {
	ref       cloudstorage.Ref
	url, page string
	via       string // "link" for an <a> or <area>, else "asset"
}

// Run fails only when the root fetch errors; other page failures are skipped. A bot challenge
// ends the crawl, which keeps what it found before: see run.Challenged.
func (*Crawl) Run(ctx context.Context, chk run.Job, e egress.Clients) ([]run.Observation, error) {
	in := chk.Input.(crawlInput)
	in.unit.later = laterKey("crawl", chk.Key)
	c := newCrawler(ctx, in, e)
	c.record(in.start)
	root, scan, err := c.fetchPage(egress.Root(in.host, in.scheme, in.port), in.start)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", chk.Key, err)
	}
	if !scan { // not answering, a challenge, or the root moved to another origin, which has its own crawl
		return c.result()
	}
	robots, _ := weburl.NormaliseURL(in.origin + "/robots.txt")
	sitemap, _ := weburl.NormaliseURL(in.origin + "/sitemap.xml")
	c.visited[robots], c.visited[sitemap] = true, true // read as lists below, not crawled as pages
	c.scan(root, 0)
	c.readLists(robots, sitemap)
	for len(c.queue) > 0 && c.gets < in.pages && c.challenged == "" {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		q := c.queue[0]
		c.queue = c.queue[1:]
		resp, scan, err := c.fetchPage(egress.URL(q.url), q.url)
		if err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return nil, cerr
			}
			continue
		}
		if scan {
			c.scan(resp, q.depth)
		}
	}
	return c.result()
}

// result is the crawl's observations, with a run.Challenged error if it met a bot challenge.
func (c *crawler) result() ([]run.Observation, error) {
	if c.challenged != "" {
		return c.observations(), &run.Challenged{Provider: c.challenged}
	}
	return c.observations(), nil
}

// newCrawler starts a crawl of in.start, which counts as visited.
func newCrawler(ctx context.Context, in crawlInput, e egress.Clients) *crawler {
	c := &crawler{ctx: ctx, in: in, e: e, visited: map[string]bool{in.start: true}, recorded: map[string]int{},
		storage: map[string]*storageRef{}, scripts: map[string]bool{}, ids: newIdentifierSet(in.origin, in.host, newObsSet()),
		keep: takeable(in.sc, in.host)}
	c.names.later = laterRule(in.sc, in.host)
	return c
}

// fetchPage follows same-origin redirects, charging each GET to the page limit. External
// redirects are recorded without fetching. scan is true only when a page answered on this
// origin, and not with a bot challenge.
func (c *crawler) fetchPage(req egress.Request, page string) (resp egress.Response, scan bool, err error) {
	for hop := 0; ; hop++ {
		c.gets++
		res, err := c.e.HTTP.Get(c.ctx, req)
		if err != nil {
			return resp, false, err
		}
		r, live := res.(egress.Response)
		if !live {
			return resp, false, nil
		}
		resp = r
		c.fetched(page, r)
		if p := challenge.Detect(r.Header, r.Body); p != "" {
			c.challenge(page, p)
			return resp, false, nil
		}
		c.names.read(r, c.keep)
		if !isRedirect(r.Status) || r.Location == "" || hop >= maxHops {
			return resp, true, nil
		}
		target, tok := redirectTarget(r)
		if !tok {
			return resp, true, nil
		}
		c.record(target)
		if originOf(target) != c.in.origin {
			return resp, false, nil
		}
		if c.visited[target] || c.gets >= c.in.pages {
			return resp, true, nil
		}
		c.visited[target] = true
		if req, err = egress.Redirect(r); err != nil {
			return resp, true, nil //nolint:nilerr // a redirect that cannot be followed ends the crawl of this page, which is a result, not a failure
		}
		page = target
	}
}

// scan records the links of an HTML page and queues the followable ones.
func (c *crawler) scan(resp egress.Response, depth int) {
	if resp.ContentType() != "text/html" {
		return
	}
	pg, ok := parsePage(resp.Body)
	if !ok {
		return
	}
	pageURL := c.title(resp, pg)
	c.ids.source(resp.Body)
	if depth == 0 { // the root page
		c.ids.add(kinds.IdentifierCopyright, pg.copyright())
	}
	base, err := url.Parse(resp.URL())
	if err != nil {
		return
	}
	l := pg.links()
	base = withBase(base, l.base)
	handle := func(href string, follow bool) {
		abs, ok := resolveURL(base, href)
		if !ok {
			return
		}
		c.record(abs)
		if follow {
			c.enqueue(abs, depth+1)
		}
	}
	for _, h := range l.follow {
		handle(h, true)
	}
	for _, h := range l.record {
		handle(h, false)
	}
	for _, r := range l.refs {
		abs, ok := resolveURL(base, r.url)
		if !ok {
			continue
		}
		c.storageRef(abs, r.tag, pageURL)
		if r.tag == "script" {
			c.scriptRef(abs)
		}
	}
}

// title records the title of a recorded page, and returns the page's normalised URL.
func (c *crawler) title(resp egress.Response, pg page) string {
	pageURL, _ := weburl.NormaliseURL(resp.URL())
	if i, ok := c.recorded[pageURL]; ok {
		c.urls[i].title = pg.title()
	}
	return pageURL
}

// scriptRef records loaded script URLs, including external hosts, without fetching them.
// jsparse later selects in-scope scripts.
func (c *crawler) scriptRef(abs string) {
	if len(c.scripts) < urlsPerPage*c.in.pages {
		c.scripts[abs] = true
	}
}

// enqueue admits unseen, non-static same-origin URLs within depth/page limits.
func (c *crawler) enqueue(abs string, depth int) {
	if depth > c.in.depth || originOf(abs) != c.in.origin || c.visited[abs] || len(c.queue)+c.gets >= c.in.pages {
		return
	}
	if u, err := url.Parse(abs); err != nil || weburl.IsStaticAsset(u.Path) {
		return
	}
	c.visited[abs] = true
	c.queue = append(c.queue, queued{abs, depth})
}

// storageRef records cloud references even outside scope because they may attribute storage to
// the target, within the same cap as recorded URLs. It sends no request.
func (c *crawler) storageRef(abs, tag, page string) {
	if page == "" {
		return
	}
	ref, ok := cloudstorage.ParseRef(abs)
	if !ok {
		return
	}
	via := "asset"
	if tag == "a" || tag == "area" {
		via = "link"
	}
	key := page + "|" + abs
	if prev, seen := c.storage[key]; seen {
		if via == "asset" {
			prev.via = via // a browser loading it matters more than a link to it
		}
		return
	}
	if len(c.storageKeys) >= urlsPerPage*c.in.pages {
		return
	}
	c.storage[key] = &storageRef{ref: ref, url: abs, page: page, via: via}
	c.storageKeys = append(c.storageKeys, key)
}

// record saves in-scope URLs within the cap, ignoring external hosts. The hosts of links are
// taken by reading the responses, like any other name in them, and observations leaves out the
// URLs of a host the names' cap left out.
func (c *crawler) record(abs string) {
	if _, seen := c.recorded[abs]; seen {
		return
	}
	host := weburl.HostOfURL(abs)
	if !c.in.sc.WebHostInScope(host) {
		return
	}
	if len(c.urls) < urlsPerPage*c.in.pages {
		c.recorded[abs] = len(c.urls)
		c.urls = append(c.urls, recordedURL{url: abs, host: host})
	}
}

// fetched records the status of a recorded page's response and the technologies it shows.
func (c *crawler) fetched(page string, r egress.Response) {
	if i, ok := c.recorded[page]; ok {
		c.urls[i].status = r.Status
		c.urls[i].techs = technology.Detect(r.Header, r.Body)
	}
}

// challenge records that a bot challenge answered in place of page, for the rest of the run too
// (run.NoteChallenge).
func (c *crawler) challenge(page, provider string) {
	if c.challenged == "" {
		c.challenged = provider
		run.NoteChallenge(c.ctx, c.in.origin, provider)
	}
	if i, ok := c.recorded[page]; ok {
		c.urls[i].challenge = provider
	}
}

// observations leaves out the URLs and scripts of a host the cap left out of the names taken.
func (c *crawler) observations() []run.Observation {
	text := commitText(c.ctx, &c.names, c.in.unit)
	var out []run.Observation
	for _, u := range c.urls {
		if !c.names.leftOut(u.host, c.keep) {
			o := kinds.URL.Obs(u.url, kinds.URLAttrs{
				URL: u.url, Host: u.host, Status: u.status, Title: u.title, Technologies: strings.Join(u.techs, technology.Sep),
				Challenge: u.challenge,
			})
			o.Provisional = u.challenge != ""
			out = append(out, o)
		}
	}
	out = append(out, text...)
	for _, k := range c.storageKeys {
		out = append(out, storageObservation(*c.storage[k]))
	}
	for _, u := range slices.Sorted(maps.Keys(c.scripts)) {
		host := weburl.HostOfURL(u)
		if c.names.leftOut(host, c.keep) {
			continue
		}
		out = append(out, kinds.Script.Obs(u, kinds.ScriptAttrs{URL: u, Host: host, Service: c.in.origin}))
	}
	return append(out, c.ids.obs.list...)
}

// originOf is the origin of a normalised absolute URL, in Origin's form.
func originOf(abs string) string {
	u, err := url.Parse(abs)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + weburl.HostPort(u.Scheme, strings.ToLower(u.Hostname()), u.Port())
}

// storageObservation keys a reference by its source page and destination URL.
func storageObservation(r storageRef) run.Observation {
	return kinds.StorageRef.Obs(r.page+"|"+r.url, kinds.StorageRefAttrs{
		Provider: r.ref.Provider, Name: r.ref.Name, Container: r.ref.Container, Object: r.ref.Object,
		URL: r.url, Page: r.page, PageHost: weburl.HostOfURL(r.page), Via: r.via,
	})
}

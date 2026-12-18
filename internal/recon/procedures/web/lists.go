package web

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
)

// readLists queues same-origin robots/sitemap URLs at depth one, using the page budget left
// after root links. Sitemap indexes are followed; robots.txt supplies paths without exclusion
// enforcement.
func (c *crawler) readLists(robots, sitemap string) {
	if c.in.depth < 1 {
		return
	}
	sitemaps := []string{sitemap}
	isSitemap := map[string]bool{sitemap: true}
	addSitemap := func(abs string) {
		if !isSitemap[abs] && c.takeSitemap(abs) {
			isSitemap[abs] = true
			sitemaps = append(sitemaps, abs)
		}
	}
	if body, ok := c.fetchList(robots); ok {
		paths, maps := parseRobots(body)
		for _, p := range paths {
			// A path is on the robots.txt origin: "//x" is a path there, not a host.
			if abs, ok := weburl.NormaliseURL(c.in.origin + p); ok {
				c.record(abs)
				c.enqueue(abs, 1)
			}
		}
		for _, m := range maps {
			if abs, ok := resolve(robots, m); ok {
				c.record(abs)
				addSitemap(abs)
			}
		}
	}
	for i := 0; i < len(sitemaps); i++ { //nolint:intrange // a sitemap index appends to sitemaps as the loop runs

		body, ok := c.fetchList(sitemaps[i])
		if !ok {
			continue
		}
		locs, index := parseSitemap(body)
		for _, l := range locs {
			abs, ok := weburl.NormaliseURL(l)
			if !ok {
				continue
			}
			c.record(abs)
			if index {
				addSitemap(abs)
			} else {
				c.enqueue(abs, 1)
			}
		}
	}
}

// takeSitemap reports whether a same-origin sitemap URL is still to be read, marking it visited.
// A page link that queued it gives it up to be read as a sitemap; one already fetched stays so.
func (c *crawler) takeSitemap(abs string) bool {
	if weburl.OriginOfURL(abs) != c.in.origin {
		return false
	}
	if c.visited[abs] {
		i := slices.IndexFunc(c.queue, func(q queued) bool { return q.url == abs })
		if i < 0 {
			return false
		}
		c.queue = slices.Delete(c.queue, i, i+1)
	}
	c.visited[abs] = true
	return true
}

// fetchList records robots/sitemap URLs only after a same-origin 2xx response, avoiding rows
// for missing lists.
func (c *crawler) fetchList(abs string) ([]byte, bool) {
	if len(c.queue)+c.gets >= c.in.pages || c.challenged != "" {
		return nil, false
	}
	resp, scan, err := c.fetchPage(egress.URL(abs), abs)
	if err != nil || !scan || resp.Status/100 != 2 {
		return nil, false
	}
	if u, ok := weburl.NormaliseURL(resp.URL()); ok {
		c.record(u)
		c.fetched(u, resp)
	}
	return resp.Body, true
}

// resolve resolves ref against base and normalises the result.
func resolve(base, ref string) (string, bool) {
	b, err := url.Parse(base)
	if err != nil {
		return "", false
	}
	return resolveURL(b, ref)
}

// resolveURL resolves ref against a parsed base and normalises the result.
func resolveURL(base *url.URL, ref string) (string, bool) {
	t, err := base.Parse(ref)
	if err != nil {
		return "", false
	}
	return weburl.NormaliseURL(t.String())
}

// parseRobots reads Sitemap URLs and Allow/Disallow paths, stopping paths before
// wildcard/end-anchor syntax.
func parseRobots(body []byte) (paths, sitemaps []string) {
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")) // a UTF-8 byte order mark
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(nil, len(body)+1) // a line may be as long as the body, past bufio's 64 KiB default
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "allow", "disallow":
			if i := strings.IndexAny(val, "*$"); i >= 0 {
				val = val[:i]
			}
			if strings.HasPrefix(val, "/") {
				paths = append(paths, val)
			}
		case "sitemap":
			if val != "" {
				sitemaps = append(sitemaps, val)
			}
		}
	}
	return paths, sitemaps
}

// parseSitemap extracts loc values and distinguishes page lists from sitemap indexes.
func parseSitemap(body []byte) (locs []string, index bool) {
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Strict = false
	// A declared encoding other than UTF-8 is read as is: loc values are ASCII URLs.
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	var root *xml.Name
	var loc *strings.Builder
	for {
		tok, err := d.Token()
		if err != nil {
			return locs, index
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if root == nil {
				root = &t.Name
				index = root.Local == "sitemapindex"
			}
			// An extension's loc, such as an image sitemap's image:loc, is in another namespace.
			if t.Name.Local == "loc" && (t.Name.Space == "" || t.Name.Space == root.Space) {
				loc = &strings.Builder{}
			}
		case xml.CharData:
			if loc != nil {
				loc.Write(t)
			}
		case xml.EndElement:
			if t.Name.Local == "loc" && loc != nil {
				if v := strings.TrimSpace(loc.String()); v != "" {
					locs = append(locs, v)
				}
				loc = nil
			}
		}
	}
}

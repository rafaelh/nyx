package output

import (
	"cmp"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
	"github.com/rafaelh/nyx/internal/knowledge/technology"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// techPlace is one technology, at one version, on one host and port.
type techPlace struct {
	name, version, host string
	port                int
}

// techSeen is where and by what a technology was seen, and when its records were.
type techSeen struct {
	url         string // a URL that showed it: the service's when the probe saw it, else the least
	service     bool   // url is a probed service's
	foundBy     []string
	first, last string
}

// technologyRows gives a row for each technology, at each version, on each host and port that a
// current record shows: a probed web service, a fetched URL or a third party's HTTP banner. A
// technology seen without a version where it was also seen with one joins that row. Categories
// and CPE are Wappalyzer's for the technology, so every row has them, whenever it was detected.
func technologyRows(s Snapshot) []Row {
	vis := s.vis()
	seen := map[techPlace]*techSeen{}
	note := func(r store.Record, techs, host string, port int, where string, service bool, foundBy ...string) {
		for _, t := range technology.Parse(techs) {
			name, version := technology.Split(t)
			p := techPlace{name: name, version: version, host: strings.ToLower(host), port: port}
			e := seen[p]
			if e == nil {
				e = &techSeen{}
				seen[p] = e
			}
			e.add(r, where, service, foundBy)
		}
	}
	for _, r := range s.of(kinds.WebService) {
		if r.Current && vis.Shown(kinds.WebService, r) {
			a := kinds.WebService.Attrs(r)
			note(r, a.Technologies, a.Host, a.Port, r.Key, true, "httpprobe")
		}
	}
	for _, r := range s.of(kinds.URL) {
		if !r.Current || !vis.Shown(kinds.URL, r) {
			continue
		}
		a := kinds.URL.Attrs(r)
		if host, port, ok := urlPlace(r.Key); ok {
			note(r, a.Technologies, host, port, r.Key, false, slices.DeleteFunc(slices.Clone(r.Producers), func(p string) bool {
				return p != "crawl" && p != "httpprobe"
			})...)
		}
	}
	for _, r := range s.of(kinds.ReportedPort) {
		ap, ok := kinds.ParsePortKey(r.Key)
		if !ok || !r.Current || !s.Inv.PortEligible(ap.Addr(), s.Scope) || !vis.Shown(kinds.ReportedPort, r) {
			continue
		}
		note(r, kinds.ReportedPort.Attrs(r).Technologies, ap.Addr().String(), int(ap.Port()), "", false, r.Producers...)
	}
	foldUnversioned(seen)

	rows := make([]Row, 0, len(seen))
	for p, e := range seen {
		info := technology.Describe(p.name, p.version)
		slices.Sort(e.foundBy)
		rows = append(rows, Row{
			Cells: []string{p.name, p.version, technologiesFile.Join("categories", info.Categories), info.CPE, p.host,
				strconv.Itoa(p.port), e.url, technologiesFile.Join("found_by", slices.Compact(e.foundBy))},
			Current: true, FirstSeen: e.first, LastSeen: e.last,
		})
	}
	return rows
}

// add notes that the record r showed the technology at where, a service's URL when service is set.
func (e *techSeen) add(r store.Record, where string, service bool, foundBy []string) {
	switch {
	case where == "":
	case e.url == "", service && !e.service, service == e.service && where < e.url:
		e.url, e.service = where, service
	}
	e.foundBy = append(e.foundBy, foundBy...)
	if e.first == "" || r.FirstSeen < e.first {
		e.first = r.FirstSeen
	}
	e.last = max(e.last, r.LastSeen)
}

// foldUnversioned merges a technology seen without a version into the lexically least version it
// was seen with on the same host and port ("10.0" before "9.1"), so a page that did not show the
// version adds no row of its own.
func foldUnversioned(seen map[techPlace]*techSeen) {
	for p, e := range seen {
		if p.version != "" {
			continue
		}
		var into techPlace
		for q := range seen {
			if q.version != "" && q.name == p.name && q.host == p.host && q.port == p.port &&
				(into.version == "" || cmp.Less(q.version, into.version)) {
				into = q
			}
		}
		if into.version == "" {
			continue
		}
		seen[into].add(store.Record{FirstSeen: e.first, LastSeen: e.last}, e.url, e.service, e.foundBy)
		delete(seen, p)
	}
}

// urlPlace is the host and port of a URL, the scheme's default port when it names none.
func urlPlace(raw string) (string, int, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", 0, false
	}
	port := weburl.DefaultPort(u.Scheme)
	if u.Port() != "" {
		if port, err = strconv.Atoi(u.Port()); err != nil {
			return "", 0, false
		}
	}
	host := u.Hostname()
	if a, ok := ipaddr.Parse(host); ok {
		host = a.String()
	}
	return strings.ToLower(host), port, true
}

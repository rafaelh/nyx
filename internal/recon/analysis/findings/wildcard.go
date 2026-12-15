package findings

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/origin"
)

// wildcardServices derives one finding per wildcard zone whose representative, the name httpprobe
// asks in place of every name only the wildcard answers, got a 2xx page that is not a bot
// challenge. It is a low live-app finding, or a medium default-vhost finding when the page has
// the title (one that is not a generic server or CDN page: origin.DefaultTitle) or the body of a
// named in-scope host's 2xx page: the server's default virtual host is that real site. A named
// host is one that resolves other than through a wildcard. Of the representative's services, one
// whose page matches is chosen first, then HTTPS, then by URL.
func (d *calc) wildcardServices() []Finding {
	reps := d.in.Inv.Representatives(d.in.Scope)
	if len(reps) == 0 {
		return nil
	}
	wild := map[string]kinds.WildcardAttrs{}
	for _, r := range d.current(kinds.Wildcard) {
		wild[r.Key] = kinds.Wildcard.Attrs(r)
	}
	byHost := map[string][]string{} // the representatives' 2xx service keys, by host
	isRep := map[string]bool{}
	for _, rep := range reps {
		isRep[rep] = true
	}
	pages := newNamedPages()
	wo := d.in.Inv.WildcardOnly()
	attrs := d.serviceAttrs()
	for _, key := range slices.Sorted(maps.Keys(attrs)) {
		a := attrs[key]
		if a.Status < 200 || a.Status > 299 || a.Challenge != "" {
			continue
		}
		switch _, isIP := input.IPLiteral(a.Host); {
		case isRep[a.Host]:
			byHost[a.Host] = append(byHost[a.Host], key)
		case !isIP && !wo[a.Host]:
			pages.add(key, a)
		}
	}
	var out []Finding
	for _, zone := range slices.Sorted(maps.Keys(reps)) {
		w, ok := wild[zone]
		keys := byHost[reps[zone]]
		if !ok || len(keys) == 0 {
			continue
		}
		slices.SortStableFunc(keys, func(a, b string) int {
			return cmp.Or(-cmp.Compare(attrs[a].Scheme, attrs[b].Scheme), strings.Compare(a, b)) // https before http
		})
		key, same := keys[0], []string(nil)
		for _, k := range keys {
			if m := pages.matching(attrs[k]); len(m) > 0 {
				key, same = k, m
				break
			}
		}
		out = append(out, d.wildcardFinding(zone, w, key, attrs[key], same, attrs))
	}
	return out
}

// wildcardFinding is the finding for zone, whose representative's service key, with attributes
// a, has the same page as the named services same.
func (d *calc) wildcardFinding(zone string, w kinds.WildcardAttrs, key string, a kinds.WebServiceAttrs, same []string,
	attrs map[string]kinds.WebServiceAttrs,
) Finding {
	refs := []kinds.Ref{kinds.RefTo(kinds.Wildcard, zone), kinds.RefTo(kinds.WebService, key)}
	hostSet := map[string]bool{}
	for _, k := range same {
		refs = append(refs, kinds.RefTo(kinds.WebService, k))
		hostSet[attrs[k].Host] = true
	}
	hosts := slices.Sorted(maps.Keys(hostSet))
	answer := strings.Join(w.Addrs, ", ")
	if w.CNAME != "" {
		answer = w.CNAME
	}
	got := fmt.Sprintf("HTTP %d", a.Status)
	if a.Title != "" {
		got += fmt.Sprintf(" (%q)", a.Title)
	}
	detail := fmt.Sprintf("Every name under %s resolves to %s through wildcard DNS, and %s, a name only the wildcard answers, got %s at %s.",
		zone, answer, a.Host, got, key)
	typ := "live-app"
	if len(hosts) > 0 {
		typ = "default-vhost"
		detail += fmt.Sprintf(" That is the page of %s, so the server's default virtual host is a real site: any made-up name under %s serves it, "+
			"sign-in page included, on the organisation's own domain, which makes convincing phishing links. "+
			"A site that answers to any Host may also build links from the Host it is sent, which exposes it to Host-header attacks such as poisoned password-reset links",
			joinHosts(hosts), zone)
	} else {
		detail += fmt.Sprintf(" Anyone can make up a name under %s that serves a live site on the organisation's own domain, which makes convincing phishing links, "+
			"and requests for hosts that do not exist reach an application instead of being refused", zone)
	}
	fa := map[string]any{"zone": zone, "url": key, "status": a.Status, "title": a.Title, "same_page_as": hosts,
		"addresses": w.Addrs, "cname": w.CNAME}
	return newFinding(Wildcard, typ, Severity(Wildcard, typ), zone, detail, fa, refs...)
}

// joinHosts lists up to three hosts, then how many more.
func joinHosts(hosts []string) string {
	if len(hosts) <= 3 {
		return strings.Join(hosts, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(hosts[:3], ", "), len(hosts)-3)
}

// namedPages indexes named hosts' 2xx services by title and by body hash.
type namedPages struct {
	byTitle, byBody map[string][]string
}

func newNamedPages() *namedPages {
	return &namedPages{byTitle: map[string][]string{}, byBody: map[string][]string{}}
}

// pageTitle is a title to match on, or "" for none or a generic one.
func pageTitle(title string) string {
	t := strings.ToLower(strings.TrimSpace(title))
	if origin.DefaultTitle(t) {
		return ""
	}
	return t
}

func (p *namedPages) add(key string, a kinds.WebServiceAttrs) {
	if t := pageTitle(a.Title); t != "" {
		p.byTitle[t] = append(p.byTitle[t], key)
	}
	if a.BodyHash != "" {
		p.byBody[a.BodyHash] = append(p.byBody[a.BodyHash], key)
	}
}

// matching is the keys of the named services whose page has a's title or body, sorted.
func (p *namedPages) matching(a kinds.WebServiceAttrs) []string {
	var out []string
	if t := pageTitle(a.Title); t != "" {
		out = append(out, p.byTitle[t]...)
	}
	if a.BodyHash != "" {
		out = append(out, p.byBody[a.BodyHash]...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// attrStrings reads a list attribute, which is a []string when derived and a []any when stored.
func attrStrings(v any) []string {
	switch l := v.(type) {
	case []string:
		return l
	case []any:
		var out []string
		for _, x := range l {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

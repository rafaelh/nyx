package findings

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// minSamePageNames is the fewest names with words of their own (see nameWords) that make a
// same-page finding. Two names for one site are common enough, as aliases, to leave out.
const minSamePageNames = 3

// samePages derives one finding per page that three or more named in-scope hosts serve, when
// their names share no word: names for different tenants or systems that all show one site. A
// page is a 2xx service page that is not a bot challenge, identified by its title, in lower case
// with its spaces collapsed, and its favicon hash. A generic server or CDN title
// (origin.DefaultTitle), or none, identifies no page. A named host is one that resolves other
// than through a wildcard.
func (d *calc) samePages() []Finding {
	favicons := map[string]string{} // by service key
	for _, r := range d.current(kinds.WebIdentifier) {
		a := kinds.WebIdentifier.Attrs(r)
		if old := favicons[a.Service]; a.Type == kinds.IdentifierFavicon && (old == "" || a.Value < old) {
			favicons[a.Service] = a.Value // the least, if probe and crawl differ
		}
	}
	type page struct{ title, favicon string }
	pages := map[page][]string{} // the service keys of each page
	wo := d.in.Inv.WildcardOnly()
	attrs := d.serviceAttrs()
	for _, key := range slices.Sorted(maps.Keys(attrs)) {
		a := attrs[key]
		if a.Status < 200 || a.Status > 299 || a.Challenge != "" || wo[a.Host] {
			continue
		}
		if _, isIP := input.IPLiteral(a.Host); isIP {
			continue
		}
		if t := strings.Join(strings.Fields(pageTitle(a.Title)), " "); t != "" {
			p := page{t, favicons[key]}
			pages[p] = append(pages[p], key)
		}
	}
	var out []Finding
	for _, p := range slices.SortedFunc(maps.Keys(pages), func(a, b page) int {
		return strings.Compare(a.title+"\x00"+a.favicon, b.title+"\x00"+b.favicon)
	}) {
		keys := pages[p]
		hostSet := map[string]bool{}
		for _, k := range keys {
			hostSet[attrs[k].Host] = true
		}
		hosts := slices.Sorted(maps.Keys(hostSet))
		words := nameWords(hosts)
		if len(words) < minSamePageNames || sharedWord(words) {
			continue
		}
		out = append(out, d.samePageFinding(p.title, p.favicon, hosts, words, keys, attrs))
	}
	return out
}

// samePageFinding is the finding for the page with title and favicon that hosts serve at the
// service keys. words are the hosts' own words. Its target is the host whose words the title
// names, the page's likely owner, or else the first host.
func (d *calc) samePageFinding(title, favicon string, hosts []string, words map[string][]string, keys []string,
	attrs map[string]kinds.WebServiceAttrs,
) Finding {
	owner := pageOwner(title, hosts, words)
	target := owner
	if target == "" {
		target = hosts[0]
	}
	shown := attrs[keys[0]].Title // as the page gives it, from the first service
	refs := make([]kinds.Ref, 0, len(keys))
	for _, k := range keys {
		refs = append(refs, kinds.RefTo(kinds.WebService, k))
		if favicon != "" {
			refs = append(refs, kinds.RefTo(kinds.WebIdentifier,
				kinds.WebIdentifier.Key(kinds.WebIdentifierAttrs{Service: k, Type: kinds.IdentifierFavicon, Value: favicon})))
		}
	}
	page := fmt.Sprintf("the page titled %q", shown)
	if favicon != "" {
		page += " with favicon hash " + favicon
	}
	detail := fmt.Sprintf("%d hostnames whose names share no word serve %s: %s.", len(hosts), page, joinHosts(hosts))
	if owner != "" {
		detail += fmt.Sprintf(" The title names %s, so the others likely serve its site.", owner)
	}
	detail += " Names for different tenants or systems that show one site's page suggest requests routed to the wrong site, " +
		"such as a load balancer or shared server whose default site is one customer's, which can show that customer's " +
		"sign-in page or data under other names. Check which site each name should serve"
	fa := map[string]any{"hostname": target, "title": shown, "favicon_hash": favicon, "hostnames": hosts, "urls": keys}
	return newFinding(SamePage, "unrelated-names", Severity(SamePage, "unrelated-names"), target, detail, fa, refs...)
}

// nameWords are the words of each host's own labels, for hosts that have any: the labels left of
// the suffix that all hosts share, and left of the host's public suffix, split at hyphens and
// underscores, in lower case, with trailing digits removed (web01 and web02 are both web), and
// without www. A host that is the shared suffix, such as example.com among names under it, has
// none.
func nameWords(hosts []string) map[string][]string {
	labels := make([][]string, len(hosts))
	for i, h := range hosts {
		labels[i] = strings.Split(dnsname.Normalise(h), ".")
	}
	shared := commonSuffixLen(labels)
	out := map[string][]string{}
	for i, h := range hosts {
		own := len(labels[i]) - shared
		if reg, ok := dnsname.ETLDPlusOne(h); ok {
			own = min(own, len(labels[i])-strings.Count(reg, ".")) // the public suffix is no word of its own
		}
		var words []string
		for _, label := range labels[i][:max(own, 0)] {
			for w := range strings.FieldsFuncSeq(label, func(r rune) bool { return r == '-' || r == '_' }) {
				if w = strings.TrimRight(w, "0123456789"); w != "" && w != "www" && !slices.Contains(words, w) {
					words = append(words, w)
				}
			}
		}
		if len(words) > 0 {
			out[h] = words
		}
	}
	return out
}

// commonSuffixLen is how many final labels all of names share.
func commonSuffixLen(names [][]string) int {
	n := 0
	for {
		var label string
		for i, l := range names {
			if n >= len(l) {
				return n
			}
			if x := l[len(l)-1-n]; i == 0 {
				label = x
			} else if x != label {
				return n
			}
		}
		n++
	}
}

// sharedWord reports whether one word is in every host's words.
func sharedWord(words map[string][]string) bool {
	var first []string
	for _, w := range words {
		first = w
		break
	}
	for _, w := range first {
		all := true
		for _, other := range words {
			if !slices.Contains(other, w) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

// pageOwner is the first of hosts with a word that is also a word of title, or "" for none.
func pageOwner(title string, hosts []string, words map[string][]string) string {
	inTitle := strings.FieldsFunc(title, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	for _, h := range hosts {
		for _, w := range words[h] {
			if slices.Contains(inTitle, w) {
				return h
			}
		}
	}
	return ""
}

package web

import (
	"bytes"
	"context"
	"regexp"
	"slices"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// maxFirebaseHosts is the most databases one response gives: a page the target controls could
// otherwise make nyx ask Google about every name it lists.
const maxFirebaseHosts = 5

// firebaseURL matches a Realtime Database URL in lower case, its slashes escaped or not, capturing
// its host.
var firebaseURL = regexp.MustCompile(`https:(?://|\\/\\/)([a-z0-9-]+(?:\.firebaseio\.com|\.[a-z0-9-]+\.firebasedatabase\.app))`)

// firebaseHosts reads the Firebase Realtime Database hosts that body names, lower-cased and
// without repeats, up to the most one response may give. cut reports whether body named more.
func firebaseHosts(body []byte) (hosts []string, cut bool) {
	body = bytes.ToLower(body)
	if !bytes.Contains(body, []byte(".firebase")) { // most bodies, for which the pattern is slow
		return nil, false
	}
	for _, m := range firebaseURL.FindAllSubmatchIndex(body, -1) {
		// A character that continues a host name makes this some other host.
		if end := m[1]; end < len(body) && isHostByte(body[end]) {
			continue
		}
		host := string(body[m[2]:m[3]])
		if slices.Contains(hosts, host) {
			continue
		}
		if len(hosts) == maxFirebaseHosts {
			return hosts, true
		}
		hosts = append(hosts, host)
	}
	return hosts, false
}

// isHostByte reports whether b, in lower case, can be part of a host name.
func isHostByte(b byte) bool {
	return b == '.' || b == '-' || '0' <= b && b <= '9' || 'a' <= b && b <= 'z'
}

// firebaseRefs adds to obs a firebase_ref for each database a page or script names, under the
// URL of the response.
func firebaseRefs(ctx context.Context, obs *obsSet, r egress.Response) {
	hosts, cut := firebaseHosts(r.Body)
	if cut {
		run.Warnf(ctx, "firebase: a page or script names more than %d databases: only the first %d in each response are read", maxFirebaseHosts, maxFirebaseHosts)
	}
	page, ok := weburl.NormaliseURL(r.URL())
	if !ok {
		return
	}
	for _, host := range hosts {
		obs.add(kinds.FirebaseRef.Obs(kinds.FirebaseRefAttrs{Database: host, Page: page, PageHost: weburl.HostOfURL(page)}))
	}
}

package ipsource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
)

// ThreatFoxHost is the host ThreatFox's API is at.
const ThreatFoxHost = "threatfox-api.abuse.ch"

// threatFoxURL is the API's one endpoint; the JSON body names the query.
const threatFoxURL = "https://" + ThreatFoxHost + "/api/v1/"

// threatFoxKeySource names the keys.<source> the API's Auth-Key header carries.
const threatFoxKeySource = "abusech"

// ErrKeyRejected marks a source's refusal of the configured key (HTTP 401 or 403), so callers can
// tell it apart from other failures.
var ErrKeyRejected = errors.New("key rejected")

// IOC is one ThreatFox indicator of compromise. Dates are YYYY-MM-DD (UTC); LastSeen is empty
// when ThreatFox has none.
type IOC struct {
	ID          string
	Value       string // the IOC itself, such as 1.2.3.4:80 or a URL
	Type        string // ip:port, domain or url
	ThreatType  string // ThreatFox's code, such as botnet_cc
	Malware     string // the printable malware name
	Confidence  int
	Compromised bool // ThreatFox marks it as a compromised legitimate site
	FirstSeen   string
	LastSeen    string
}

// Link is the IOC's ThreatFox page.
func (i IOC) Link() string { return "https://threatfox.abuse.ch/ioc/" + url.PathEscape(i.ID) + "/" }

// ThreatFoxAddrTerm is the search term for an address: its canonical text.
func ThreatFoxAddrTerm(a netip.Addr) string { return a.Unmap().String() }

// ThreatFoxHostTerm is the search term for a hostname: lower case, without a trailing dot.
func ThreatFoxHostTerm(name string) string { return dnsname.Normalise(name) }

// ThreatFoxMinTerm is the length under which ThreatFox refuses a search term, so a shorter
// hostname is not asked about.
const ThreatFoxMinTerm = 6

// ThreatFoxRequest builds the keyed IOC search for term. The search is a wildcard one: an exact
// search matches whole IOC strings only, so a bare address would never find its ip:port IOCs. The
// results therefore go through MatchThreatFoxAddr or MatchThreatFoxHost.
func ThreatFoxRequest(term string) egress.ThirdPartyRequest {
	body, _ := json.Marshal(struct {
		Query      string `json:"query"`
		SearchTerm string `json:"search_term"`
		ExactMatch bool   `json:"exact_match"`
	}{"search_ioc", term, false})
	return egress.ThirdPartyRequest{Method: "POST", URL: threatFoxURL, Body: body,
		ContentType: "application/json", Accept: "application/json", KeySource: threatFoxKeySource}
}

// threatFoxEntry is an IOC as the API gives it.
type threatFoxEntry struct {
	ID               string  `json:"id"`
	IOC              string  `json:"ioc"`
	IOCType          string  `json:"ioc_type"`
	ThreatType       string  `json:"threat_type"`
	MalwarePrintable string  `json:"malware_printable"`
	ConfidenceLevel  int     `json:"confidence_level"`
	IsCompromised    bool    `json:"is_compromised"`
	FirstSeen        string  `json:"first_seen"`
	LastSeen         *string `json:"last_seen"`
}

// ParseThreatFox reads a search response: the IOCs for "ok", none for "no_result", and an error
// for any other status or an unreadable body.
func ParseThreatFox(body []byte) ([]IOC, error) {
	var resp struct {
		Status string          `json:"query_status"`
		Data   json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("unreadable ThreatFox response: %w", err)
	}
	switch resp.Status {
	case "no_result":
		return nil, nil
	case "ok":
	case "":
		return nil, errors.New("unreadable ThreatFox response: no query_status")
	case "unknown_auth_key":
		return nil, fmt.Errorf("ThreatFox answered %q: %w", resp.Status, ErrKeyRejected)
	default:
		return nil, fmt.Errorf("ThreatFox answered %q", resp.Status)
	}
	var entries []threatFoxEntry
	if err := json.Unmarshal(resp.Data, &entries); err != nil {
		return nil, fmt.Errorf("unreadable ThreatFox response: %w", err)
	}
	out := make([]IOC, 0, len(entries))
	for _, e := range entries {
		last := ""
		if e.LastSeen != nil {
			last = threatFoxDate(*e.LastSeen)
		}
		out = append(out, IOC{ID: e.ID, Value: e.IOC, Type: e.IOCType, ThreatType: e.ThreatType,
			Malware: e.MalwarePrintable, Confidence: e.ConfidenceLevel, Compromised: e.IsCompromised,
			FirstSeen: threatFoxDate(e.FirstSeen), LastSeen: last})
	}
	return out, nil
}

// threatFoxDate is the leading date of ThreatFox's "2026-12-15 03:49:59 UTC", or "" when the
// value does not start with one.
func threatFoxDate(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < len(time.DateOnly) {
		return ""
	}
	if _, err := time.Parse(time.DateOnly, s[:len(time.DateOnly)]); err != nil {
		return ""
	}
	return s[:len(time.DateOnly)]
}

// MatchThreatFoxAddr keeps the IOCs that name the address: an ip:port on any port, or a URL whose
// host is the address. Addresses compare as parsed addresses, so 1.2.3.45:80 does not match
// 1.2.3.4. Each IOC is kept once.
func MatchThreatFoxAddr(iocs []IOC, a netip.Addr) []IOC {
	a = a.Unmap()
	return matchIOCs(iocs, func(i IOC) bool {
		switch i.Type {
		case "ip:port":
			got, ok := iocPortAddr(i.Value)
			return ok && got == a
		case "url":
			got, err := netip.ParseAddr(urlHost(i.Value))
			return err == nil && got.Unmap() == a
		}
		return false
	})
}

// MatchThreatFoxHost keeps the IOCs that name the hostname: a domain equal to it, or a URL whose
// host is it. Names compare ignoring case and a trailing dot; a parent or child name is no match.
// Each IOC is kept once.
func MatchThreatFoxHost(iocs []IOC, name string) []IOC {
	name = dnsname.Normalise(name)
	return matchIOCs(iocs, func(i IOC) bool {
		switch i.Type {
		case "domain":
			return dnsname.Normalise(i.Value) == name
		case "url":
			h := urlHost(i.Value)
			if _, err := netip.ParseAddr(h); err == nil {
				return false
			}
			return dnsname.Normalise(h) == name
		}
		return false
	})
}

// matchIOCs keeps the IOCs keep accepts, the first of each id only. IOCs without an id are each
// kept.
func matchIOCs(iocs []IOC, keep func(IOC) bool) []IOC {
	var out []IOC
	seen := map[string]bool{}
	for _, i := range iocs {
		if (i.ID != "" && seen[i.ID]) || !keep(i) {
			continue
		}
		if i.ID != "" {
			seen[i.ID] = true
		}
		out = append(out, i)
	}
	return out
}

// iocPortAddr is the address of an ip:port IOC. An unbracketed IPv6 address with a port, whose
// form ThreatFox has not been seen to use, is split at its last colon.
func iocPortAddr(v string) (netip.Addr, bool) {
	v = strings.TrimSpace(v)
	if ap, err := netip.ParseAddrPort(v); err == nil {
		return ap.Addr().Unmap(), true
	}
	i := strings.LastIndexByte(v, ':')
	if i < 0 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(strings.Trim(v[:i], "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// urlHost is a URL's host in lower case without brackets or port, or "" when it has none. A URL
// that does not parse, such as a malware URL with a bad percent escape in its path, still names
// its host between the scheme and the first /, ? or #.
func urlHost(v string) string {
	v = strings.TrimSpace(v)
	if h := weburl.HostOfURL(v); h != "" {
		return h
	}
	_, rest, ok := strings.Cut(v, "://")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	return strings.ToLower((&url.URL{Host: rest}).Hostname())
}

// ThreatFoxSearch runs the search for term and returns the parsed, unmatched IOCs. A 429 is a
// RateLimitedError, matching egress.ErrQuota; a 401 or 403 matches ErrKeyRejected.
func ThreatFoxSearch(ctx context.Context, c egress.ThirdPartyHTTP, term string) ([]IOC, error) {
	resp, err := c.Do(ctx, ThreatFoxRequest(term))
	switch {
	case err != nil:
		return nil, err
	case resp.Status == 429:
		return nil, &RateLimitedError{Host: ThreatFoxHost}
	case resp.Status == 401 || resp.Status == 403:
		return nil, fmt.Errorf("HTTP %d: %w", resp.Status, ErrKeyRejected)
	case resp.Status != 200:
		return nil, fmt.Errorf("HTTP %d", resp.Status)
	case resp.Truncated:
		return nil, errTruncated
	}
	return ParseThreatFox(resp.Body)
}

package ipsource

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
)

// InternetDBHost serves Shodan's free, keyless InternetDB.
const InternetDBHost = "internetdb.shodan.io"

// InternetDB is what InternetDB has seen exposed on an address: sorted, without repeats, and never
// nil.
type InternetDB struct {
	Ports                        []int
	Hostnames, Tags, CPEs, Vulns []string
}

// InternetDBURL is the InternetDB request for the address. A 404 answers that InternetDB knows
// nothing of it.
func InternetDBURL(addr netip.Addr) string {
	return "https://" + InternetDBHost + "/" + url.PathEscape(addr.String())
}

// ParseInternetDB reads an InternetDB answer. An empty body is an answer of nothing.
func ParseInternetDB(body []byte) (InternetDB, error) {
	out := InternetDB{Ports: []int{}, Hostnames: []string{}, Tags: []string{}, CPEs: []string{}, Vulns: []string{}}
	if len(bytes.TrimSpace(body)) == 0 {
		return out, nil
	}
	var ans struct {
		Ports     []int    `json:"ports"`
		Hostnames []string `json:"hostnames"`
		Tags      []string `json:"tags"`
		CPEs      []string `json:"cpes"`
		Vulns     []string `json:"vulns"`
	}
	if err := json.Unmarshal(body, &ans); err != nil {
		return InternetDB{}, fmt.Errorf("unreadable InternetDB answer: %w", err)
	}
	out.Ports = sortedUnique(append(out.Ports, ans.Ports...))
	out.Hostnames = sortedUnique(append(out.Hostnames, ans.Hostnames...))
	out.Tags = sortedUnique(append(out.Tags, ans.Tags...))
	out.CPEs = sortedUnique(append(out.CPEs, ans.CPEs...))
	out.Vulns = sortedUnique(append(out.Vulns, ans.Vulns...))
	return out, nil
}

func sortedUnique[T int | string](l []T) []T {
	slices.Sort(l)
	return slices.Compact(l)
}

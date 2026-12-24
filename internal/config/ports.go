package config

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// parsePortItems accepts ports and ranges and returns sorted unique ports.
func parsePortItems(items []string) ([]int, error) {
	set := map[int]bool{}
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		lo, hi := it, it
		if a, b, ok := strings.Cut(it, "-"); ok {
			lo, hi = a, b
		}
		l, err1 := strconv.Atoi(strings.TrimSpace(lo))
		h, err2 := strconv.Atoi(strings.TrimSpace(hi))
		if err1 != nil || err2 != nil || l < 1 || h > 65535 || l > h {
			return nil, fmt.Errorf("%q is not a port or range within 1-65535", it)
		}
		for p := l; p <= h; p++ {
			set[p] = true
		}
	}
	return slices.Sorted(maps.Keys(set)), nil
}

// FormatPorts renders ports with consecutive runs compressed ("21-23,80").
func FormatPorts(ports []int) string {
	ps := slices.Compact(slices.Sorted(slices.Values(ports)))
	var parts []string
	for i := 0; i < len(ps); {
		j := i
		for j+1 < len(ps) && ps[j+1] == ps[j]+1 {
			j++
		}
		if j > i {
			parts = append(parts, fmt.Sprintf("%d-%d", ps[i], ps[j]))
		} else {
			parts = append(parts, strconv.Itoa(ps[i]))
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

// portsFlag defers raw-text parsing to Load for setting-specific errors.
type portsFlag struct {
	raw     *string
	touched *bool
}

func (p portsFlag) String() string {
	if p.raw == nil {
		return ""
	}
	return *p.raw
}

func (p portsFlag) Set(s string) error {
	if *p.touched && *p.raw != "" {
		*p.raw += "," + s
	} else {
		*p.raw = s
	}
	*p.touched = true
	return nil
}

func (p portsFlag) Type() string { return "ports" }

// top100 combines nmap's top 100 TCP ports with risky defaults missing from that set (1521,
// 6379, 9200, 11211 and 27017) and the ports of management services that answer HTTP without a
// login when exposed: 4444 (Selenium Grid), 4646 (Nomad), 5984 (CouchDB), 9090 (Prometheus),
// 9093 (Alertmanager) and 9901 (Envoy admin).
var top100 = []int{
	7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144, 179, 199,
	389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995,
	1025, 1026, 1027, 1028, 1029, 1110, 1433, 1521, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717,
	3000, 3128, 3306, 3389, 3986, 4444, 4646, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666,
	5800, 5900, 5984, 6000, 6001, 6379, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9090, 9093, 9100, 9200,
	9901, 9999, 10000, 11211, 27017, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
}

// DefaultPorts returns the top-port list extended with risky defaults and management ports.
func DefaultPorts() []int { return slices.Clone(top100) }

var defaultRisky = []int{21, 23, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}

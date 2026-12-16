// Package eol matches detected product versions to embedded endoflife.date security-support
// cycles without I/O. products.yaml maps detection names and version patterns to product data,
// and names each product's CPEs, for looking up its CVEs in the NVD; DATE records the snapshot
// date. make eol-data refreshes product JSON and DATE.
package eol

import (
	"embed"
	"encoding/json"
	"regexp"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"
)

//go:embed data/*.json
var dataFS embed.FS

//go:embed products.yaml
var productsYAML []byte

//go:embed DATE
var dateFile string

// cycleParts is how many dotted parts of a version a product's cycles are named by.
var cycleParts = map[string]int{"major": 1, "minor": 2, "patch": 3}

// cycleRecord follows endoflife.date: EOL is a security-support date, false for no announced
// end, or true for ended support without a known date.
type cycleRecord struct {
	Cycle string `json:"cycle"`
	EOL   any    `json:"eol"`
}

// product associates support cycles with their version-prefix length.
type product struct {
	parts  int
	cycles []cycleRecord
	cpes   []string // vendor:product
}

// products maps a lower-cased name to its product.
type products struct {
	byName map[string]*product
}

// entry is one entry of products.yaml.
type entry struct {
	Product string   `yaml:"product"`
	Cycle   string   `yaml:"cycle"`
	Names   []string `yaml:"names"`
	CPE     []string `yaml:"cpe"`
}

// load reads embedded product mappings and cycles. Invalid product files are skipped; tests
// validate embedded data.
var load = sync.OnceValue(func() products {
	var entries []entry
	out := products{byName: map[string]*product{}}
	if yaml.Unmarshal(productsYAML, &entries) != nil {
		return out
	}
	for _, e := range entries {
		b, err := dataFS.ReadFile("data/" + e.Product + ".json")
		if err != nil {
			continue
		}
		p := &product{parts: cycleParts[e.Cycle], cpes: e.CPE}
		if json.Unmarshal(b, &p.cycles) != nil || p.parts == 0 {
			continue
		}
		for _, n := range e.Names {
			out.byName[strings.ToLower(n)] = p
		}
	}
	return out
})

// leadingNumber is the dotted number a version starts with, ignoring a leading v: "1.3.5e" and
// "7.4.3-4ubuntu2" give 1.3.5 and 7.4.3.
var leadingNumber = regexp.MustCompile(`^v?(\d+(?:\.\d+)*)`)

// find matches a version's dotted prefix to a cycle, trying shorter prefixes if needed. Cycles
// with no announced end are ignored; ended cycles without a date return an empty end.
func find(parts int, cycles []cycleRecord, version string) (cycle, end string, ok bool) {
	m := leadingNumber.FindStringSubmatch(strings.TrimSpace(version))
	if m == nil {
		return "", "", false
	}
	nums := strings.Split(m[1], ".")
	for n := min(parts, len(nums)); n >= 1; n-- {
		name := strings.Join(nums[:n], ".")
		for _, c := range cycles {
			if c.Cycle != name {
				continue
			}
			switch v := c.EOL.(type) {
			case string:
				return c.Cycle, v, true
			case bool:
				if v {
					return c.Cycle, "", true
				}
			}
			return "", "", false
		}
	}
	return "", "", false
}

// Lookup accepts a case-insensitive detected product name and version. It returns the matched
// cycle and support-end date, empty for ended cycles without a date. Unknown products/versions
// and unannounced ends return ok=false.
func Lookup(name, version string) (cycle, end string, ok bool) {
	p := load().byName[strings.ToLower(strings.TrimSpace(name))]
	if p == nil {
		return "", "", false
	}
	return find(p.parts, p.cycles, version)
}

// cpeVersion is the part of a version a CPE name takes: the dotted number of at least two parts,
// ignoring a leading v, and letters with any number joined to it, which OpenSSL and OpenSSH
// versions have. "1.0.2k-fips", "8.2p1" and "v2.4.41" give 1.0.2k, 8.2p1 and 2.4.41.
var cpeVersion = regexp.MustCompile(`^v?(\d+(?:\.\d+)+(?:[a-z]+\d*)?)(?:$|[^a-z0-9.])`)

// CPEs are the CPE 2.3 names of a detected product name at version, one for each of the product's
// NVD vendor names, such as cpe:2.3:a:jqueryui:jquery_ui:1.12.1:*:*:*:*:*:*:*. There are none for
// an unknown product, a product without a CPE, or a version that is not a dotted number of at
// least two parts: a major version alone matches too many ranges to say which CVEs apply.
func CPEs(name, version string) []string {
	p := load().byName[strings.ToLower(strings.TrimSpace(name))]
	if p == nil || len(p.cpes) == 0 {
		return nil
	}
	m := cpeVersion.FindStringSubmatch(strings.ToLower(strings.TrimSpace(version)))
	if m == nil {
		return nil
	}
	out := make([]string, len(p.cpes))
	for i, c := range p.cpes {
		out[i] = "cpe:2.3:a:" + c + ":" + m[1] + ":*:*:*:*:*:*:*"
	}
	return out
}

// DataDate is the day (YYYY-MM-DD) the embedded data was taken.
func DataDate() string { return strings.TrimSpace(dateFile) }

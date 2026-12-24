package query

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/level"
	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// FindingGroup is the findings that share a severity, category, type and distinguishing value,
// and whether only a third party reports them, with the assets they concern.
type FindingGroup struct {
	Severity, Category, Type string
	// Value tells the group apart from others of its type: a product and version, cookie names, a
	// page title. It is empty when the type alone says what was found.
	Value       string
	Unconfirmed bool
	// Assets are the distinct assets the group's findings concern, in the findings' order: each
	// finding's address when it is about a port, its URL when it is about a bucket, else its first
	// hostname, else its address, else its URL. The http and https services of one host are one
	// asset.
	Assets []string
	// Findings counts the group's findings, which can be more than its assets, Noted those of
	// them that have a note, and Acknowledged those of them that a note acknowledges.
	Findings, Noted, Acknowledged int
	// Members are the group's findings, in the order they were given.
	Members []Finding
}

// GroupFindings groups fs, which sortFindings has sorted, by severity, category, type, value and
// confirmation. The groups are sorted by severity, then category, then type, then value, with the
// confirmed group of a value before the unconfirmed one.
func GroupFindings(fs []Finding) []FindingGroup {
	type key struct {
		severity, category, typ, value string
		unconfirmed                    bool
	}
	var out []FindingGroup
	at := map[key]int{}
	for _, f := range fs {
		k := key{f.Severity, f.Category, f.Type, f.group, f.Unconfirmed}
		i, ok := at[k]
		if !ok {
			i = len(out)
			at[k] = i
			out = append(out, FindingGroup{Severity: f.Severity, Category: f.Category, Type: f.Type,
				Value: f.group, Unconfirmed: f.Unconfirmed, Assets: []string{}})
		}
		g := &out[i]
		g.Findings++
		g.Members = append(g.Members, f)
		if len(f.Notes) > 0 {
			g.Noted++
		}
		if f.Acknowledged != nil {
			g.Acknowledged++
		}
		if a := groupAsset(f); a != "" && !slices.Contains(g.Assets, a) {
			g.Assets = append(g.Assets, a)
		}
	}
	slices.SortStableFunc(out, func(a, b FindingGroup) int {
		if c := cmp.Compare(level.Rank(a.Severity), level.Rank(b.Severity)); c != 0 {
			return c
		}
		return cmp.Or(cmp.Compare(a.Category, b.Category), cmp.Compare(a.Type, b.Type),
			cmp.Compare(a.Value, b.Value), compareBool(a.Unconfirmed, b.Unconfirmed))
	})
	return out
}

// compareBool orders false before true.
func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// groupAsset is the asset a finding is counted against in its group: its address when it is about
// a port, its URL when it is about a bucket, whose host is often the provider's, else its first
// hostname, else its address, else its URL; empty when it names none.
func groupAsset(f Finding) string {
	switch {
	case f.Port != nil && f.Address != nil:
		return *f.Address
	case f.URL != nil && (f.Category == findings.Storage || f.Category == findings.StorageUnattributed):
		return *f.URL
	}
	return cmp.Or(deref(f.Hostname), deref(f.Address), deref(f.URL))
}

// groupValue is what tells a risk row of category apart from the others of its type, beyond the
// asset it concerns: the column or part of the detail that names what was found. It is empty when
// the type alone says what was found.
func groupValue(category string, sec results.Section, row []results.Cell) string {
	switch category {
	case findings.EOLSoftware:
		product, version := sec.Value(row, "product"), sec.Value(row, "version")
		if version == "" {
			return product
		}
		return product + "@" + version
	case findings.WebPosture:
		// Cookie, version, debug-page and CORS details end with what was found, after ": "; the
		// others name only the service.
		_, v, _ := strings.Cut(sec.Value(row, "detail"), ": ")
		return v
	case findings.Ports:
		if p, ok := portOf(sec, row); ok {
			return fmt.Sprintf("port %d", p)
		}
	case findings.Takeover, findings.Exposure:
		return sec.Value(row, "service")
	case findings.Storage, findings.OriginExposure:
		return sec.Value(row, "provider")
	case findings.Certificates:
		return sec.Value(row, "tls_subject")
	case findings.Wildcard, findings.SamePage:
		return sec.Value(row, "title")
	}
	return ""
}

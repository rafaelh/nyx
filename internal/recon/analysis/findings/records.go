package findings

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/term/layout"
)

// This file defines the stored-finding interface: keys, decoding, console text, summary
// selection and risk files. Category-specific behaviour stays in categories so new categories
// do not require changes in callers.

// category defines key encoding, decoding, console text, a risk file and report classes. Missing
// categories or nil callbacks use "<category>|<type>|<target>" keys with no custom text or file.
type category struct {
	name string
	// class is the report class of the category's findings, and types the classes of the types
	// that differ from it. Every category needs a class; see ClassOf.
	class Class
	types map[string]Class
	// key is the part of the record key after "<category>|", and parse reads the type and target
	// back from that part.
	key   func(Finding) string
	parse func(rest string) (typ, target string)
	// found is the text the console prints for a newly found finding in place of its category and
	// target.
	found func(Finding) string
	// fromKey recovers risk-file fields for non-current findings after type and target have
	// been parsed. A category has a risk file when the output schema describes one.
	fromKey func(key, typ, target string) map[string]string
}

// categories are the finding categories.
var categories = []category{
	{
		// One per hostname, whatever the takeover's type.
		name:  Takeover,
		class: Class{"TAKEOVER", "CWE-672"},
		key:   func(f Finding) string { return f.Target },
		parse: func(rest string) (string, string) { return "", rest },
	},
	{
		name:  Storage,
		class: Class{"CONFIG", "CWE-732"},
		types: map[string]Class{
			"listable": {"INFODISC", "CWE-548"},
			"exists":   {"INFODISC", "CWE-200"},
		},
		fromKey: targetAs("url"),
	},
	{
		name:  StorageUnattributed, // listed in storage-unattributed.csv, from the storage records
		class: Class{"CONFIG", "CWE-732"},
		types: map[string]Class{"listable": {"INFODISC", "CWE-548"}},
	},
	{
		name:    SensitivePaths,
		class:   Class{"INFODISC", "CWE-538"},
		fromKey: func(_, typ, target string) map[string]string { return map[string]string{"path": typ, "url": target} },
	},
	{
		name:    Email,
		class:   Class{"CONFIG", "CWE-290"},
		types:   map[string]Class{"mta-sts-missing": {"CONFIG", "CWE-319"}},
		fromKey: targetAs("root"),
	},
	{
		name:    DNS,
		class:   Class{"CONFIG", ""},
		types:   map[string]Class{"dnssec-unsigned": {"CONFIG", "CWE-345"}},
		fromKey: targetAs("root"),
	},
	{
		name:  Ports,
		class: Class{"CONFIG", "CWE-668"},
		fromKey: func(_, _, target string) map[string]string {
			ap, ok := ipaddr.ParsePort(target)
			if !ok {
				return nil
			}
			return map[string]string{"ip": ap.Addr().String(), "port": strconv.Itoa(int(ap.Port()))}
		},
	},
	{
		name:  Certificates,
		class: Class{"CRYPTO", "CWE-295"},
		types: map[string]Class{
			"expired":           {"CRYPTO", "CWE-298"},
			"expiring":          {"CRYPTO", "CWE-298"},
			"hostname-mismatch": {"CRYPTO", "CWE-297"},
			"legacy-tls":        {"CRYPTO", "CWE-327"},
		},
		fromKey: targetAs("url"),
	},
	{
		name:  WebPosture,
		class: Class{"CONFIG", ""},
		types: map[string]Class{
			"missing-hsts":       {"CONFIG", "CWE-319"},
			"insecure-session":   {"CONFIG", "CWE-614"},
			"insecure-cookie":    {"CONFIG", "CWE-614"},
			"directory-listing":  {"INFODISC", "CWE-548"},
			"version-disclosure": {"INFODISC", "CWE-497"},
			"debug-page":         {"INFODISC", "CWE-489"},
			"cors-credentials":   {"CONFIG", "CWE-942"},
		},
		fromKey: targetAs("url"),
	},
	{
		// Key by hostname/address pair so possible and confirmed origins share a row.
		// Console text includes the provider and marks possible origins.
		name:  OriginExposure,
		class: Class{"CONFIG", "CWE-693"},
		key: func(f Finding) string {
			host, addr := splitOriginTarget(f.Target)
			return host + "|" + addr
		},
		parse: func(rest string) (string, string) {
			host, addr, _ := strings.Cut(rest, "|")
			return "", originTarget(host, addr)
		},
		found: func(f Finding) string {
			provider, _ := f.Attrs["provider"].(string)
			text := "origin exposure " + f.Target + " (behind " + provider + ")"
			if f.Type != "confirmed" {
				text = "possible " + text
			}
			return text
		},
		fromKey: func(_, _, target string) map[string]string {
			host, addr := splitOriginTarget(target)
			return map[string]string{"hostname": host, "address": addr}
		},
	},
	{
		// Key by target and product so several products on one service remain distinct
		// findings, and one that moves from eol-approaching to eol stays the same finding.
		// Console text includes the product and captured version.
		name:  EOLSoftware,
		class: Class{"EOL", "CWE-1104"},
		key: func(f Finding) string {
			product, _ := f.Attrs["product"].(string)
			return f.Target + "|" + product
		},
		parse: func(rest string) (string, string) {
			typ, rest := eolKeyType(rest)
			target, _, _ := strings.CutLast(rest, "|")
			return typ, target
		},
		found: func(f Finding) string {
			product, _ := f.Attrs["product"].(string)
			version, _ := f.Attrs["version"].(string)
			what := product + " " + version + " on " + f.Target
			if f.Type == "eol-approaching" {
				return "end of support approaching for " + what
			}
			return "end-of-life " + what
		},
		fromKey: func(key, _, _ string) map[string]string {
			_, product, _ := strings.CutLast(key, "|")
			return map[string]string{"product": product}
		},
	},
	{
		// Key by address so DROP, ASN-DROP and abuse-list matches share one finding as
		// severity changes. Console text uses the strongest matching entry and adds its
		// organisation or SBL details when available.
		name:  AbusiveNetwork,
		class: Class{"REPUTATION", ""},
		key:   func(f Finding) string { return f.Target },
		parse: func(rest string) (string, string) { return "", rest },
		found: func(f Finding) string {
			entry, _ := f.Attrs["entry"].(string)
			org, _ := f.Attrs["org"].(string)
			what := "abusive network " + entry
			switch f.Type {
			case "drop-network":
				what = "Spamhaus DROP network " + entry
			case "drop-asn":
				what = "Spamhaus ASN-DROP " + entry
			case "asn":
				what = "abusive " + entry
			}
			if org == "" { // a list may leave an entry's organisation blank
				return "address " + f.Target + " in " + what
			}
			return "address " + f.Target + " in " + what + " (" + org + ")"
		},
		fromKey: targetAs("ip"),
	},
	{
		// One per hostname and type. Console text says what the type found.
		name:  Exposure,
		class: Class{"CONFIG", "CWE-668"},
		types: map[string]Class{"firebase-readable": {"INFODISC", "CWE-306"}},
		found: func(f Finding) string {
			switch f.Type {
			case "non-production":
				return "non-production host " + f.Target + " answers from the internet"
			case "firebase-readable":
				return "Firebase database that anyone can read, referenced by " + f.Target
			}
			service, _ := f.Attrs["service"].(string)
			return "public " + service + " database " + f.Target
		},
		fromKey: targetAs("hostname"),
	},
	{
		// Key by zone so a zone whose page comes to match a named host's moves from live-app to
		// default-vhost in one row. Console text names the matching hosts.
		name:  Wildcard,
		class: Class{"CONFIG", ""},
		key:   func(f Finding) string { return f.Target },
		parse: func(rest string) (string, string) { return "", rest },
		found: func(f Finding) string {
			if f.Type == "default-vhost" {
				return "wildcard DNS under " + f.Target + " serves the page of " + strings.Join(attrStrings(f.Attrs["same_page_as"]), ", ")
			}
			return "wildcard DNS under " + f.Target + " serves a live site"
		},
		fromKey: targetAs("zone"),
	},
	{
		// One per page, keyed by the host it likely belongs to. Console text counts the hosts.
		name:  SamePage,
		class: Class{"CONFIG", ""},
		found: func(f Finding) string {
			return fmt.Sprintf("%d unrelated hostnames serve the page of %s", len(attrStrings(f.Attrs["hostnames"])), f.Target)
		},
		fromKey: targetAs("hostname"),
	},
	{
		// One per wildcard name. Console text counts the server products that present it.
		name:  SharedCertificate,
		class: Class{"CRYPTO", ""},
		found: func(f Finding) string {
			return fmt.Sprintf("wildcard certificate %s presented by %d server products", f.Target, len(attrStrings(f.Attrs["servers"])))
		},
		fromKey: targetAs("wildcard"),
	},
	{
		// One per public file. Console text names the kinds of secret and the file.
		name:  CodeSecret,
		class: Class{"SECRET", "CWE-798"},
		found: func(f Finding) string {
			return "possible " + strings.Join(attrStrings(f.Attrs["secret_types"]), ", ") + " in public code " + f.Target
		},
		fromKey: targetAs("url"),
	},
	{
		// One per address or hostname, whatever its indicators. Console text counts them.
		name:  ThreatFox,
		class: Class{"IOC", ""},
		found: func(f Finding) string {
			n := 0
			if l, ok := f.Attrs["ioc"].([]string); ok {
				n = len(l)
			} else if l, ok := f.Attrs["ioc"].([]any); ok {
				n = len(l)
			}
			_, noun := threatFoxAsset(f.Target)
			return noun + " " + f.Target + " listed by ThreatFox (" + layout.Count(n, "IOC", "IOCs") + ")"
		},
		fromKey: func(_, _, target string) map[string]string {
			typ, _ := threatFoxAsset(target)
			return map[string]string{"asset": target, "asset_type": typ}
		},
	},
}

// eolKeyType splits the type from the rest of an eol-software key written before the key left
// it out ("<type>|<target>|<product>"), so the non-current findings of an older engagement
// still read. A current key has no type, and no target is a bare type.
func eolKeyType(rest string) (typ, after string) {
	if t, after, ok := strings.Cut(rest, "|"); ok && (t == "eol" || t == "eol-approaching") {
		return t, after
	}
	return "", rest
}

// categoryOf is the category of a name, with only defaults for one not in categories: CONFIG
// with no CWE for its class.
func categoryOf(name string) category {
	for _, c := range categories {
		if c.name == name {
			return c
		}
	}
	return category{name: name, class: Class{VulnType: "CONFIG"}}
}

// Key delegates to the category's key format, defaulting to "<category>|<type>|<target>".
// ParseKey recovers type and target; category-specific extra data is handled separately.
func (f Finding) Key() string {
	if c := categoryOf(f.Category); c.key != nil {
		return f.Category + "|" + c.key(f)
	}
	return f.Category + "|" + f.Type + "|" + f.Target
}

// ParseKey reads the category, type and target from a finding's record key. A
// takeover, origin-exposure, eol-software or abusive-network key carries no type.
func ParseKey(key string) (category, typ, target string) {
	category, rest, _ := strings.Cut(key, "|")
	if c := categoryOf(category); c.parse != nil {
		typ, target = c.parse(rest)
		return category, typ, target
	}
	typ, target, _ = strings.Cut(rest, "|")
	return category, typ, target
}

// FromRecord decodes finding attributes, recovering category, type and target from the key when
// a non-current record has lost its observations.
func FromRecord(r store.Record) Finding {
	category, typ, target := ParseKey(r.Key)
	return Finding{
		Category: cmp.Or(r.Str("category"), category),
		Type:     cmp.Or(r.Str("type"), typ),
		Target:   cmp.Or(r.Str("target"), target),
		Severity: r.Str("severity"),
		Detail:   r.Str("detail"),
		Attrs:    r.Attrs,
	}
}

// FoundText returns category-specific console text for a new finding, or "" for the default
// format.
func (f Finding) FoundText() string {
	if c := categoryOf(f.Category); c.found != nil {
		return c.found(f)
	}
	return ""
}

// The finding kind's found line is this package's: kinds cannot import it.
func init() { kinds.SetFindingFound(found) }

// found builds the event fields for a finding: category label, target, severity and optional
// custom text.
func found(r store.Record) map[string]any {
	f := FromRecord(r)
	k, _ := kinds.Get(kinds.Finding.Name())
	out := map[string]any{"category": k.Singular + " " + f.Category, "value": f.Target}
	if f.Severity != "" {
		out["severity"] = f.Severity
	}
	if text := f.FoundText(); text != "" {
		out["text"] = text
	}
	return out
}

// Headline lists the current high and medium findings among recs, high first,
// then by target: the findings the run summary shows.
func Headline(recs []store.Record) []Finding {
	var out []Finding
	for _, r := range recs {
		if f := FromRecord(r); r.Current && (f.Severity == High || f.Severity == Medium) {
			out = append(out, f)
		}
	}
	slices.SortStableFunc(out, func(a, b Finding) int {
		return cmp.Or(rank[b.Severity]-rank[a.Severity], strings.Compare(a.Target, b.Target))
	})
	return out
}

// UnconfirmedRisky counts the current risky-port findings among recs that only a
// third party reports.
func UnconfirmedRisky(recs []store.Record) int {
	n := 0
	for _, r := range recs {
		if cat, _, _ := ParseKey(r.Key); r.Current && cat == Ports && r.Str("confirmed") == "no" {
			n++
		}
	}
	return n
}

// Listing provides all finding-file records, including non-current ones.
type Listing struct {
	Records map[string][]store.Record
}

// File is a CSV file of findings. The output package writes it like its own
// files, adding the current, first_seen and last_seen columns.
type File struct {
	Name    string
	Columns []string
	Rows    func(Listing) []FileRow
}

// FileRow is one row of a File: its cells, one per column, and the record it lists,
// which dates it.
type FileRow struct {
	Record store.Record
	Cells  []string
}

// targetAs is a fromKey that puts the target in column col.
func targetAs(col string) func(key, typ, target string) map[string]string {
	return func(_, _, target string) map[string]string { return map[string]string{col: target} }
}

// Files are the risk file of each category the output schema describes one for, with the
// schema's columns. The output package lists storage-unattributed.csv from the storage records.
func Files() []File {
	var files []File
	for _, c := range categories {
		if f, ok := schema.Lookup(schema.RiskFile(c.name)); ok {
			files = append(files, riskFile(c.name, f, c.fromKey))
		}
	}
	return files
}

// riskFile includes current and historical findings. Derivation already applied scope and
// visibility, so the file does not filter them again.
func riskFile(category string, f schema.File, fromKey func(key, typ, target string) map[string]string) File {
	columns := f.Names()
	return File{Name: f.Name, Columns: columns, Rows: func(l Listing) []FileRow {
		var rows []FileRow
		for _, r := range l.Records[kinds.Finding.Name()] {
			cat, typ, target := ParseKey(r.Key)
			if cat != category {
				continue
			}
			var fallback map[string]string // read only for a finding no longer derived
			if !r.Current {
				fallback = map[string]string{"type": typ, "target": target}
				if fromKey != nil {
					maps.Copy(fallback, fromKey(r.Key, typ, target))
				}
			}
			cells := make([]string, len(columns))
			for i, c := range columns {
				if cells[i] = cell(r, c); cells[i] == "" && !r.Current {
					cells[i] = fallback[c]
				}
			}
			rows = append(rows, FileRow{Record: r, Cells: cells})
		}
		return rows
	}}
}

// cell renders an attribute for a CSV cell. Numbers come back from the store
// as float64; a list is joined with ";".
func cell(r store.Record, k string) string {
	switch v := r.Attrs[k].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	case []any:
		var parts []string
		for _, x := range v {
			if s, ok := x.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ";")
	}
	return ""
}

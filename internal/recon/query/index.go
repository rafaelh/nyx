package query

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The files the asset view and the findings list leave out of the index of what names an asset:
// the change log, and the storage file, which the findings list reads from stored finding records.
var notIndexed = []string{"changes.csv", "storage-unattributed.csv"}

// section is the named CSV file as nyx view reads it: the model's table of the file, with each
// formula quote undone as the viewer's reader undoes it, prepared by results.NewCSV. It is built
// once. A file the model does not hold, or that is not a CSV, gives a section with no header.
func (m *Model) section(file string) results.Section {
	if s, ok := m.sections[file]; ok {
		return s
	}
	header, rows := m.Table(file)
	for _, r := range rows {
		for i, c := range r {
			r[i] = schema.UnquoteFormula(c)
		}
	}
	s := results.NewCSV(file, header, rows...)
	if m.sections == nil {
		m.sections = map[string]results.Section{}
	}
	m.sections[file] = s
	return s
}

// riskSections are the sections of every findings category's file, in the order the model holds
// them.
func (m *Model) riskSections() []results.Section {
	var out []results.Section
	for _, f := range m.files {
		if f.Format == output.CSV && schema.IsRiskFile(f.Name) {
			out = append(out, m.section(f.Name))
		}
	}
	return out
}

// named is a hostname, address or URL a row names.
type named struct {
	Type  string // TypeHostname, TypeAddress or TypeURL
	Value string // the hostname lower-case, the address canonical, the URL as written
}

// namedBy are the hostnames, addresses and URLs row of sec names through its typed columns: a
// Host, Address, ByColumn or ByContent column holds hostnames and addresses (each item of a list),
// and a URL column holds URLs. An address column holds only addresses, not netblocks or AS
// numbers. Each is named once, in the order of the columns. A TXT record's value names nothing.
func namedBy(sec results.Section, row []results.Cell) []named {
	var out []named
	add := func(n named) {
		if n.Value != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	for i, h := range sec.Header {
		v := results.CellAt(row, i).Text
		if v == "" || schema.IsRunColumn(h.Text) {
			continue
		}
		col := schema.ColumnOf(sec.File, h.Text)
		sep := results.ListSeparator(sec.File, h.Text)
		switch col.Type {
		case schema.URL:
			for _, item := range results.Items(v, sep) {
				add(namedURL(item))
			}
		case schema.Host, schema.Address, schema.ByColumn, schema.ByContent:
			for _, item := range results.Items(v, sep) {
				if col.Type == schema.ByColumn {
					var ok bool
					if item, ok = byColumnValue(strings.ToUpper(sec.Value(row, col.By)), item); !ok {
						continue
					}
				}
				add(namedHostOrAddress(item, col.Type == schema.Address))
			}
		case schema.Text, schema.Date, schema.Number, schema.Severity, schema.Confidence, schema.YesNo, schema.Status, schema.Code:
		}
	}
	return out
}

// byColumnValue is the host or address a ByColumn value names, given the row's type: an MX record
// names its host, an SRV record its target, a TXT record nothing, and any other record its value.
func byColumnValue(typ, value string) (string, bool) {
	typ = strings.TrimSuffix(typ, "-HISTORICAL")
	switch typ {
	case "TXT":
		return "", false
	case "MX":
		return dnsname.MX(value)
	case "SRV":
		_, target, ok := dnsname.SRV(value)
		return target, ok
	}
	return value, true
}

// namedHostOrAddress is item as the address or hostname it is, or nothing; with addressOnly, only
// an address is.
func namedHostOrAddress(item string, addressOnly bool) named {
	item = strings.TrimSpace(item)
	if a, ok := input.IPLiteral(item); ok {
		return named{TypeAddress, a.String()}
	}
	if h := dnsname.Normalise(item); !addressOnly && dnsname.IsHostname(h) {
		return named{TypeHostname, h}
	}
	return named{}
}

// namedURL is item as the URL it is, an ip:port target as its address, or nothing.
func namedURL(item string) named {
	item = strings.TrimSpace(item)
	switch {
	case schemePrefix.MatchString(item):
		return named{TypeURL, item}
	default:
		if ap, ok := ipaddr.ParsePort(item); ok {
			return named{TypeAddress, ap.Addr().String()}
		}
	}
	return named{}
}

// hostOf is the hostname or address a named URL is served from.
func hostOf(n named) named {
	if n.Type != TypeURL {
		return n
	}
	return namedHostOrAddress(weburl.HostOfURL(n.Value), false)
}

// namesAsset reports whether a row that names ns names the asset it: a hostname or address is
// named by its own value or by a URL it serves; a URL only by itself.
func namesAsset(ns []named, it Item) bool {
	for _, n := range ns {
		switch it.Type {
		case TypeURL:
			if n.Type == TypeURL && sameURL(n.Value, it) {
				return true
			}
		case TypeAddress:
			if h := hostOf(n); h.Type == TypeAddress && h.Value == it.Addr.String() {
				return true
			}
		default:
			if h := hostOf(n); h.Type == TypeHostname && h.Value == it.Host {
				return true
			}
		}
	}
	return false
}

// sameURL reports whether the URL a row names is the item's, as given or in canonical form.
func sameURL(u string, it Item) bool {
	if u == it.Raw || u == it.URL {
		return true
	}
	norm, ok := weburl.NormaliseURL(u)
	return ok && norm == it.URL
}

// portOf is the port in a row's port column, or in an ip:port target, and whether it has one.
func portOf(sec results.Section, row []results.Cell) (int, bool) {
	if v := sec.Value(row, "port"); v != "" {
		p, err := strconv.Atoi(v)
		return p, err == nil
	}
	for i, h := range sec.Header {
		if schema.ColumnOf(sec.File, h.Text).Type != schema.URL {
			continue
		}
		if ap, err := netip.ParseAddrPort(strings.TrimSpace(results.CellAt(row, i).Text)); err == nil {
			return int(ap.Port()), true
		}
	}
	return 0, false
}

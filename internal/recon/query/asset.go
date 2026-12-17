package query

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"slices"

	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// Label is the class and contact verdict of one hostname, address or URL a view names. They are
// the scope check's own answer for it, so a view and nyx recon scope never disagree.
type Label struct {
	Type     string  `json:"type"`
	Recorded bool    `json:"recorded"`
	Class    string  `json:"class"`
	Reason   string  `json:"reason"`
	Verdict  Verdict `json:"verdict"`
	// DNSHistoryOnly and NeverContacted are given for an address only. An address is known only
	// from DNS history when every procedure that observed it is a Historical one, and is never
	// contacted when, besides, the engagement holds no port check, open port or HTTP response
	// record for it.
	DNSHistoryOnly *bool `json:"dns_history_only,omitempty"`
	NeverContacted *bool `json:"never_contacted,omitempty"`
}

// Label answers for a hostname, address or URL as the scope check does. It reports false for any
// other item.
func (m *Model) Label(it Item) (Label, bool) {
	switch it.Type {
	case TypeHostname, TypeAddress, TypeURL:
	default:
		return Label{}, false
	}
	e, ok := m.Check(it).(*ContactEntry)
	if !ok {
		return Label{}, false
	}
	l := Label{Type: e.Type, Recorded: e.Recorded, Class: e.Class, Reason: e.Reason, Verdict: e.Verdict}
	if it.Type == TypeAddress {
		history := m.Contact.HistoryOnly != nil && m.Contact.HistoryOnly(it.Addr)
		never := history && !m.wasContacted(it.Addr)
		l.DNSHistoryOnly, l.NeverContacted = &history, &never
	}
	return l, true
}

// wasContacted reports whether the engagement holds a record of contact with the address: a port
// check, an open port or an HTTP port detected on it, or an HTTP response from it as an IP
// literal. A record counts whether or not it is current, as the contact happened. A URL counts
// only once fetched: an archived URL, or one a page or script only linked to, was never
// requested. A name's response says nothing of which of its addresses answered, so it counts for
// none.
func (m *Model) wasContacted(a netip.Addr) bool {
	if m.contacted == nil {
		m.contacted = map[netip.Addr]bool{}
		port := func(r store.Record) {
			if ap, ok := kinds.ParsePortKey(r.Key); ok {
				m.contacted[ap.Addr()] = true
			}
		}
		host := func(h string) {
			if a, ok := input.IPLiteral(h); ok {
				m.contacted[a] = true
			}
		}
		for _, r := range m.Snapshot.Records[kinds.PortCheck.Name()] {
			port(r)
		}
		for _, r := range m.Snapshot.Records[kinds.OpenPort.Name()] {
			port(r)
		}
		for _, r := range m.Snapshot.Records[kinds.WebService.Name()] {
			host(kinds.WebService.Attrs(r).Host)
		}
		for _, r := range m.Snapshot.Records[kinds.URL.Name()] {
			if a := kinds.URL.Attrs(r); a.Status != 0 {
				host(a.Host)
			}
		}
		for _, r := range m.Snapshot.Records[kinds.HTTPPort.Name()] {
			port(r) // keyed by the address the probe connected to, even for a name
			host(kinds.HTTPPort.Attrs(r).Host)
		}
	}
	return m.contacted[a]
}

// Field is one column of a row as an asset entry shows it.
type Field struct{ Name, Value string }

// Fields are the non-empty columns of a row, in the order of its file's columns. It encodes as a
// JSON object that keeps that order.
type Fields []Field

// MarshalJSON writes the fields as an object, in order.
func (f Fields) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, x := range f {
		if i > 0 {
			b.WriteByte(',')
		}
		for j, s := range []string{x.Name, x.Value} {
			if j == 1 {
				b.WriteByte(':')
			}
			enc, err := json.Marshal(s)
			if err != nil {
				return nil, err
			}
			b.Write(enc)
		}
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// AssetEntry is one current row of an output file that names the asset, with the other
// hostnames, addresses and URLs it names.
type AssetEntry struct {
	// File is the output file the row is in.
	File string `json:"file"`
	// Row holds the row's non-empty columns, other than current, first_seen and last_seen.
	Row Fields `json:"row"`
	// Assets are the hostnames, addresses and URLs the row names, other than the asset.
	Assets []string `json:"assets"`
	// Notes are the notes on the entry's own values: never nil, and empty for a provider.
	Notes []Note `json:"notes"`
	// Responses are, for a row of web-services.csv, the security headers of each response the
	// probe read, first to last. A service probed before nyx kept them, or answered by a bot
	// challenge, has none.
	Responses []kinds.ResponseHeaders `json:"responses,omitempty"`
}

// AssetView is what the engagement records about one hostname, address or URL, and the assets
// one link away, in B4's six kinds. Every entry is a current row of an output file; a record that
// appears in no output file is not shown.
type AssetView struct {
	Item string `json:"item"`
	Type string `json:"type"`
	// Recorded is false when the engagement holds no record of the item and no row names it.
	Recorded     bool         `json:"recorded"`
	Resolutions  []AssetEntry `json:"resolutions"`
	OpenPorts    []AssetEntry `json:"open_ports"`
	WebServices  []AssetEntry `json:"web_services"`
	Technologies []AssetEntry `json:"technologies"`
	Providers    []AssetEntry `json:"providers"`
	Findings     []Finding    `json:"findings"`
	// Notes are the notes on the asset's own value.
	Notes []Note `json:"notes"`
	// Assets labels the item and every hostname, address and URL the view names.
	Assets map[string]Label `json:"assets"`
}

// Entries counts the entries and findings of the view.
func (v *AssetView) Entries() int {
	return len(v.Resolutions) + len(v.OpenPorts) + len(v.WebServices) + len(v.Technologies) + len(v.Providers) + len(v.Findings)
}

// assetKind says which files an entry of a kind is drawn from, and which of their rows count.
type assetKind struct {
	files []string
	// keep reports whether a row of file that names the asset, and these other assets, belongs
	// to the kind.
	keep func(file string, sec results.Section, row []results.Cell, others []string) bool
	// own are the values of an entry of the kind whose notes it shows: not the asset's, and not
	// those a value implies. A nil own has none.
	own func(sec results.Section, row []results.Cell, others []string) []notes.Value
}

// The files each kind is drawn from. A row of ips.csv shows a resolution when it names an asset
// besides the one asked about, and a provider when it holds one.
var (
	resolutionKind = assetKind{[]string{"resolutions.csv", "ips.csv"}, func(file string, _ results.Section, _ []results.Cell, others []string) bool {
		return file != "ips.csv" || len(others) > 0
	}, resolutionValues}
	openPortKind   = assetKind{[]string{"open-ports.csv"}, nil, portValue}
	webServiceKind = assetKind{[]string{webServicesFile, "urls.csv"}, nil, urlValue}
	technologyKind = assetKind{[]string{"technologies.csv"}, nil, technologyValue}
	providerKind   = assetKind{[]string{"ips.csv", "provider-hosts.csv"}, func(file string, sec results.Section, row []results.Cell, _ []string) bool {
		return file != "ips.csv" || sec.Value(row, "provider") != "" || sec.Value(row, "service") != ""
	}, nil}
)

// Asset builds the view of a hostname, address or URL. It reads the model's rows as nyx view
// does, and finds the asset through the current rows whose typed columns name it.
func (m *Model) Asset(it Item) *AssetView {
	v := &AssetView{Item: it.Raw, Type: it.Type, Resolutions: []AssetEntry{}, OpenPorts: []AssetEntry{}, WebServices: []AssetEntry{},
		Technologies: []AssetEntry{}, Providers: []AssetEntry{}, Findings: []Finding{}, Notes: []Note{}}
	if own, ok := itemValue(it); ok {
		v.Notes = m.notesOn(own)
	}
	l := newLabeller(m)
	l.add(it)
	for _, k := range []struct {
		kind *assetKind
		into *[]AssetEntry
	}{
		{&resolutionKind, &v.Resolutions}, {&openPortKind, &v.OpenPorts}, {&webServiceKind, &v.WebServices},
		{&technologyKind, &v.Technologies}, {&providerKind, &v.Providers},
	} {
		*k.into = m.entries(it, k.kind, l)
	}
	for _, f := range m.findingsOf(it) {
		v.Findings = append(v.Findings, f.Finding)
		l.addFinding(f.Finding)
	}
	sortFindings(v.Findings)
	v.Recorded = l.labels[it.Raw].Recorded || v.Entries() > 0 // the item's label is its scope check
	v.Assets = l.labels
	return v
}

// entries are the current rows of the kind's files that name the asset.
func (m *Model) entries(it Item, k *assetKind, l *labeller) []AssetEntry {
	out := []AssetEntry{}
	for _, file := range k.files {
		sec := m.section(file)
		for _, row := range sec.Rows {
			if results.IsOld(sec, row) {
				continue
			}
			ns := namedBy(sec, row)
			if !namesAsset(ns, it) {
				continue
			}
			var others []string
			for _, n := range ns {
				if !isAsset(n, it) && !slices.Contains(others, n.Value) {
					others = append(others, n.Value)
				}
			}
			if k.keep != nil && !k.keep(file, sec, row, others) {
				continue
			}
			for _, o := range others {
				l.addNamed(o)
			}
			entryNotes := []Note{}
			if k.own != nil {
				entryNotes = m.notesOn(k.own(sec, row, others)...)
			}
			e := AssetEntry{File: file, Row: fieldsOf(sec, row), Assets: nonNil(others), Notes: entryNotes}
			if file == webServicesFile {
				e.Responses = m.responsesOf(sec.Value(row, "url"))
			}
			out = append(out, e)
		}
	}
	return out
}

const webServicesFile = "web-services.csv"

// responsesOf are the security headers the current posture record of the web service keyed url
// kept, as web-services.csv reads its posture columns from that record.
func (m *Model) responsesOf(url string) []kinds.ResponseHeaders {
	if m.responses == nil {
		m.responses = map[string][]kinds.ResponseHeaders{}
		for _, r := range m.Snapshot.Records[kinds.WebPosture.Name()] {
			if r.Current {
				m.responses[r.Key] = kinds.WebPosture.Attrs(r).Responses
			}
		}
	}
	return m.responses[url]
}

// isAsset reports whether n is the asset itself.
func isAsset(n named, it Item) bool {
	switch it.Type {
	case TypeURL:
		return n.Type == TypeURL && sameURL(n.Value, it)
	case TypeAddress:
		return n.Type == TypeAddress && n.Value == it.Addr.String()
	}
	return n.Type == TypeHostname && n.Value == it.Host
}

// fieldsOf are the non-empty columns of a row, without the columns every CSV ends with.
func fieldsOf(sec results.Section, row []results.Cell) Fields {
	out := Fields{}
	for i, h := range sec.Header {
		if v := results.CellAt(row, i).Text; v != "" && !schema.IsRunColumn(h.Text) {
			out = append(out, Field{h.Text, v})
		}
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// labeller collects the labels of each hostname, address and URL a view names, once.
type labeller struct {
	m      *Model
	labels map[string]Label
}

func newLabeller(m *Model) *labeller { return &labeller{m: m, labels: map[string]Label{}} }

// add labels the item, if it is a hostname, address or URL.
func (l *labeller) add(it Item) {
	if _, ok := l.labels[it.Raw]; ok {
		return
	}
	if label, ok := l.m.labelOfItem(it); ok {
		l.labels[it.Raw] = label
	}
}

// addNamed labels a value a row named.
func (l *labeller) addNamed(value string) {
	if _, ok := l.labels[value]; ok {
		return
	}
	if label, ok := l.m.labelOf(value); ok {
		l.labels[value] = label
	}
}

// addFinding labels what a finding names.
func (l *labeller) addFinding(f Finding) {
	for _, h := range f.Hostnames {
		l.addNamed(h)
	}
	for _, v := range []*string{f.Address, f.URL} {
		if v != nil {
			l.addNamed(*v)
		}
	}
}

// labelOf is the label of a value a row named, as text; it reports false for a value that does
// not parse as a hostname, address or URL. Each value is labelled once.
func (m *Model) labelOf(value string) (Label, bool) {
	it, err := ParseItem(value)
	if err != nil {
		return Label{}, false
	}
	return m.labelOfItem(it)
}

// labelOfItem is Label, kept for the next call that asks for the same item as given.
func (m *Model) labelOfItem(it Item) (Label, bool) {
	if l, ok := m.labelCache[it.Raw]; ok {
		return l, true
	}
	l, ok := m.Label(it)
	if ok {
		if m.labelCache == nil {
			m.labelCache = map[string]Label{}
		}
		m.labelCache[it.Raw] = l
	}
	return l, ok
}

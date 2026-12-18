// Package output renders TXT/CSV files through temporary files in .nyx/tmp, then renames them
// into place so readers never see partial output.
package output

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/rafaelh/nyx/internal/atomicfile"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/scope"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// Format is TXT (plain list, current records only) or CSV (all records).
type Format int

const (
	TXT Format = iota
	CSV
)

// Row is one output row. Cells are the key and attribute columns.
type Row struct {
	Cells               []string
	Current             bool
	FirstSeen, LastSeen string
}

// Snapshot is the store contents a render works from.
type Snapshot struct {
	Today   string
	Inputs  []store.Input
	Records map[string][]store.Record // by kind, including not-current records
	Scope   *scope.Scope
	Inv     *inventory.Inventory
	// ASNNetblocks maps an in-scope netblock to the "AS<n>" input it came from.
	ASNNetblocks map[string]string
	// Vis keeps file filtering consistent with caller counts and caches host decisions.
	// Render creates one from Scope and Inv when nil.
	Vis *kinds.Visibility
	// StorageMaxNames is the storage.max_names setting: how many bucket names each input
	// guesses, which storage-unattributed.csv credits to the inputs.
	StorageMaxNames int
	// Changes compares current output with the run's starting baseline.
	Changes []Change
}

// File defines output columns; CSV adds current, first_seen and last_seen automatically.
type File struct {
	Name    string
	Format  Format
	Columns []string
	Rows    func(Snapshot) []Row
	// Order overrides the default cell-based row sort.
	Order func(a, b Row) int
}

// Writer remembers rendered contents and rewrites only changed files across passes. The cache
// is in memory, so a new process writes every file on its first render.
type Writer struct {
	dir   string
	fsync bool
	wrote map[string][sha256.Size]byte // file name -> hash of the contents last written
}

// NewWriter returns a Writer for the engagement directory dir. Its Render atomically replaces
// files through .nyx/tmp; fsync saves data before rename to avoid empty output after power loss.
// Tests disable it because macOS flushes the drive cache for each file.
func NewWriter(dir string, fsync bool) *Writer {
	return &Writer{dir: dir, fsync: fsync, wrote: map[string][sha256.Size]byte{}}
}

// Render writes every file whose contents changed (see Writer).
func (w *Writer) Render(files []File, snap Snapshot) error {
	snap.Vis = snap.vis()
	tmp := filepath.Join(w.dir, ".nyx", "tmp")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return err
	}
	for _, f := range files {
		if err := w.renderFile(tmp, f, snap); err != nil {
			return fmt.Errorf("render %s: %w", f.Name, err)
		}
	}
	return nil
}

// Sweep removes temporary files left by interrupted rendering.
func Sweep(dir string) error {
	tmp := filepath.Join(dir, ".nyx", "tmp")
	entries, err := os.ReadDir(tmp)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(tmp, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// renderFile removes files with no data rows, including TXT files without current records. File
// presence therefore means there is something to read.
func (w *Writer) renderFile(tmp string, f File, snap Snapshot) error {
	rows := f.Rows(snap)
	if f.Format == TXT {
		rows = listedRows(rows)
	}
	if len(rows) == 0 {
		delete(w.wrote, f.Name)
		if err := os.Remove(filepath.Join(w.dir, f.Name)); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	order := f.Order
	if order == nil {
		order = func(a, b Row) int { return slices.Compare(a.Cells, b.Cells) }
	}
	slices.SortStableFunc(rows, order)
	var buf bytes.Buffer
	switch f.Format {
	case TXT:
		for _, r := range rows {
			buf.WriteString(sanitize.Text(r.Cells[0]))
			buf.WriteByte('\n')
		}
	case CSV:
		if err := writeCSV(&buf, f.Name, f.Columns, rows); err != nil {
			return err
		}
	}
	return w.put(tmp, f.Name, buf.Bytes())
}

// Stamp writes the run file (schema.RunFile): the run's id in the change log, its start and when
// it wrote the files. Call it after Render, so it never names a run whose files are not in place.
func (w *Writer) Stamp(run int64, started, written string) error {
	tmp := filepath.Join(w.dir, ".nyx", "tmp")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return err
	}
	data := fmt.Sprintf("run: %d\nstarted: %s\nwritten: %s\n", run, started, written)
	if err := w.put(tmp, schema.RunFile, []byte(data)); err != nil {
		return fmt.Errorf("write %s: %w", schema.RunFile, err)
	}
	return nil
}

// put atomically replaces the file called name with data through tmp, unless it already holds
// what this Writer last wrote there.
func (w *Writer) put(tmp, name string, data []byte) error {
	sum := sha256.Sum256(data)
	if last, ok := w.wrote[name]; ok && last == sum {
		// Reuse cached contents only while the destination still exists.
		if _, err := os.Lstat(filepath.Join(w.dir, name)); err == nil {
			return nil
		}
	}
	delete(w.wrote, name) // Discard the proposed hash after a failed write because disk content may differ.
	if err := atomicfile.Write(filepath.Join(w.dir, name), data, atomicfile.Options{
		Perm: 0o666, TempDir: tmp, Pattern: name + ".*", NoFsync: !w.fsync, FaultMidWrite: "render-mid-file",
	}); err != nil {
		return err
	}
	w.wrote[name] = sum
	return nil
}

// listedRows selects current nonempty TXT values.
func listedRows(rows []Row) []Row {
	var listed []Row
	for _, r := range rows {
		if r.Current && len(r.Cells) > 0 && r.Cells[0] != "" {
			listed = append(listed, r)
		}
	}
	return listed
}

// writeCSV adds record metadata columns and spreadsheet-safe cells to each data row of the file
// called name. A Code column keeps its line breaks; every other cell is one line.
func writeCSV(buf *bytes.Buffer, name string, columns []string, rows []Row) error {
	w := csv.NewWriter(buf)
	if err := w.Write(slices.Concat(columns, schema.RunColumns)); err != nil {
		return err
	}
	code := make([]bool, len(columns))
	for i, c := range columns {
		code[i] = schema.ColumnOf(name, c).Type == schema.Code
	}
	for _, r := range rows {
		rec := make([]string, 0, len(r.Cells)+3)
		for i, c := range r.Cells {
			if i < len(code) && code[i] {
				rec = append(rec, schema.QuoteFormula(sanitize.Lines(c)))
				continue
			}
			rec = append(rec, csvSafe(c))
		}
		rec = append(rec, fmt.Sprint(r.Current), r.FirstSeen, r.LastSeen)
		if err := w.Write(rec); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

// csvSafe cleans text before neutralising spreadsheet formulas so control prefixes cannot
// conceal formulas.
func csvSafe(s string) string { return schema.QuoteFormula(sanitize.Text(s)) }

// Default is every file the schema describes, in its order, each with the rows nyx writes in it.
// It panics when the schema and the rows disagree, which any test of a run shows.
func Default() []File {
	rows := map[string]func(Snapshot) []Row{
		"scope.csv":                scopeRows,
		"candidates.csv":           candidateRows,
		"excluded.csv":             excludedRows,
		"subdomains.txt":           inScopeHostRows(false),
		"resolutions.csv":          resolutionRows,
		"unresolved.txt":           unresolvedRows,
		"wildcard-excluded.txt":    inScopeHostRows(true),
		"ips.csv":                  ipRows,
		"provider-hosts.csv":       providerHostRows,
		"web-services.csv":         webServiceRows,
		"urls.csv":                 urlRows,
		"unfetched-urls.csv":       unfetchedURLRows,
		"technologies.csv":         technologyRows,
		"open-ports.csv":           openPortRows,
		"email-posture.csv":        emailPostureRows,
		"third-parties.csv":        thirdPartyRows,
		"code-mentions.csv":        codeMentionRows(codeMentionsFile),
		"storage-unattributed.csv": storageUnattributedRows,
		"changes.csv":              changeRows,
	}
	for _, f := range findings.Files() {
		rows[f.Name] = findingsRows(f)
	}
	order := map[string]func(a, b Row) int{"candidates.csv": candidateOrder, "changes.csv": changeOrder}
	var files []File
	for _, sf := range schema.Files() {
		r, ok := rows[sf.Name]
		if !ok {
			panic("output: the schema's " + sf.Name + " has no rows")
		}
		delete(rows, sf.Name)
		format := CSV
		if sf.Format == schema.TXT {
			format = TXT
		}
		files = append(files, File{Name: sf.Name, Format: format, Columns: sf.Names(), Rows: r, Order: order[sf.Name]})
	}
	for name := range rows {
		panic("output: " + name + " is not in the schema")
	}
	return files
}

// The files whose rows join lists, which the schema declares.
var (
	webServicesFile   = schema.MustLookup("web-services.csv")
	urlsFile          = schema.MustLookup("urls.csv")
	unfetchedURLsFile = schema.MustLookup("unfetched-urls.csv")
	ipsFile           = schema.MustLookup("ips.csv")
	resolutionsFile   = schema.MustLookup("resolutions.csv")
	openPortsFile     = schema.MustLookup("open-ports.csv")
	technologiesFile  = schema.MustLookup("technologies.csv")
	emailPostureFile  = schema.MustLookup("email-posture.csv")
)

// webServiceCells are a web-services.csv row's cells. Nil posture leaves its cells blank for older
// engagements until httpprobe is redone. ids supplies identifier cells, in identifierCells' order.
func webServiceCells(key string, a kinds.WebServiceAttrs, p *kinds.WebPostureAttrs, ids [4]string) []string {
	v := map[string]string{
		"url": key, "host": a.Host, "environment": environment(a.Host), "port": nonZero(a.Port), "scheme": a.Scheme,
		"status": nonZero(a.Status), "title": a.Title, "challenge": a.Challenge, "server": a.Server, "technologies": a.Technologies,
		"redirect": a.Redirect, "final_url": a.FinalURL, "tls_subject": a.TLSSubject, "tls_sans": a.TLSSANs, "tls_issuer": a.TLSIssuer,
		"tls_expiry": a.TLSExpiry, "tls_version": a.TLSVersion, "tls_cipher": a.TLSCipher, "tls_trust": kinds.TLSTrust(a),
		"hsts": "", "cookie_missing_flags": "", "directory_listing": "", "version_disclosure": "",
		"analytics_ids": ids[0], "pixel_ids": ids[1], "favicon_hash": ids[2], "copyright": ids[3],
	}
	if p != nil {
		if p.HSTS != nil {
			v["hsts"] = yesNo(*p.HSTS)
		}
		v["cookie_missing_flags"], v["directory_listing"], v["version_disclosure"] = cookieMissingFlags(*p), yesNo(p.DirectoryListing), p.VersionDisclosure
	}
	return bindCells(webServicesFile, v)
}

// environment is web-services.csv's environment of a host: non-prod when a word of its name marks
// a non-production environment, prod for any other name, and blank for an address.
func environment(host string) string {
	if _, isIP := input.IPLiteral(host); isIP || host == "" {
		return ""
	}
	if dnsname.NonProduction(host) != "" {
		return "non-prod"
	}
	return "prod"
}

// identifierCells groups current identifiers by service, sorting and semicolon-joining each
// type. Gone identifiers have no attributes and leave blank cells.
func identifierCells(s Snapshot) map[string][4]string {
	cols := map[string]int{kinds.IdentifierAnalytics: 0, kinds.IdentifierPixel: 1, kinds.IdentifierFavicon: 2, kinds.IdentifierCopyright: 3}
	names := [4]string{"analytics_ids", "pixel_ids", "favicon_hash", "copyright"}
	values := map[string]*[4][]string{}
	vis := s.vis()
	for _, r := range s.of(kinds.WebIdentifier) {
		if !r.Current || !vis.Shown(kinds.WebIdentifier, r) {
			continue
		}
		a := kinds.WebIdentifier.Attrs(r)
		col, ok := cols[a.Type]
		if !ok {
			continue
		}
		if values[a.Service] == nil {
			values[a.Service] = &[4][]string{}
		}
		values[a.Service][col] = append(values[a.Service][col], a.Value)
	}
	out := make(map[string][4]string, len(values))
	for service, v := range values {
		var cells [4]string
		for i := range cells {
			slices.Sort(v[i])
			cells[i] = webServicesFile.Join(names[i], slices.Compact(v[i]))
		}
		out[service] = cells
	}
	return out
}

// nonZero writes n, or a blank cell for zero: a record no longer current has lost its numbers.
func nonZero(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// cookieMissingFlags sorts cookie names with their missing flags and joins them with semicolons.
func cookieMissingFlags(p kinds.WebPostureAttrs) string {
	lacks := map[string]string{}
	for n := range strings.SplitSeq(p.CookiesNoSecure, ";") {
		lacks[n] += "(secure)"
	}
	for n := range strings.SplitSeq(p.CookiesNoHTTPOnly, ";") {
		lacks[n] += "(httponly)"
	}
	delete(lacks, "")
	var out []string
	for _, n := range slices.Sorted(maps.Keys(lacks)) {
		out = append(out, n+lacks[n])
	}
	return webServicesFile.Join("cookie_missing_flags", out)
}

// vis reuses render visibility, constructing it only for direct Rows calls in tests.
func (s Snapshot) vis() *kinds.Visibility {
	if s.Vis != nil {
		return s.Vis
	}
	return kinds.NewVisibility(s.Scope, s.Inv)
}

func webServiceRows(s Snapshot) []Row {
	var rows []Row
	vis := s.vis()
	// Posture shares the service key and contributes only while current.
	posture := map[string]*kinds.WebPostureAttrs{}
	for _, r := range s.of(kinds.WebPosture) {
		if r.Current {
			a := kinds.WebPosture.Attrs(r)
			posture[r.Key] = &a
		}
	}
	ids := identifierCells(s)
	for _, r := range s.of(kinds.WebService) {
		if vis.Shown(kinds.WebService, r) {
			rows = append(rows, recordRow(r, webServiceCells(r.Key, kinds.WebService.Attrs(r), posture[r.Key], ids[r.Key])...))
		}
	}
	return rows
}

// urlRows are the URLs nyx fetched: those with a response status.
func urlRows(s Snapshot) []Row {
	var rows []Row
	vis := s.vis()
	for _, r := range s.of(kinds.URL) {
		if a := kinds.URL.Attrs(r); a.Status != 0 && vis.Shown(kinds.URL, r) {
			rows = append(rows, recordRow(r, r.Key, a.Host, strconv.Itoa(a.Status), a.Title, a.Challenge, urlsFile.Join("found_by", r.Producers), a.Technologies))
		}
	}
	return rows
}

// unfetchedURLRows are the URLs nyx has no response from: found in an archive, a script or a
// page's links but never fetched, or fetched without an answer. They have no status, title or
// technologies.
func unfetchedURLRows(s Snapshot) []Row {
	var rows []Row
	vis := s.vis()
	for _, r := range s.of(kinds.URL) {
		if a := kinds.URL.Attrs(r); a.Status == 0 && vis.Shown(kinds.URL, r) {
			rows = append(rows, recordRow(r, r.Key, a.Host, unfetchedURLsFile.Join("found_by", r.Producers)))
		}
	}
	return rows
}

func scopeRows(s Snapshot) []Row {
	var rows []Row
	for _, in := range s.Inputs {
		if in.Kind == "exclude" {
			continue
		}
		rows = append(rows, Row{Cells: []string{in.Kind, in.Value, "input"}, Current: true, FirstSeen: in.AddedAt, LastSeen: s.Today})
	}
	asNetblock := s.listedInScope(kinds.Netblock)
	for _, r := range s.of(kinds.Netblock) {
		if asNetblock(r.Key) {
			rows = append(rows, recordRow(r, "netblock", r.Key, s.ASNNetblocks[r.Key]))
		}
	}
	for _, r := range kinds.ByAddressHosts(s.Scope, s.of(kinds.Hostname)) {
		addr, block, _ := s.Scope.ByAddress(r.Key)
		rows = append(rows, recordRow(r, "hostname", r.Key, addr.String()+" in "+block.String()))
	}
	return rows
}

// of returns all records of a kind, including history.
func (s Snapshot) of(k kinds.Named) []store.Record { return s.Records[k.Name()] }

func recordRow(r store.Record, cells ...string) Row {
	return Row{Cells: cells, Current: r.Current, FirstSeen: r.FirstSeen, LastSeen: r.LastSeen}
}

// excludedRows deduplicates values as excluded.csv and summary counts do. It prefers a current
// record so row currency agrees with the count.
func excludedRows(s Snapshot) []Row {
	var rows []Row
	at := map[string]int{} // value -> index in rows
	vis := s.vis()
	for _, kind := range []kinds.Named{kinds.Root, kinds.Hostname, kinds.ExcludedKind} {
		for _, r := range s.of(kind) {
			if vis.Category(kind, r) != kinds.Excluded {
				continue
			}
			i, seen := at[r.Key]
			if seen && (rows[i].Current || !r.Current) {
				continue
			}
			reason := s.Scope.ClassifyHost(r.Key).Reason
			if kind.Name() == kinds.ExcludedKind.Name() {
				reason = kinds.ExcludedKind.Attrs(r).Reason
			}
			row := recordRow(r, r.Key, reason)
			if seen {
				rows[i] = row
			} else {
				at[r.Key] = len(rows)
				rows = append(rows, row)
			}
		}
	}
	return rows
}

// inScopeHostRows separates wildcard-only names from ordinary in-scope hostnames for the two
// TXT lists: subdomains.txt holds the names Listed lists as hosts, wildcard-excluded.txt the rest.
func inScopeHostRows(wildcardOnly bool) func(Snapshot) []Row {
	return func(s Snapshot) []Row {
		var rows []Row
		asHost := s.listedInScope(kinds.Hostname)
		for _, r := range s.of(kinds.Hostname) {
			if s.Scope.HostInScope(r.Key) && asHost(r.Key) != wildcardOnly {
				rows = append(rows, recordRow(r, r.Key))
			}
		}
		return rows
	}
}

// unresolvedRows lists names that did not resolve while they stay in scope, as subdomains.txt
// does, so a name excluded after it was resolved leaves the list.
func unresolvedRows(s Snapshot) []Row {
	var rows []Row
	vis := s.vis()
	for _, r := range s.of(kinds.Unresolved) {
		if vis.Shown(kinds.Unresolved, r) {
			rows = append(rows, recordRow(r, r.Key))
		}
	}
	return rows
}

// resolutionRows merges confirmed answers and third-party claims by key. source lists resolve,
// the claimant or both. Only nyx's own lookup makes a row current: a claim it does not confirm
// now, such as an old record a source still holds, is written as no longer current.
// Historical addresses follow as separate rows with source dates in extra columns; their
// separate kind prevents merging with current answers. Every row of a wildcard-only name is
// marked, so that it is not read as a real host.
func resolutionRows(s Snapshot) []Row {
	var rows []Row
	at := map[string]int{}
	wo := s.Inv.WildcardOnly()
	source := slices.Index(resolutionsFile.Names(), "source")
	row := func(r store.Record, name, typ, value, src, selfHosted, firstSeen, lastSeen string) Row {
		return recordRow(r, bindCells(resolutionsFile, map[string]string{
			"name": name, "type": typ, "value": value, "source": src, "self_hosted": selfHosted,
			"wildcard_match": yesNo(wo[name]), "historical_first_seen": firstSeen, "historical_last_seen": lastSeen,
		})...)
	}
	for _, r := range s.of(kinds.Resolution) {
		a := kinds.Resolution.Attrs(r) // recover retired-record identity from its key
		// Only current NS rows of an input root can identify self-hosted servers: old rows have
		// no attributes describing today's ownership, and a subdomain's servers' addresses are
		// never looked up.
		selfHosted := ""
		if a.Type == "NS" && r.Current && s.Scope.RootOf(a.Name) == a.Name {
			selfHosted = yesNo(s.Inv.SelfHosted(a.Value, s.Scope))
		}
		at[r.Key] = len(rows)
		if host, ok := dnsname.MX(a.Value); ok && a.Type == "MX" {
			// A claim of a mail host holds the host without its preference. Several preferences
			// can name one host: keep a current row over one no longer current.
			claim := kinds.DNSClaim.Key(kinds.DNSClaimAttrs{Name: a.Name, Type: a.Type, Value: host})
			if j, seen := at[claim]; !seen || !rows[j].Current {
				at[claim] = len(rows)
			}
		}
		rows = append(rows, row(r, a.Name, a.Type, a.Value, "resolve", selfHosted, "", ""))
	}
	for _, r := range s.of(kinds.DNSClaim) {
		a := kinds.DNSClaim.Attrs(r) // a claim no longer current keeps its key but not its source
		if i, ok := at[r.Key]; ok {
			// nyx's own answer keeps its currency. A gone claim adds nothing to it, and its
			// source is lost.
			if r.Current {
				rows[i].Cells[source] = resolutionsFile.Join("source", []string{rows[i].Cells[source], a.Source})
			}
			continue
		}
		claim := row(r, a.Name, a.Type, a.Value, a.Source, "", "", "")
		claim.Current = false // nyx's lookup has never confirmed it
		rows = append(rows, claim)
	}
	vis := s.vis()
	for _, r := range s.of(kinds.HistoricalAddress) {
		if !vis.Shown(kinds.HistoricalAddress, r) {
			continue
		}
		a := kinds.HistoricalAddress.Attrs(r)
		rows = append(rows, row(r, a.Host, a.Type+"-historical", a.Addr, "dnshistory", "", a.FirstSeen, a.LastSeen))
	}
	return rows
}

// derivedRows dates inventory-derived rows from their matching source record, falling back to
// today.
func derivedRows(s Snapshot, k kinds.Named, cells [][]string) []Row {
	seen := map[string]store.Record{}
	for _, r := range s.of(k) {
		seen[r.Key] = r
	}
	rows := make([]Row, 0, len(cells))
	for _, c := range cells {
		row := Row{Cells: c, Current: true, FirstSeen: s.Today, LastSeen: s.Today}
		if rec, ok := seen[c[0]]; ok {
			row.FirstSeen, row.LastSeen = rec.FirstSeen, rec.LastSeen
		}
		rows = append(rows, row)
	}
	return rows
}

// ipRows adds to each address's inventory row what the geolocation and internetdb procedures
// recorded of it, when that is current.
func ipRows(s Snapshot) []Row {
	geo := currentByAddr(s, kinds.IPGeo)
	idb := currentByAddr(s, kinds.IPInternetDB)
	var cells [][]string
	for _, ir := range s.Inv.IPRows(s.Scope) {
		asn := ""
		if ir.ASN != 0 {
			asn = fmt.Sprintf("AS%d", ir.ASN)
		}
		g, d := kinds.IPGeoAttrs{}, kinds.IPInternetDBAttrs{}
		if r, ok := geo[ir.IP]; ok {
			g = kinds.IPGeo.Attrs(r)
		}
		if r, ok := idb[ir.IP]; ok {
			d = kinds.IPInternetDB.Attrs(r)
		}
		cells = append(cells, []string{ir.IP.String(), asn, ir.Owner, ir.Provider, ir.Service,
			fmt.Sprint(ir.InScope), fmt.Sprint(ir.PortEligible), ipsFile.Join("hostnames", ir.Hostnames),
			ir.Registrant, ir.RegistrantNetblock, ir.Registry, joinPorts(ir.SRVPorts),
			g.Country, g.City, ipsFile.Join("internetdb_tags", d.Tags), ipsFile.Join("internetdb_cpes", d.CPEs),
			ipsFile.Join("internetdb_vulns", d.Vulns)})
	}
	return derivedRows(s, kinds.IP, cells)
}

// currentByAddr indexes the current records of k, a kind keyed by address, by that address.
func currentByAddr(s Snapshot, k kinds.Named) map[netip.Addr]store.Record {
	out := map[netip.Addr]store.Record{}
	for _, r := range s.of(k) {
		if a, ok := ipaddr.Parse(r.Key); ok && r.Current {
			out[a] = r
		}
	}
	return out
}

// joinPorts writes ports as ips.csv's srv_ports list.
func joinPorts(ports []uint16) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(int(p))
	}
	return ipsFile.Join("srv_ports", parts)
}

func providerHostRows(s Snapshot) []Row {
	var cells [][]string
	for _, ph := range s.Inv.ProviderHosts(s.Scope) {
		cells = append(cells, []string{ph.Hostname, ph.Provider, ph.Service, ph.Evidence, ph.CNAME, fmt.Sprint(ph.Resolves)})
	}
	return derivedRows(s, kinds.Hostname, cells)
}

// bindCells places a row's values, keyed by column name, in the order of f's columns, so a change
// to the schema's order cannot put a value under another column's header. Give "" for a column
// with nothing to say. A list value must already be joined with the column's separator
// (schema.File.Join). writeCSV adds the RunColumns, so values may not name them.
//
// It panics when values names a column f does not have, or leaves out one it does: the writer and
// the schema disagree, which any test of a run shows. Writers that still place cells by position
// move to it as their columns change.
func bindCells(f schema.File, values map[string]string) []string {
	cells := make([]string, len(f.Columns))
	for i, c := range f.Columns {
		v, ok := values[c.Name]
		if !ok {
			panic("output: no value for " + f.Name + " column " + c.Name)
		}
		cells[i] = v
	}
	if len(values) != len(cells) {
		for name := range values {
			if _, ok := f.Column(name); !ok {
				panic("output: " + f.Name + " has no column " + name)
			}
		}
	}
	return cells
}

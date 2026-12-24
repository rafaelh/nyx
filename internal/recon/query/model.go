// Package query answers questions about one engagement from its stored state alone: whether an
// item is in scope and how it may be contacted, what the engagement records about it, and which
// findings it holds. It reads one consistent view of the state database, writes nothing and makes
// no network request.
//
// Build rebuilds everything the answers depend on from a store.Reader, the way nyx recon export
// and a run do: the scope, the egress policy a run without --passive would install, the rows of
// every output file, the candidates and the contact model. A caller builds one Model per
// store.ReadOnly.View attempt and answers from it.
package query

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/recon/contact"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/viewer/notes"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// The meta.settings values: whether the verdict answers from the settings the last run recorded
// or, for an engagement that recorded none, from the current ones.
const (
	SettingsRecorded = "recorded"
	SettingsCurrent  = "current"
)

// Options are what Build needs besides the stored state.
type Options struct {
	// Procedures is the registry, in order.
	Procedures []run.Procedure
	// Files are the output files whose rows are built; nil means output.Default().
	Files []output.File
	// Settings are the current settings (the config file and flags). The verdict answers from
	// them where the engagement recorded none.
	Settings config.Settings
	// Today is the date output rows without a record of their own are dated, as YYYY-MM-DD.
	Today string
	// Public says which addresses are public; nil means those addrkind classifies as public.
	Public func(netip.Addr) bool
	// Running reports whether a recon run holds the engagement. Nil asks engagement.Running
	// about Dir.
	Running func() (bool, error)
	// Dir is the engagement directory, which Running asks about when it is nil.
	Dir string
	// Notes are the notes read from the engagement's notes.md, which the asset view and the
	// findings list show on the values they name. The zero File has none.
	Notes notes.File
}

// Model is everything a query answers from, built from one view of an engagement.
type Model struct {
	// Inputs are the stored inputs and exclusions, and Parsed the same grouped by kind.
	Inputs []store.Input
	Parsed input.Parsed
	// Built is the scope, inventory and visibility run.BuildScope gives.
	Built *run.Built
	// Policy is the egress policy a run without --passive would install under Settings, with
	// nothing recorded.
	Policy *egress.Policy
	// Contact decides the contact verdict over Policy.
	Contact *contact.Model
	// Run is the last run's recorded start, end and status.
	Run RunInfo
	// Output names the run that last wrote the output files, or is nil when none recorded it.
	Output *FilesInfo
	// Settings says where the verdict's settings came from: SettingsRecorded or SettingsCurrent.
	Settings string
	// RecordedThrough is the latest last_seen of the current records, "" when there are none.
	RecordedThrough string
	// Snapshot is the output snapshot the files' rows were rendered from.
	Snapshot output.Snapshot
	// Candidates answers whether an item is a candidate.
	Candidates Candidates

	files      []output.File
	rows       map[string][]output.Row
	rec        recorded
	sections   map[string]results.Section         // the files as nyx view reads them, built on first use
	contacted  map[netip.Addr]bool                // the addresses with a contact record, built on first use
	responses  map[string][]kinds.ResponseHeaders // web posture's kept headers by service, built on first use
	types      map[string]recordedFinding         // finding types and record keys by risk row, built on first use
	labelCache map[string]Label                   // labels by the item as given
	notes      noteIndex                          // the notes by the key their value compares by
}

// Build rebuilds the model from r. It reads only through r, so every part agrees, and keeps
// nothing of r: call it again, from scratch, in each attempt of store.ReadOnly.View.
func Build(r store.Reader, o Options) (*Model, error) {
	m := &Model{files: o.Files, rows: map[string][]output.Row{}, notes: newNoteIndex(o.Notes)}
	if m.files == nil {
		m.files = output.Default()
	}
	running := o.Running
	if running == nil {
		running = func() (bool, error) { return engagement.Running(o.Dir) }
	}
	// The lock is read before the data, whose snapshot starts at the first read, and again after
	// it. A run that began is never hidden, and a run that ended while the data was read, which
	// may still show it unfinished, reads as in progress rather than as not finished.
	heldBefore, err := running()
	if err != nil {
		return nil, err
	}
	if m.Inputs, err = r.Inputs(); err != nil {
		return nil, err
	}
	m.Parsed = engagement.ParseInputs(m.Inputs)
	rec, err := r.RunInfo()
	if err != nil {
		return nil, err
	}
	src := run.NewSnapshotSource(r, procedureNames(o.Procedures))
	if m.Built, err = run.BuildScope(m.Parsed, o.Procedures, src); err != nil {
		return nil, err
	}
	if err := m.snapshot(src, o); err != nil {
		return nil, err
	}
	settings := o.Settings
	m.Settings = SettingsCurrent
	if rec.Settings != nil {
		settings.Ports, settings.Skip = rec.Settings.Ports, rec.Settings.Skip
		m.Settings = SettingsRecorded
	}
	m.Policy = egress.NewPolicy(m.Built.Scope, m.Built.Inv, settings, false, nil)
	m.Contact = &contact.Model{
		Policy: m.Policy, Scope: m.Built.Scope, Inventory: m.Built.Inv,
		HistoryOnly: run.HistoryOnly(o.Procedures, m.Snapshot.Records[kinds.IP.Name()]),
		Procedures:  o.Procedures, Skip: settings.Skip, Public: o.Public,
		StorageRefs:   storageRefs(m.Snapshot.Records[kinds.StorageRef.Name()]),
		FirebaseHosts: firebaseHosts(m.Snapshot.Records[kinds.FirebaseRef.Name()]),
	}
	m.rec = newRecorded(m.Snapshot.Records, m.Built, m.Parsed.Roots)
	m.render()
	m.Candidates = newCandidates(m.rows["candidates.csv"])
	held, err := running()
	if err != nil {
		return nil, err
	}
	m.Run = newRunInfo(rec, heldBefore || held)
	m.Output = newFilesInfo(rec)
	return m, nil
}

// snapshot reads every registered kind as Runner.snapshot does, for the rows of the files.
func (m *Model) snapshot(src *run.SnapshotSource, o Options) error {
	b := m.Built
	m.Snapshot = output.Snapshot{Today: o.Today, Inputs: m.Inputs, Records: map[string][]store.Record{},
		Scope: b.Scope, Inv: b.Inv, Vis: b.Vis, ASNNetblocks: b.ASNNetblocks, StorageMaxNames: o.Settings.Storage.MaxNames}
	for _, k := range kinds.All() {
		recs, err := src.Records(k.Name)
		if err != nil {
			return err
		}
		m.Snapshot.Records[k.Name] = recs
		for _, rec := range recs {
			if rec.Current && rec.LastSeen > m.RecordedThrough {
				m.RecordedThrough = rec.LastSeen
			}
		}
	}
	return nil
}

// render builds the rows of every file, ordered and filtered as nyx writes them.
func (m *Model) render() {
	for _, f := range m.files {
		rows := f.Rows(m.Snapshot)
		if f.Format == output.TXT {
			rows = slices.DeleteFunc(rows, func(r output.Row) bool { return !r.Current || len(r.Cells) == 0 || r.Cells[0] == "" })
		}
		order := f.Order
		if order == nil {
			order = func(a, b output.Row) int { return slices.Compare(a.Cells, b.Cells) }
		}
		slices.SortStableFunc(rows, order)
		m.rows[f.Name] = rows
	}
}

// Files are the output files the model built rows for, in order.
func (m *Model) Files() []output.File { return slices.Clone(m.files) }

// Rows are the rows of the named file, current or not, in the order nyx writes them. A TXT file
// has only its current non-empty rows, as nyx writes it. The slice is the model's: do not change
// it.
func (m *Model) Rows(file string) []output.Row { return m.rows[file] }

// storageRefs are the URLs of the current storage references.
func storageRefs(recs []store.Record) []string {
	var out []string
	for _, r := range recs {
		if r.Current {
			if u := kinds.StorageRef.Attrs(r).URL; u != "" {
				out = append(out, u)
			}
		}
	}
	return out
}

// firebaseHosts are the database hosts of the current Firebase references.
func firebaseHosts(recs []store.Record) []string {
	var out []string
	for _, r := range recs {
		if r.Current {
			out = append(out, kinds.FirebaseRef.Attrs(r).Database)
		}
	}
	return out
}

// procedureNames are the names of the registry's procedures, in order.
func procedureNames(ps []run.Procedure) []string {
	names := make([]string, len(ps))
	for i, p := range ps {
		names[i] = p.Name()
	}
	return names
}

// HostRecorded reports whether the engagement holds a current record of the hostname, root or
// unresolved name, or has it as an input root.
func (m *Model) HostRecorded(host string) bool { return m.rec.names[dnsname.Normalise(host)] }

// AddrRecorded reports whether the engagement holds a current record of the address, which is
// normalised (package ipaddr) as ParseItem leaves an Item's.
func (m *Model) AddrRecorded(a netip.Addr) bool { return m.rec.addrs[a] }

// Table is the named CSV file as nyx writes it: its header, with the columns every CSV ends with,
// then a row of cleaned cells for each row of Rows, in the order they are written. A cell is
// cleaned as the file's cell is, so a table read through the viewer's reader matches the file. It
// returns no header for a file that is not a CSV.
func (m *Model) Table(file string) (header []string, rows [][]string) {
	i := slices.IndexFunc(m.files, func(f output.File) bool { return f.Name == file })
	if i < 0 || m.files[i].Format != output.CSV {
		return nil, nil
	}
	columns := m.files[i].Columns
	header = slices.Concat(columns, schema.RunColumns)
	rows = [][]string{}
	for _, r := range m.rows[file] {
		cells := make([]string, 0, len(r.Cells)+len(schema.RunColumns))
		for j, c := range r.Cells {
			if j < len(columns) && schema.ColumnOf(file, columns[j]).Type == schema.Code {
				cells = append(cells, schema.QuoteFormula(sanitize.Lines(c)))
			} else {
				cells = append(cells, schema.QuoteFormula(sanitize.Text(c)))
			}
		}
		rows = append(rows, append(cells, fmt.Sprint(r.Current), r.FirstSeen, r.LastSeen))
	}
	return header, rows
}

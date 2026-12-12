package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/rafaelh/nyx/internal/atomicfile"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/engagement"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// The kinds of the lines that are not records: the engagement's inputs and exclusions.
const (
	exportInput     = "input"
	exportExclusion = "exclusion"
)

type exportOptions struct {
	engagement, output, configPath string
	current                        bool
	kinds                          []string
}

// newExportCommand builds recon's export command.
func newExportCommand(inv *invocation) *cobra.Command {
	o := &exportOptions{}
	kindsLine := exportKindsLine()
	cmd := &cobra.Command{
		Use:   "export -e <engagement> [flags]",
		Short: "Write everything recorded about an engagement as JSON lines",
		Long: "export writes one JSON object per line to stdout (or --output) for every record in the engagement,\n" +
			"current or not, and for its inputs and exclusions. It reads a snapshot of the state database, takes no\n" +
			"lock, so it works while a run is in progress, writes nothing to the engagement and makes no network\n" +
			"requests. API keys are never in it.",
		Example: "  nyx recon export -e example.com --json\n" +
			"  nyx recon export -e example.com --current --kind finding --output findings.jsonl --json",
		Args: cobra.NoArgs,
		Annotations: map[string]string{
			annotationValues: kindsLine,
			annotationFooter: kindsLine,
		},
		RunE: func(c *cobra.Command, _ []string) error {
			return inv.start(c, runExport(c.Context(), inv, c, o))
		},
	}
	f := cmd.Flags()
	f.SortFlags = false
	f.StringVarP(&o.engagement, "engagement", "e", "", "Engagement name (required)")
	f.StringVar(&o.output, "output", "", "Write to this file, replacing it atomically, instead of stdout")
	f.BoolVar(&o.current, "current", false, "Export only records that are current")
	f.StringArrayVar(&o.kinds, "kind", nil, "Export only this kind (repeatable); the kinds are listed below")
	settings := pflag.NewFlagSet("settings", pflag.ContinueOnError)
	config.RegisterFlags(settings)
	f.AddFlag(settings.Lookup("output-dir")) // read by config.Load, as for a run
	f.StringVar(&o.configPath, "config", "", configFlagUsage)
	f.BoolP("help", "h", false, "Help for export")
	return cmd
}

// exportKindsLine names the values --kind accepts.
func exportKindsLine() string {
	return "Kinds accepted by --kind: " + strings.Join(exportKinds(), ", ")
}

// exportKinds are the names --kind accepts: every record kind but the ones that replace another
// (those are exported under the older kind's name), then the two kinds of line that are not
// records.
func exportKinds() []string {
	replacing := replacingKinds()
	var names []string
	for _, k := range kinds.All() {
		if !replacing[k.Name] {
			names = append(names, k.Name)
		}
	}
	return append(names, exportInput, exportExclusion)
}

// replacingKinds are the names of the kinds that replace another kind. Export writes their records
// under the replaced kind's name, so that the names it writes stay stable.
func replacingKinds() map[string]bool {
	out := map[string]bool{}
	for _, k := range kinds.All() {
		if k.SupersededBy != "" {
			out[k.SupersededBy] = true
		}
	}
	return out
}

// exportLine defines ordered export fields. Procedures lists the procedures observing the record
// now, and Analysis names the analysis that produces it now, if any. Entities carry Scope; other
// kinds carry Shown. A current finding also carries References, the requests behind its evidence,
// and Unreferenced when some or all of its evidence has none recorded.
type exportLine struct {
	Kind       string         `json:"kind"`
	Key        string         `json:"key"`
	Attrs      map[string]any `json:"attrs"`
	Current    bool           `json:"current"`
	FirstSeen  string         `json:"first_seen"`
	LastSeen   string         `json:"last_seen"`
	Procedures []string       `json:"procedures"`
	Analysis   string         `json:"analysis,omitempty"`
	Scope      string         `json:"scope,omitempty"`
	Shown      *bool          `json:"shown,omitempty"`
	// References is a pointer so that a current finding with none still writes an empty list,
	// while every other line omits the field.
	References   *[]exportReference `json:"references,omitempty"`
	Unreferenced string             `json:"unreferenced,omitempty"`
}

// exportReference is one request a finding's evidence came from, as the platform's services would
// log it. A field with no value is omitted.
type exportReference struct {
	Type       string `json:"type"`
	Address    string `json:"address,omitempty"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	URL        string `json:"url,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	Transport  string `json:"transport,omitempty"`
	Name       string `json:"name,omitempty"`
	RecordType string `json:"record_type,omitempty"`
	Route      string `json:"route,omitempty"`
	BrokerURL  string `json:"broker_url,omitempty"`
	Local      string `json:"local,omitempty"`
	OpenedAt   string `json:"opened_at,omitempty"`
	SentAt     string `json:"sent_at,omitempty"`
	Outcome    string `json:"outcome,omitempty"`
	RequestID  string `json:"request_id,omitempty"`
}

// Values of the unreferenced marker.
const (
	unreferencedAll  = "all"
	unreferencedSome = "some"
)

// exportTimeLayout is a reference time: UTC to the millisecond.
const exportTimeLayout = "2006-01-02T15:04:05.000Z"

// exportInputLine is an input (its Type is root, org, asn or cidr) or an
// exclusion (which has no type).
type exportInputLine struct {
	Kind  string `json:"kind"`
	Type  string `json:"type,omitempty"`
	Value string `json:"value"`
	Added string `json:"added"`
}

// runExport validates inputs before reading/writing a snapshot, discarding output on
// interruption.
func runExport(ctx context.Context, inv *invocation, cmd *cobra.Command, o *exportOptions) error {
	probs := inv.problems()
	if o.engagement == "" {
		probs.Add("engagement", "", "missing -e: name the engagement to export", "nyx recon export -e <engagement>")
	}
	valid := exportKinds()
	for _, k := range o.kinds {
		if !slices.Contains(valid, k) {
			probs.Add("kind", k, fmt.Sprintf("unknown kind %q for --kind", k), "kinds: "+strings.Join(valid, ", "))
		}
	}
	settings, red := inv.loadSettings(cmd.Flags(), o.configPath, probs)
	// Export sends nothing, but an invalid sources setting fails it as any invalid setting does.
	sourceProblems(settings.Sources, declaredSources(inv.d.Procedures), settings.Relay.Set(), probs)
	var name string
	if o.engagement != "" {
		var err error
		if name, err = input.EngagementName(o.engagement); err != nil {
			probs.Add("engagement", o.engagement, err.Error(), "")
		}
	}
	if o.output != "" {
		if fi, err := os.Stat(filepath.Dir(o.output)); err != nil || !fi.IsDir() {
			probs.Add("output", o.output, "the directory of --output does not exist: "+filepath.Dir(o.output), "")
		}
	}
	// Probe before opening: foreign directories join other validation problems; missing
	// engagements become NOT_FOUND once validation passes.
	absent, probeErr := probeEngagement(probs, settings.OutputDir, name, o.engagement)
	if err := probs.Err(); err != nil {
		return err
	}
	// A directory the probe could not read is reported only once every usage problem has been.
	if probeErr != nil {
		return probeErr
	}
	if absent {
		return engagementNotFound(settings.OutputDir, name, o.engagement, false)
	}

	db, err := engagement.OpenReadOnly(filepath.Join(settings.OutputDir, name))
	if err != nil {
		return err
	}
	defer db.Close() // nothing to save: it cannot write

	data, err := exportSnapshot(db, inv.d.Procedures, o, red)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return context.Cause(ctx) // a signal while reading: write nothing
	}
	return writeExport(o.output, inv.d.Stdout, data, !inv.d.NoFsync)
}

// exportSnapshot reads one consistent transaction, writing inputs and exclusions before records
// sorted by kind and key. Classification matches a run. Each row is encoded immediately so
// cleaned attribute copies do not accumulate.
func exportSnapshot(db *store.ReadOnly, procedures []run.Procedure, o *exportOptions, red *config.Redactor) ([]byte, error) {
	var out, exclusions bytes.Buffer
	x := &exporter{o: o, procedures: procedures, names: procedureNames(procedures), analyses: run.AnalysisNames(),
		red: red, enc: lineEncoder(&out), excl: lineEncoder(&exclusions)}
	err := db.View(func(r store.Reader) error {
		out.Reset() // View may call again, for a run that started while it read
		exclusions.Reset()
		rows, err := r.Inputs()
		if err != nil {
			return err
		}
		if err := x.inputs(rows); err != nil {
			return err
		}
		out.Write(exclusions.Bytes())
		return x.records(r, rows)
	})
	return out.Bytes(), err
}

// exporter writes ordered inputs/records and buffers exclusions until inputs are complete.
type exporter struct {
	o          *exportOptions
	procedures []run.Procedure // the registry, in order
	names      []string        // the registry's names, in order
	analyses   []string        // run.AnalysisNames
	red        *config.Redactor
	enc, excl  *json.Encoder
}

// want reports whether --kind selects kind (no --kind selects every kind).
func (x *exporter) want(kind string) bool {
	return len(x.o.kinds) == 0 || slices.Contains(x.o.kinds, kind)
}

// inputs encodes the inputs and the exclusions, each in stored order.
func (x *exporter) inputs(rows []store.Input) error {
	for _, in := range rows {
		value := cleanText(in.Value, x.red)
		switch {
		case in.Kind == engagement.InputExclusion:
			if x.want(exportExclusion) {
				if err := x.excl.Encode(exportInputLine{Kind: exportExclusion, Value: value, Added: in.AddedAt}); err != nil {
					return err
				}
			}
		case x.want(exportInput):
			if err := x.enc.Encode(exportInputLine{Kind: exportInput, Type: in.Kind, Value: value, Added: in.AddedAt}); err != nil {
				return err
			}
		}
	}
	return nil
}

// records exports selected kinds in kind/key order with snapshot-derived scope classification.
func (x *exporter) records(r store.Reader, rows []store.Input) error {
	var wanted []kinds.Kind
	replacing := replacingKinds()
	for _, k := range kinds.All() {
		if x.want(k.Name) && !replacing[k.Name] {
			wanted = append(wanted, k)
		}
	}
	if len(wanted) == 0 {
		return nil // only inputs and exclusions: no scope to build
	}
	src := run.NewSnapshotSource(r, x.names)
	built, err := run.BuildScope(engagement.ParseInputs(rows), x.procedures, src)
	if err != nil {
		return err
	}
	for _, k := range wanted {
		var evidence map[string][]store.Ref // nil on a database that stores none
		if k.Name == kinds.Finding.Name() {
			if evidence, err = r.Evidence(k.Name); err != nil {
				return err
			}
		}
		recs, err := src.Records(k.Name)
		if err != nil {
			return err
		}
		src.Forget(k.Name) // the scope is built, so nothing reads them again
		if k.SupersededBy != "" {
			replacement, err := src.Records(k.SupersededBy)
			if err != nil {
				return err
			}
			src.Forget(k.SupersededBy)
			recs = kinds.MergeSuperseded(recs, replacement)
		}
		if err := x.kind(r, k, recs, built.Vis, evidence); err != nil {
			return err
		}
	}
	return nil
}

// kind encodes the records of one kind, skipping any not current under --current. evidence is the
// stored evidence of each finding, which a database without any gives as nil.
func (x *exporter) kind(r store.Reader, k kinds.Kind, recs []store.Record, vis *kinds.Visibility, evidence map[string][]store.Ref) error {
	for _, rec := range recs {
		if x.o.current && !rec.Current {
			continue
		}
		h, _ := kinds.Lookup(rec.Kind) // a merged record says which kind it came from
		l := exportLine{
			Kind: k.Name, Key: cleanText(rec.Key, x.red), Attrs: cleanAttrs(rec.Attrs, x.red),
			Current: rec.Current, FirstSeen: rec.FirstSeen, LastSeen: rec.LastSeen,
		}
		l.Procedures, l.Analysis = x.splitProducers(rec.Producers)
		if class, placed := vis.Placement(h, rec); placed {
			l.Scope = class.String()
		} else {
			// An entity on record but listed in no file is not shown.
			shown := !k.Entity() && vis.Shown(h, rec)
			l.Shown = &shown
		}
		if k.Name == kinds.Finding.Name() && rec.Current {
			if err := x.references(r, rec.Key, evidence, &l); err != nil {
				return err
			}
		}
		if err := x.enc.Encode(l); err != nil { // Encode ends the line
			return err
		}
	}
	return nil
}

// references fills a current finding's references and marker from what its evidence records were
// made by. A finding with no evidence stored was derived by a version of nyx that did not store
// any (and a database with no evidence column, a version 1 one, has none for any finding): it has
// no references and is marked as having none.
func (x *exporter) references(r store.Reader, key string, evidence map[string][]store.Ref, l *exportLine) error {
	refs := []exportReference{}
	l.References = &refs
	pieces, ok := evidence[key]
	if !ok {
		l.Unreferenced = unreferencedAll
		return nil
	}
	reqs, unreferenced, err := r.References(pieces)
	if err != nil {
		return err
	}
	switch {
	case len(reqs) == 0: // whatever the cause, no request is named
		l.Unreferenced = unreferencedAll
	case unreferenced:
		l.Unreferenced = unreferencedSome
	}
	refs = x.exportReferences(reqs) // l.References points at refs
	return nil
}

// exportReferences encodes requests, which Reader.References lists once each, cleaned like other
// text from the target, ordered by the time each was sent, then by destination, then by the
// reference's JSON. The order uses the stored time at full precision, so requests sent within
// the same millisecond, such as a redirect's hops, keep the order they were sent in.
func (x *exporter) exportReferences(reqs []egress.RequestRecord) []exportReference {
	type sentRef struct {
		sent time.Time
		ref  exportReference
	}
	sorted := make([]sentRef, len(reqs))
	for i, q := range reqs {
		sorted[i] = sentRef{q.SentAt, x.reference(q)}
	}
	slices.SortStableFunc(sorted, func(p, q sentRef) int {
		if c := p.sent.Compare(q.sent); c != 0 {
			return c
		}
		a, b := p.ref, q.ref
		if c := cmp.Or(
			cmp.Compare(a.Type, b.Type),
			cmp.Compare(a.Address+a.Host, b.Address+b.Host),
			cmp.Compare(a.Port, b.Port),
			cmp.Compare(a.URL+a.Name, b.URL+b.Name),
		); c != 0 {
			return c
		}
		return cmp.Compare(referenceJSON(a), referenceJSON(b)) // only on a tie, which is rare
	})
	out := make([]exportReference, len(sorted))
	for i, s := range sorted {
		out[i] = s.ref
	}
	return out
}

// referenceJSON is ref as exported.
func referenceJSON(ref exportReference) string {
	b, _ := json.Marshal(ref) // a struct of strings and an int
	return string(b)
}

// reference encodes q, cleaning every string and cutting its times to milliseconds. The request's
// internal ID is not exported.
func (x *exporter) reference(q egress.RequestRecord) exportReference {
	c := func(s string) string { return cleanText(s, x.red) }
	return exportReference{
		Type: c(q.Type), Address: c(q.Address), Host: c(q.Host), Port: q.Port, URL: c(q.URL),
		ServerName: c(q.ServerName), Transport: c(q.Transport), Name: c(q.Name), RecordType: c(q.RecordType),
		Route: c(q.Route), BrokerURL: c(q.BrokerURL), Local: c(q.Local),
		OpenedAt: exportTime(q.OpenedAt), SentAt: exportTime(q.SentAt),
		Outcome: c(q.Outcome), RequestID: c(q.RequestID),
	}
}

// exportTime is t in UTC, cut to the millisecond, or empty for a time that is not set.
func exportTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Truncate(time.Millisecond).Format(exportTimeLayout)
}

// splitProducers divides a record's producers into the registry's procedures and the analysis
// that produces it (a record has at most one: see the internal/recon/run package doc). A producer that
// is neither, such as a procedure since removed from the registry, is dropped.
func (x *exporter) splitProducers(producers []string) (procedures []string, analysis string) {
	procedures = []string{}
	for _, p := range producers {
		switch {
		case slices.Contains(x.names, p):
			procedures = append(procedures, p)
		case slices.Contains(x.analyses, p):
			analysis = p
		}
	}
	return procedures, analysis
}

// lineEncoder encodes one JSON value per line to w.
func lineEncoder(w io.Writer) *json.Encoder {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false) // a URL's & stays readable
	return enc
}

// writeExport writes stdout or atomically replaces a file through a neighbouring temporary
// file. Replacements keep permissions; new files use the umask. When enabled, fsync precedes
// rename.
func writeExport(path string, stdout io.Writer, data []byte, fsync bool) error {
	if path == "" {
		if _, err := stdout.Write(data); err != nil {
			return fmt.Errorf("write export: %w", err)
		}
		return nil
	}
	return atomicfile.Write(path, data, atomicfile.Options{Perm: 0o666, KeepPerm: true, NoFsync: !fsync})
}

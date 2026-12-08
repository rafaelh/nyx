package run

import (
	"net/netip"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/provider"
	"github.com/rafaelh/nyx/internal/recon/inventory"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/scope"
)

// scopeInput is one record kind BuildScope reads and how it reads it. read fetches only the row's
// own kind, k, so that scopeKinds lists every kind a build depends on.
type scopeInput struct {
	kind kinds.Named
	read func(b *scopeBuild, k kinds.Named) error
}

// scopeInputs are BuildScope's record dependencies, in the order a build reads them. A kind that
// changes scope gets a row here, which also puts it in scopeKinds.
var scopeInputs = []scopeInput{
	{kinds.Hostname, current(hostOf, func(d *inventory.Data, v []inventory.Host) { d.Hosts = v })},
	{kinds.Resolution, current(resolutionOf, func(d *inventory.Data, v []inventory.Resolution) { d.Resolutions = v })},
	{kinds.Wildcard, current(wildcardOf, func(d *inventory.Data, v []inventory.Wildcard) { d.Wildcards = v })},
	{kinds.IP, current(ipOf, func(d *inventory.Data, v []netip.Addr) { d.IPs = v })},
	{kinds.IPOwner, ipOwners},
	{kinds.ProviderRange, providerRanges},
	{kinds.PortCheck, current(closedPortOf, func(d *inventory.Data, v []netip.AddrPort) { d.ClosedPorts = v })},
	{kinds.IPHostname, current(ipHostnameOf, func(d *inventory.Data, v []inventory.IPHostname) { d.IPHostnames = v })},
	{kinds.Registration, current(registrationOf, func(d *inventory.Data, v []inventory.Registration) { d.Registrations = v })},
	{kinds.ServerAddress, current(serverAddressOf, func(d *inventory.Data, v []inventory.ServerAddress) { d.ServerAddresses = v })},
	{kinds.Netblock, asnNetblocks},
	{kinds.CandidateLookup, candidateLookups},
}

// scopeKinds lists the kinds of scopeInputs. The runner rebuilds scope when one of them changes,
// and candidate ranking reads them too so that a scope change also triggers reranking. Ranking
// additionally reads the candidate kinds it produces; see newAnalyses.
var scopeKinds = func() []kinds.Named {
	ks := make([]kinds.Named, len(scopeInputs))
	for i, in := range scopeInputs {
		ks[i] = in.kind
	}
	return ks
}()

// scopeBuild holds one build's sources and what its scopeInputs rows have read.
type scopeBuild struct {
	src        ScopeSource
	procedures []Procedure
	in         input.Parsed

	data      inventory.Data
	asnBlocks map[string]string       // each in-scope netblock an ASNExpander observed, to its input ASN
	lookups   map[string][]netip.Addr // candidate lookup addresses by name; nil with promotion by address off
	settings  config.Settings         // the defaults, with the scope settings the last run stored
}

// scopeSettings are the config keys of the settings scope depends on. A run stores each in the
// meta table under its key, as the config file writes it, so that every reader of the
// engagement, an export included, classifies names as the last run did.
var scopeSettings = []string{"in_netblock.enabled", "in_netblock.max_names_per_address"}

// ScopeSource supplies records for scope classification. Runs read through the store; exports
// read a single snapshot. Both use the same classification code.
type ScopeSource interface {
	// CurrentRecords returns current records with attributes merged in procedure registry
	// order.
	CurrentRecords(kinds.Named) ([]store.Record, error)
	// Observations lists the observations of a kind made by a procedure.
	Observations(kind kinds.Named, procedure string) ([]store.ObsRow, error)
	// Meta reads a value from the engagement's meta table. found is false when the key is
	// absent; err reports a failed read.
	Meta(key string) (value string, found bool, err error)
}

// rangeCache lets BuildScope reuse the provider-range index between builds. Other sources are
// indexed on each build.
type rangeCache interface {
	ProviderRanges() (*provider.Ranges, error)
}

// Built holds an engagement's scope, inventory and visibility rules.
type Built struct {
	Scope *scope.Scope
	Inv   *inventory.Inventory
	// Vis applies consistent visibility rules to counts, files, found events, findings and
	// exports.
	Vis *kinds.Visibility
	// ASNNetblocks maps each in-scope netblock an ASNExpander observed to its input ASN.
	ASNNetblocks map[string]string
}

// BuildScope classifies stored inputs and current records for runs and exports. ASNExpander
// procedures contribute input ASNs' netblocks to scope. This function only reads state; the runner
// handles netblock approval and egress policy changes.
func BuildScope(in input.Parsed, procedures []Procedure, src ScopeSource) (*Built, error) {
	excl, err := input.ParseExclusions(in.Exclusions)
	if err != nil {
		return nil, err
	}
	var blocks []netip.Prefix
	for _, c := range in.CIDRs {
		p, err := input.ParseCIDR(c)
		if err != nil {
			return nil, err
		}
		blocks = append(blocks, p)
	}
	settings, err := storedScopeSettings(src)
	if err != nil {
		return nil, err
	}
	b := &scopeBuild{src: src, procedures: procedures, in: in, settings: settings}
	for _, row := range scopeInputs {
		if err := row.read(b, row.kind); err != nil {
			return nil, err
		}
	}
	for k := range b.asnBlocks {
		if p, err := netip.ParsePrefix(k); err == nil {
			blocks = append(blocks, p.Masked())
		}
	}
	b.data.Roots = in.Roots
	inv := inventory.New(b.data, provider.Default())
	sc := scope.New(scope.Config{Roots: in.Roots, Netblocks: blocks, Exclusions: excl, Resolutions: inv.Addrs(), WildcardOnly: inv.WildcardOnly(),
		ASNs: in.ASNs, Orgs: in.Orgs, Lookups: b.lookups, MaxNamesPerAddress: settings.InNetblock.MaxNamesPerAddress})
	return &Built{Scope: sc, Inv: inv, Vis: kinds.NewVisibility(sc, inv), ASNNetblocks: b.asnBlocks}, nil
}

// storedScopeSettings reads the scope settings the last run stored over the defaults. A setting
// no run stored, or one that cannot be read, keeps its default.
func storedScopeSettings(src ScopeSource) (config.Settings, error) {
	s := config.Defaults()
	for _, key := range scopeSettings {
		v, ok, err := src.Meta(key)
		if err != nil {
			return config.Settings{}, err
		}
		if ok {
			_ = config.SetSettingText(&s, key, v) // an unreadable value keeps the default
		}
	}
	return s, nil
}

// candidateLookups reads the addresses of each current candidate lookup by name, or none when the
// last run turned promotion by address off.
func candidateLookups(b *scopeBuild, k kinds.Named) error {
	if !b.settings.InNetblock.Enabled {
		return nil
	}
	recs, err := b.src.CurrentRecords(k)
	if err != nil {
		return err
	}
	b.lookups = map[string][]netip.Addr{}
	for _, rec := range recs {
		b.lookups[rec.Key] = kinds.CandidateLookup.Attrs(rec).Addresses()
	}
	return nil
}

// asnNetblocks maps netblocks observed by ASNExpander procedures to their input ASN. It uses job
// keys rather than mutable record attributes to establish that relationship.
func asnNetblocks(b *scopeBuild, k kinds.Named) error {
	want := map[string]bool{}
	for _, a := range b.in.ASNs {
		want[a] = true
	}
	b.asnBlocks = map[string]string{}
	for _, s := range b.procedures {
		if _, ok := s.(ASNExpander); !ok {
			continue
		}
		rows, err := b.src.Observations(k, s.Name())
		if err != nil {
			return err
		}
		for _, row := range rows {
			if want[row.JobKey] {
				b.asnBlocks[row.Key] = row.JobKey
			}
		}
	}
	return nil
}

// current reads a kind's current records into the inventory data with set, converted in order by
// conv, which drops any it rejects.
func current[T any](conv func(store.Record) (T, bool), set func(*inventory.Data, []T)) func(*scopeBuild, kinds.Named) error {
	return func(b *scopeBuild, k kinds.Named) error {
		recs, err := b.src.CurrentRecords(k)
		if err != nil {
			return err
		}
		var out []T
		for _, rec := range recs {
			if v, ok := conv(rec); ok {
				out = append(out, v)
			}
		}
		set(&b.data, out)
		return nil
	}
}

func hostOf(rec store.Record) (inventory.Host, bool) {
	return inventory.Host{Name: dnsname.Normalise(rec.Key), Producers: rec.Producers}, true
}

func resolutionOf(rec store.Record) (inventory.Resolution, bool) {
	a := kinds.Resolution.Attrs(rec)
	name := dnsname.Normalise(a.Name)
	return inventory.Resolution{Name: name, Type: a.Type, Value: a.Value}, name != ""
}

func wildcardOf(rec store.Record) (inventory.Wildcard, bool) {
	a := kinds.Wildcard.Attrs(rec)
	w := inventory.Wildcard{Zone: rec.Key, CNAME: a.CNAME}
	for _, s := range a.Addrs {
		if addr, err := netip.ParseAddr(s); err == nil {
			w.Addrs = append(w.Addrs, addr)
		}
	}
	return w, true
}

func ipOf(rec store.Record) (netip.Addr, bool) {
	a, err := netip.ParseAddr(rec.Key)
	return a.Unmap(), err == nil
}

// ipOwners indexes ip_owner records by address, into a map that is never nil.
func ipOwners(b *scopeBuild, k kinds.Named) error {
	recs, err := b.src.CurrentRecords(k)
	if err != nil {
		return err
	}
	b.data.Owners = map[netip.Addr]provider.Owner{}
	for _, rec := range recs {
		if addr, err := netip.ParseAddr(rec.Key); err == nil {
			a := kinds.IPOwner.Attrs(rec)
			b.data.Owners[addr.Unmap()] = provider.Owner{ASN: a.ASN, Holder: a.Holder, Known: true}
		}
	}
	return nil
}

func closedPortOf(rec store.Record) (netip.AddrPort, bool) {
	ap, ok := kinds.ParsePortKey(rec.Key)
	return ap, ok && kinds.PortCheck.Attrs(rec).Result == kinds.PortClosed
}

func ipHostnameOf(rec store.Record) (inventory.IPHostname, bool) {
	a := kinds.IPHostname.Attrs(rec)
	addr, err := netip.ParseAddr(a.IP)
	if err != nil {
		return inventory.IPHostname{}, false
	}
	return inventory.IPHostname{IP: addr.Unmap(), Hostname: dnsname.Normalise(a.Hostname), Source: a.Source}, true
}

func registrationOf(rec store.Record) (inventory.Registration, bool) {
	a := kinds.Registration.Attrs(rec)
	start, e1 := netip.ParseAddr(a.Start)
	end, e2 := netip.ParseAddr(a.End)
	if e1 != nil || e2 != nil {
		return inventory.Registration{}, false
	}
	return inventory.Registration{Key: rec.Key, Start: start.Unmap(), End: end.Unmap(),
		Registrant: a.Registrant, Registry: a.Registry}, true
}

func serverAddressOf(rec store.Record) (inventory.ServerAddress, bool) {
	a := kinds.ServerAddress.Attrs(rec)
	addr, err := netip.ParseAddr(a.Addr)
	return inventory.ServerAddress{Host: a.Host, Addr: addr}, err == nil
}

// providerRanges reuses a source's cached provider-range index when available.
func providerRanges(b *scopeBuild, k kinds.Named) error {
	if c, ok := b.src.(rangeCache); ok {
		var err error
		b.data.Ranges, err = c.ProviderRanges()
		return err
	}
	recs, err := b.src.CurrentRecords(k)
	if err != nil {
		return err
	}
	b.data.Ranges = indexRanges(recs)
	return nil
}

// indexRanges indexes provider_range records for the inventory.
func indexRanges(recs []store.Record) *provider.Ranges {
	var rs []provider.Range
	for _, rec := range recs {
		a := kinds.ProviderRange.Attrs(rec)
		if p, err := netip.ParsePrefix(a.Prefix); err == nil {
			rs = append(rs, provider.Range{Prefix: p.Masked(), Provider: a.Provider, Service: a.Service, Region: a.Region})
		}
	}
	return provider.NewRanges(rs)
}

// runnerSource reads a run's store through the Runner's caches.
type runnerSource struct{ r *Runner }

func (s runnerSource) CurrentRecords(k kinds.Named) ([]store.Record, error) {
	return s.r.currentRecords(k)
}

func (s runnerSource) Observations(k kinds.Named, procedure string) ([]store.ObsRow, error) {
	return s.r.st.Observations(k.Name(), procedure)
}

func (s runnerSource) Meta(key string) (string, bool, error) { return s.r.st.Meta(key) }

// ProviderRanges caches the index until the store's provider_range version changes. Scope is
// rebuilt after every procedure, so this avoids repeatedly indexing thousands of rows.
func (s runnerSource) ProviderRanges() (*provider.Ranges, error) {
	r := s.r
	ver := r.st.KindVersion(kinds.ProviderRange.Name())
	if r.ranges != nil && ver == r.rangesVer {
		return r.ranges, nil
	}
	recs, err := r.currentRecords(kinds.ProviderRange)
	if err != nil {
		return nil, err
	}
	r.ranges, r.rangesVer = indexRanges(recs), ver
	return r.ranges, nil
}

// storeScopeSettings writes the run's settings that scope depends on to the meta table, before
// the first scope build, so that BuildScope reads the same values for the run and for an export.
func (r *Runner) storeScopeSettings() error {
	for _, key := range scopeSettings {
		if err := r.st.SetMeta(key, config.SettingText(r.cfg.Settings, key)); err != nil {
			return err
		}
	}
	return nil
}

package run

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// readsSource records the kinds a scope build reads, and holds no records.
type readsSource struct{ read []string }

func (s *readsSource) CurrentRecords(k kinds.Named) ([]store.Record, error) {
	s.read = append(s.read, k.Name())
	return nil, nil
}

func (s *readsSource) Observations(k kinds.Named, _ string) ([]store.ObsRow, error) {
	s.read = append(s.read, k.Name())
	return nil, nil
}

func (s *readsSource) Meta(string) (string, bool, error) { return "", false, nil }

// metaFailSource stores no records and fails to read one meta key.
type metaFailSource struct {
	readsSource
	failKey string
	err     error
}

func (s *metaFailSource) Meta(key string) (string, bool, error) {
	if key == s.failKey {
		return "", false, s.err
	}
	return "", false, nil
}

// asnExpander is the least an ASNExpander needs to be for a scope build.
type asnExpander struct{ Procedure }

func (asnExpander) Name() string      { return "asn" }
func (asnExpander) ExpandsInputASNs() {}

// TestScopeKindsAreWhatBuildScopeReads checks that a build, with every optional read turned on,
// reads each kind of scopeKinds and no other, so the runner rebuilds scope whenever its inputs
// change.
func TestScopeKindsAreWhatBuildScopeReads(t *testing.T) {
	t.Parallel()
	src := &readsSource{}
	if _, err := BuildScope(input.Parsed{Roots: []string{"example.com"}}, []Procedure{asnExpander{}}, src); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, k := range scopeKinds {
		want = append(want, k.Name())
	}
	slices.Sort(want)
	got := slices.Clone(src.read)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("BuildScope read %v, scopeKinds lists %v", got, want)
	}
}

// TestBuildScopeReturnsMetaReadErrors checks that a failed read of each scope setting stops the
// build, rather than classifying records with the default that applies to a missing key.
func TestBuildScopeReturnsMetaReadErrors(t *testing.T) {
	t.Parallel()
	for _, key := range scopeSettings {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			cause := errors.New("database is locked")
			src := &metaFailSource{failKey: key, err: cause}
			if _, err := BuildScope(input.Parsed{Roots: []string{"example.com"}}, nil, src); !errors.Is(err, cause) {
				t.Errorf("BuildScope error = %v, want %v", err, cause)
			}
		})
	}
}

// recordsSource holds current records by kind, with no observations or meta.
type recordsSource map[string][]store.Record

func (s recordsSource) CurrentRecords(k kinds.Named) ([]store.Record, error) { return s[k.Name()], nil }

func (recordsSource) Observations(kinds.Named, string) ([]store.ObsRow, error) { return nil, nil }

func (recordsSource) Meta(string) (string, bool, error) { return "", false, nil }

// TestBuildScopeNormalisesStoredAddresses checks that a build is where stored addresses are
// normalised: records holding an IPv4-mapped address reach the inventory and scope as the IPv4
// address, which they do not unmap themselves.
func TestBuildScopeNormalisesStoredAddresses(t *testing.T) {
	t.Parallel()
	const mapped = "::ffff:203.0.113.5"
	rec := func(o store.Obs) store.Record {
		return store.Record{Kind: o.Kind, Key: o.Key, Attrs: o.Attrs, Current: true}
	}
	src := recordsSource{
		kinds.Hostname.Name(): {rec(kinds.Hostname.Obs("www.example.com", kinds.HostnameAttrs{}))},
		kinds.Resolution.Name(): {rec(kinds.Resolution.Obs(kinds.ResolutionAttrs{
			Name: "www.example.com", Type: "AAAA", Value: mapped}))},
		kinds.IP.Name():      {rec(kinds.IP.Obs(mapped))},
		kinds.IPOwner.Name(): {rec(kinds.IPOwner.Obs(mapped, kinds.IPOwnerAttrs{ASN: 64500, Holder: "ACME-NET"}))},
		kinds.PortCheck.Name(): {rec(kinds.PortCheck.Obs("["+mapped+"]:3306",
			kinds.PortCheckAttrs{Result: kinds.PortClosed}))},
	}
	b, err := BuildScope(input.Parsed{Roots: []string{"example.com"}}, nil, src)
	if err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("203.0.113.5")
	if got := b.Inv.Addrs()["www.example.com"]; !slices.Equal(got, []netip.Addr{a}) {
		t.Errorf("inventory addresses = %v, want [%s]", got, a)
	}
	if !b.Inv.Owner(a).Known {
		t.Error("the owner of the address is unknown, want ACME-NET's")
	}
	if !b.Inv.PortClosed(netip.AddrPortFrom(a, 3306)) {
		t.Error("port 3306 of the address is not closed")
	}
	if got := b.Scope.Addrs("www.example.com"); !slices.Equal(got, []netip.Addr{a}) {
		t.Errorf("scope addresses = %v, want [%s]", got, a)
	}
	if !slices.Contains(b.Inv.KnownAddrs(b.Scope), a) {
		t.Errorf("known addresses %v lack %s", b.Inv.KnownAddrs(b.Scope), a)
	}
}

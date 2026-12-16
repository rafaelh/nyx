package findings_test

import (
	"maps"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// CAA and DNSSEC findings of a root follow its dns_posture record.
func TestDNSPostureFindings(t *testing.T) {
	t.Parallel()
	good := map[string]any{
		"zone": "example.com", "caa": []any{`0 issue "letsencrypt.org"`}, "caa_at": "example.com", "signed": true,
	}
	with := func(kv ...any) map[string]any {
		m := maps.Clone(good)
		maps.Copy(m, attrs(kv...))
		return m
	}
	posture := func(root string, a map[string]any) store.Record {
		r := rec("dns_posture", root)
		r.Attrs = a
		return r
	}
	for _, c := range []struct {
		name   string
		root   string
		attrs  map[string]any
		want   []string
		detail string // a part of every finding's detail
	}{
		{"all good", "example.com", with(), nil, ""},
		{"CAA at a parent applies", "app.example.com", with(), nil, ""},
		{"no CAA", "example.com", with("caa", nil, "caa_at", ""), []string{"dns/caa-missing=low"}, "no CAA record applies to example.com"},
		{"issuewild alone does not limit other names", "example.com", with("caa", []any{`0 issuewild "letsencrypt.org"`, `0 iodef "mailto:sec@example.com"`}),
			[]string{"dns/caa-missing=low"}, `set no issue property, so any certificate authority may issue for example.com other than a wildcard: 0 issuewild "letsencrypt.org"; 0 iodef`},
		{"an issue tag in any case limits issuance", "example.com", with("caa", []any{`0 ISSUE "letsencrypt.org"`}), nil, ""},
		{"an issue value that forbids every CA limits issuance", "example.com", with("caa", []any{`0 issue ";"`}), nil, ""},
		{"unsigned zone", "example.com", with("signed", false), []string{"dns/dnssec-unsigned=low"}, "the zone example.com is not signed with DNSSEC"},
		{"unsigned zone of a root below it", "app.example.com", with("signed", false), []string{"dns/dnssec-unsigned=low"},
			"the zone example.com, which holds app.example.com, is not signed"},
		{"both", "example.com", with("caa", nil, "caa_at", "", "signed", false), []string{"dns/caa-missing=low", "dns/dnssec-unsigned=low"}, "example.com"},
		{"a root with no zone does not exist", "gone.example", with("zone", "", "caa", nil, "caa_at", "", "signed", false), nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture()
			f.add(posture(c.root, c.attrs))
			got := f.derive(t)
			wantSet(t, got, c.want...)
			for _, x := range got {
				if x.Target != c.root || x.Attrs["root"] != c.root || x.Attrs["zone"] != "example.com" {
					t.Errorf("finding = %+v, want target and root %s in zone example.com", x, c.root)
				}
				if !strings.Contains(x.Detail, c.detail) {
					t.Errorf("detail = %q, want it to contain %q", x.Detail, c.detail)
				}
				wantEvidence(t, x, refTo(kinds.DNSPosture, c.root))
			}
		})
	}
	t.Run("out of scope root", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		f.excl = []string{"example.com"}
		f.add(posture("example.com", with("signed", false)))
		wantSet(t, f.derive(t))
	})
}

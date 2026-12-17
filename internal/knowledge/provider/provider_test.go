package provider_test

import (
	"net/netip"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/provider"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func ip(s string) netip.Addr    { return netip.MustParseAddr(s) }

// CNAME suffix labels.
func TestCNAMESuffix(t *testing.T) {
	t.Parallel()
	db := provider.Default()
	for target, want := range map[string]provider.Match{
		"d111.cloudfront.net":       {Provider: "aws", Service: "CloudFront"},
		"mybucket.s3.amazonaws.com": {Provider: "aws", Service: "S3"},
		"foo.azurewebsites.net":     {Provider: "azure", Service: "App Service"},
		// Linode object storage is shared infrastructure, so a host on it is never dedicated.
		"acme.us-east-1.linodeobjects.com": {Provider: "linode", Service: "Object Storage"},
	} {
		e, ok := db.CNAMEEntry(target)
		if m := e.Match; !ok || m != want {
			t.Errorf("CNAMEEntry(%s) = %+v %v, want %+v", target, e.Match, ok, want)
		}
	}
	// Managed database endpoints are matched by service, not by the generic provider entry.
	for target, want := range map[string]provider.Match{
		"app.cluster-abc123.ap-southeast-2.rds.amazonaws.com": {Provider: "aws", Service: "RDS"},
		"app.abc123.us-east-1.rds.amazonaws.com":              {Provider: "aws", Service: "RDS"},
		"docs.cluster-abc123.us-east-1.docdb.amazonaws.com":   {Provider: "aws", Service: "DocumentDB"},
		"wh.abc123.us-west-2.redshift.amazonaws.com":          {Provider: "aws", Service: "Redshift"},
		"kv.abc123.0001.use1.cache.amazonaws.com":             {Provider: "aws", Service: "ElastiCache"},
		"app.postgres.database.azure.com":                     {Provider: "azure", Service: "Database for PostgreSQL"},
		"abc123.australia-southeast1.sql.goog":                {Provider: "gcp", Service: "Cloud SQL"},
	} {
		e, ok := db.CNAMEEntry(target)
		if !ok || e.Match != want || e.Class != provider.ClassDatabase {
			t.Errorf("CNAMEEntry(%s) = %+v class %q %v, want %+v class database", target, e.Match, e.Class, ok, want)
		}
	}
	// An Azure SQL server always resolves to a public gateway, so it is no database entry.
	if e, ok := db.CNAMEEntry("app.database.windows.net"); ok && e.Class == provider.ClassDatabase {
		t.Errorf("CNAMEEntry(app.database.windows.net) = %+v, class database", e)
	}
	for _, target := range []string{"mail.example.net", "notcloudfront.net", "cloudfront.net.evil.example"} {
		if e, ok := db.CNAMEEntry(target); ok {
			t.Errorf("CNAMEEntry(%s) matched %+v; suffixes match on label boundaries only", target, e.Match)
		}
	}
}

func TestClassify(t *testing.T) {
	t.Parallel()
	db := provider.Default()
	ranges := []provider.Range{
		{Prefix: pfx("203.0.113.0/24"), Provider: "aws", Service: "AMAZON", Region: "eu-west-1"},
		{Prefix: pfx("203.0.113.0/24"), Provider: "aws", Service: "EC2", Region: "eu-west-1"},
		{Prefix: pfx("198.51.100.0/24"), Provider: "aws", Service: "AMAZON", Region: "us-east-1"},
		{Prefix: pfx("198.51.100.0/24"), Provider: "aws", Service: "CLOUDFRONT", Region: "GLOBAL"},
		{Prefix: pfx("198.18.0.0/24"), Provider: "aws", Service: "AMAZON", Region: "us-east-1"},
		{Prefix: pfx("192.0.2.0/24"), Provider: "gcp", Service: "Google Cloud", Region: "europe-west1"},
	}
	cases := []struct {
		name  string
		addr  string
		owner provider.Owner
		want  provider.Result
	}{
		{"ec2 only is not shared", "203.0.113.5", provider.Owner{ASN: 16509, Holder: "AMAZON-02", Known: true},
			provider.Result{Known: true, Shared: false, Provider: "aws", Service: "EC2", Region: "eu-west-1", Evidence: "range"}},
		{"amazon superset only is shared, not labelled EC2", "198.18.0.5", provider.Owner{ASN: 16509, Known: true},
			provider.Result{Known: true, Shared: true, Provider: "aws", Region: "us-east-1", Evidence: "range"}},
		{"cloudfront range is shared, a cdn", "198.51.100.7", provider.Owner{ASN: 16509, Known: true},
			provider.Result{Known: true, Shared: true, Provider: "aws", Service: "CLOUDFRONT", Region: "GLOBAL", Evidence: "range", Class: provider.ClassCDN}},
		{"gcp is shared, no service discrimination", "192.0.2.9", provider.Owner{ASN: 15169, Known: true},
			provider.Result{Known: true, Shared: true, Provider: "gcp", Region: "europe-west1", Evidence: "range"}},
		{"cdn asn is shared and reports its class", "104.16.0.1", provider.Owner{ASN: 13335, Holder: "CLOUDFLARENET", Known: true},
			provider.Result{Known: true, Shared: true, Provider: "cloudflare", Evidence: "asn", Class: provider.ClassCDN}},
		{"azure asn fails closed", "20.0.0.1", provider.Owner{ASN: 8075, Holder: "MICROSOFT", Known: true},
			provider.Result{Known: true, Shared: true, Provider: "azure", Evidence: "asn", Class: "hyperscaler"}},
		{"hyperscaler address with no range data is shared", "54.0.0.1", provider.Owner{ASN: 16509, Known: true},
			provider.Result{Known: true, Shared: true, Provider: "aws", Evidence: "asn", Class: "hyperscaler"}},
		{"ordinary owner is known, not shared", "100.64.0.1", provider.Owner{ASN: 64500, Holder: "ACME-NET", Known: true},
			provider.Result{Known: true}},
		{"no owner and no range is unknown", "100.64.0.2", provider.Owner{}, provider.Result{}},
	}
	for _, c := range cases {
		got := db.Classify(ip(c.addr), c.owner, provider.NewRanges(ranges))
		if got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

// The index finds exactly the ranges a linear scan does, in the same order, so
// Classify's first-match result is unchanged.
func TestClassifyIndexMatchesLinearScan(t *testing.T) {
	t.Parallel()
	db := provider.Default()
	ranges := []provider.Range{
		{Prefix: pfx("203.0.112.0/22"), Provider: "aws", Service: "AMAZON"},
		{Prefix: pfx("203.0.113.0/24"), Provider: "aws", Service: "EC2"},
		{Prefix: pfx("203.0.113.128/25"), Provider: "aws", Service: "ROUTE53"},
		{Prefix: pfx("203.0.113.0/24"), Provider: "aws", Service: "CLOUDFRONT"},
		{Prefix: pfx("203.0.113.192/26"), Provider: "gcp"},
		{Prefix: pfx("203.0.113.200/32"), Provider: "aws", Service: "EC2"},
		{Prefix: pfx("2001:db8::/32"), Provider: "aws", Service: "AMAZON"},
		{Prefix: pfx("2001:db8:1::/48"), Provider: "aws", Service: "EC2"},
		{Prefix: pfx("2001:db8:1:2::/64"), Provider: "aws", Service: "S3"},
		{Prefix: pfx("2001:db8:ff::/48"), Provider: "gcp"},
		{Prefix: pfx("0.0.0.0/0"), Provider: "other"},
	}
	// Compare indexed range lookup against an independent linear selection of covering
	// ranges.
	linear := func(a netip.Addr, owner provider.Owner) provider.Result {
		var covering []provider.Range
		for _, r := range ranges {
			if r.Prefix.Contains(a) {
				covering = append(covering, r)
			}
		}
		return db.Classify(a, owner, provider.NewRanges(covering))
	}
	idx := provider.NewRanges(ranges)
	var addrs []netip.Addr
	for i := range 1024 {
		addrs = append(addrs, netip.AddrFrom4([4]byte{203, 0, byte(112 + i/256), byte(i)}))
	}
	for _, s := range []string{"2001:db8::1", "2001:db8:1::1", "2001:db8:1:2::1", "2001:db8:ff::9", "2001:db9::1", "::ffff:203.0.113.200", "8.8.8.8"} {
		addrs = append(addrs, ip(s))
	}
	owner := provider.Owner{ASN: 16509, Known: true}
	for _, a := range addrs {
		if got, want := db.Classify(a, owner, idx), linear(a.Unmap(), owner); got != want {
			t.Errorf("%s: indexed %+v, linear %+v", a, got, want)
		}
	}
	if got := db.Classify(ip("203.0.113.5"), provider.Owner{}, nil); got != (provider.Result{}) {
		t.Errorf("nil ranges: got %+v", got)
	}
}

// RDS, ELB and Global Accelerator names are customer-specific endpoints, and only a name below
// the suffix is one; a shared provider's names are not.
func TestDedicatedTo(t *testing.T) {
	t.Parallel()
	db := provider.Default()
	for target, want := range map[string]bool{
		"acme.c1abc.ap-southeast-2.rds.amazonaws.com":          true,
		"acme-123.ap-southeast-2.elb.amazonaws.com":            true,
		"dualstack.acme-123.ap-southeast-2.elb.amazonaws.com.": true,
		"A1B2C3.awsglobalaccelerator.com":                      true,
		"elb.amazonaws.com":                                    false, // the suffix itself
		"d111.cloudfront.net":                                  false,
		"acme.cache.amazonaws.com":                             false,
		"foo.azurewebsites.net":                                false,
	} {
		e, ok := db.CNAMEEntry(target)
		if !ok {
			t.Fatalf("CNAMEEntry(%q) matched nothing", target)
		}
		if got := e.DedicatedTo(target); got != want {
			t.Errorf("%s (%s): DedicatedTo = %v, want %v", target, e.Service, got, want)
		}
	}
}

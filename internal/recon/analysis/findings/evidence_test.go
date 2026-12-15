package findings_test

import (
	"cmp"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/store"
	"github.com/rafaelh/nyx/internal/threatdata/abusive"
	tdt "github.com/rafaelh/nyx/internal/threatdata/threatdatatest"
)

// refTo names the record of kind k with key.
func refTo(k kinds.Named, key string) kinds.Ref { return kinds.Ref{Kind: k.Name(), Key: key} }

// resolutionRef names the resolution record of a DNS answer, keyed as the kind keys it.
func resolutionRef(name, typ, value string) kinds.Ref {
	return refTo(kinds.Resolution, kinds.Resolution.Key(kinds.ResolutionAttrs{Name: name, Type: typ, Value: value}))
}

// obsRecord is the current record of an observation, under the key its kind gave it.
func obsRecord(o store.Obs) store.Record {
	return store.Record{Kind: o.Kind, Key: o.Key, Current: true, Attrs: o.Attrs, FirstSeen: "2026-11-01", LastSeen: "2026-11-01"}
}

// refSet is refs sorted and without repeats, so two lists compare as sets.
func refSet(refs []kinds.Ref) []kinds.Ref {
	out := slices.Clone(refs)
	slices.SortFunc(out, func(a, b kinds.Ref) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.Key, b.Key))
	})
	return slices.Compact(out)
}

// wantEvidence checks that the finding names exactly the records want, and at least one.
func wantEvidence(t *testing.T, f findings.Finding, want ...kinds.Ref) {
	t.Helper()
	if len(f.Evidence) == 0 {
		t.Errorf("%s has no evidence, want %v", f.Key(), refSet(want))
		return
	}
	if got, w := refSet(f.Evidence), refSet(want); !slices.Equal(got, w) {
		t.Errorf("%s evidence = %v\nwant %v", f.Key(), got, w)
	}
}

// everyFindingHasEvidence checks that no derived finding has an empty evidence list.
func everyFindingHasEvidence(t *testing.T, fs []findings.Finding) {
	t.Helper()
	for _, f := range fs {
		if len(f.Evidence) == 0 {
			t.Errorf("%s has no evidence", f.Key())
		}
	}
}

// findingsAt are the findings of category on target, failing the test when there are none.
func findingsAt(t *testing.T, fs []findings.Finding, category, target string) []findings.Finding {
	t.Helper()
	var out []findings.Finding
	for _, f := range fs {
		if f.Category == category && f.Target == target {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no %s finding on %s among %v", category, target, summarise(fs))
	}
	return out
}

// findingAt is the one finding of category on target.
func findingAt(t *testing.T, fs []findings.Finding, category, target string) findings.Finding {
	t.Helper()
	out := findingsAt(t, fs, category, target)
	if len(out) != 1 {
		t.Fatalf("%d %s findings on %s, want 1", len(out), category, target)
	}
	return out[0]
}

// A sensitive-path finding names the hits folded into it: both hits when two entries for one
// path share the finding.
func TestEvidence_SensitivePaths(t *testing.T) {
	t.Parallel()
	t.Run("one hit", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		f.host("www.example.com")
		f.add(rec("web_service", "https://www.example.com", "host", "www.example.com", "scheme", "https"))
		const key = "https://www.example.com|/.git/config"
		f.add(rec("sensitive_hit", key, "service", "https://www.example.com", "host", "www.example.com",
			"url", "https://www.example.com/.git/config", "path", "/.git/config", "status", 200.0, "size", 120.0, "signature", `\[core\]`, "hash", "x"))
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		// The web service only decides whether the hit is shown, so it is not evidence.
		wantEvidence(t, findingAt(t, got, findings.SensitivePaths, "https://www.example.com/.git/config"), refTo(kinds.SensitiveHit, key))
	})
	t.Run("two hits for one path", func(t *testing.T) {
		t.Parallel()
		low := config.SensitivePath{Path: "/.env", Signature: "A", Status: 200, Severity: "low"}
		high := config.SensitivePath{Path: "/.env", Signature: "B", Status: 200, Severity: "high"}
		f := newFixture()
		f.host("www.example.com")
		f.add(rec("web_service", "https://www.example.com", "host", "www.example.com", "scheme", "https"))
		f.set.SensitivePathEntries = []config.SensitivePath{low, high}
		var want []kinds.Ref
		for _, e := range []config.SensitivePath{low, high} {
			key := "https://www.example.com|/.env|" + e.Hash()
			f.add(rec("sensitive_hit", key, "service", "https://www.example.com", "host", "www.example.com",
				"url", "https://www.example.com/.env", "path", "/.env", "status", 200.0, "size", 10.0, "signature", e.Signature, "hash", e.Hash()))
			want = append(want, refTo(kinds.SensitiveHit, key))
		}
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		wantEvidence(t, findingAt(t, got, findings.SensitivePaths, "https://www.example.com/.env"), want...)
	})
}

// Every web-posture finding of a service names that service's web_posture record.
func TestEvidence_WebPosture(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("www.example.com", "203.0.113.5")
	f.host("ls.example.com", "203.0.113.6")
	f.posture("https://www.example.com", "www.example.com", "hsts", false, "cookies_no_secure", "sid",
		"version_disclosure", "nginx/1.25.3")
	f.posture("https://ls.example.com", "ls.example.com", "hsts", true, "directory_listing", true)
	got := f.derive(t)
	everyFindingHasEvidence(t, got)
	www := findingsAt(t, got, findings.WebPosture, "https://www.example.com")
	if len(www) != 3 {
		t.Errorf("www findings = %v, want missing-hsts, insecure-session and version-disclosure", summarise(www))
	}
	for _, x := range www {
		wantEvidence(t, x, refTo(kinds.WebPosture, "https://www.example.com"))
	}
	wantEvidence(t, findingAt(t, got, findings.WebPosture, "https://ls.example.com"), refTo(kinds.WebPosture, "https://ls.example.com"))
}

// A certificate finding names the web service whose TLS attributes it reads.
func TestEvidence_Certificates(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("old.example.com")
	f.host("self.example.com")
	f.add(rec("web_service", "https://old.example.com", "host", "old.example.com", "scheme", "https", "tls_expiry", "2026-10-31",
		"tls_subject", "CN=old.example.com", "tls_issuer", "CN=Test CA"))
	f.add(rec("web_service", "https://self.example.com", "host", "self.example.com", "scheme", "https", "tls_expiry", "2030-01-01",
		"tls_self_signed", true, "tls_version", "TLS 1.0", "tls_subject", "CN=self.example.com", "tls_issuer", "CN=self.example.com"))
	got := f.derive(t)
	everyFindingHasEvidence(t, got)
	wantEvidence(t, findingAt(t, got, findings.Certificates, "https://old.example.com"), refTo(kinds.WebService, "https://old.example.com"))
	wantEvidence(t, findingAt(t, got, findings.Certificates, "https://self.example.com"), refTo(kinds.WebService, "https://self.example.com"))
}

// A storage exposure names the storage record that shows the bucket exists and whether it lists,
// and, when an object makes it public, the storage_object record that shows the object is
// public. References that attribute the bucket only label it, so they are not evidence.
func TestEvidence_Storage(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("static.example.com")
	f.cname("static.example.com", "acme-assets.s3.amazonaws.com")
	f.host("media.example.com")
	f.cname("media.example.com", "acme-media.s3.amazonaws.com")
	f.add(storageRec("s3", "acme-assets", "", "exists", true, "listable", true))
	f.add(storageRec("s3", "acme-media", "", "exists", true, "listable", false))
	f.add(rec("storage_object", "s3|acme-media/a.png", "bucket", cloudstorage.Key("s3", "acme-media", ""), "public", true))
	f.add(storageRec("gcs", "example-dev", "", "exists", true, "listable", false)) // nothing references it
	f.add(rec("storage_object", "gcs|example-dev/x", "bucket", cloudstorage.Key("gcs", "example-dev", ""), "public", true))
	got := f.derive(t)
	everyFindingHasEvidence(t, got)
	wantEvidence(t, findingAt(t, got, findings.Storage, "https://s3.amazonaws.com/acme-assets"),
		refTo(kinds.Storage, cloudstorage.Key("s3", "acme-assets", "")))
	wantEvidence(t, findingAt(t, got, findings.Storage, "https://s3.amazonaws.com/acme-media"),
		refTo(kinds.Storage, cloudstorage.Key("s3", "acme-media", "")), refTo(kinds.StorageObject, "s3|acme-media/a.png"))
	unattributed := findingAt(t, got, findings.StorageUnattributed, cloudstorage.Ref{Provider: "gcs", Name: "example-dev"}.URL(""))
	wantEvidence(t, unattributed, refTo(kinds.Storage, cloudstorage.Key("gcs", "example-dev", "")), refTo(kinds.StorageObject, "gcs|example-dev/x"))
}

// Every email finding of a root names the root's email_posture record.
func TestEvidence_Email(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.add(rec("email_posture", "example.com", "mx", "", "spf", "", "spf_records", 0.0, "dmarc", "", "mta_sts", "absent"))
	got := f.derive(t)
	everyFindingHasEvidence(t, got)
	email := findingsAt(t, got, findings.Email, "example.com")
	if len(email) < 3 {
		t.Errorf("email findings = %v, want spf-missing, dmarc-missing, no-mx-spf and mta-sts-missing", summarise(email))
	}
	for _, x := range email {
		wantEvidence(t, x, refTo(kinds.EmailPosture, "example.com"))
	}
}

// A risky-port finding names the open_port record nyx made, the reported_port record a third
// party gave, or both when both report the port.
func TestEvidence_Ports(t *testing.T) {
	t.Parallel()
	open := func(ip string) store.Obs {
		return kinds.OpenPort.Obs(kinds.OpenPortAttrs{IP: ip, Port: 3389})
	}
	reported := func(ip string) store.Obs {
		return kinds.ReportedPort.Obs(kinds.ReportedPortAttrs{IP: ip, Port: 3389, Banner: "rdp", LastSeen: "2026-10-30"})
	}
	f := newFixture()
	ownOnly, reportedOnly, both := open("198.51.100.5"), reported("198.51.100.6"), []store.Obs{open("198.51.100.7"), reported("198.51.100.7")}
	for _, o := range append([]store.Obs{ownOnly, reportedOnly}, both...) {
		f.add(obsRecord(o))
	}
	got := f.derive(t)
	everyFindingHasEvidence(t, got)
	wantEvidence(t, findingAt(t, got, findings.Ports, "198.51.100.5:3389"), refTo(kinds.OpenPort, ownOnly.Key))
	wantEvidence(t, findingAt(t, got, findings.Ports, "198.51.100.6:3389"), refTo(kinds.ReportedPort, reportedOnly.Key))
	wantEvidence(t, findingAt(t, got, findings.Ports, "198.51.100.7:3389"),
		refTo(kinds.OpenPort, both[0].Key), refTo(kinds.ReportedPort, both[1].Key))
}

// An end-of-life finding names the record whose technologies or banner gave its product and
// version.
func TestEvidence_EOLSoftware(t *testing.T) {
	t.Parallel()
	const proftpd = `220 ProFTPD 1.3.5e Server (ProFTPD)`
	// product is the end-of-life finding for the product on target.
	product := func(t *testing.T, fs []findings.Finding, target, name string) findings.Finding {
		t.Helper()
		for _, x := range findingsAt(t, fs, findings.EOLSoftware, target) {
			if x.Attrs["product"] == name {
				return x
			}
		}
		t.Fatalf("no %s finding on %s among %v", name, target, summarise(fs))
		return findings.Finding{}
	}
	t.Run("web technologies", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		f.host("www.example.com", "203.0.113.5")
		f.eolService("www.example.com", "Nginx:1.18.0;PHP:5.6.40")
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		for _, name := range []string{"Nginx", "PHP"} {
			wantEvidence(t, product(t, got, "https://www.example.com", name), refTo(kinds.WebService, "https://www.example.com"))
		}
	})
	t.Run("nyx's banner", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		o := kinds.OpenPort.Obs(kinds.OpenPortAttrs{IP: "198.51.100.5", Port: 21, Banner: proftpd})
		f.add(obsRecord(o))
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		wantEvidence(t, product(t, got, "198.51.100.5:21", "ProFTPD"), refTo(kinds.OpenPort, o.Key))
	})
	t.Run("a third party's banner", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		r := kinds.ReportedPort.Obs(kinds.ReportedPortAttrs{IP: "198.51.100.5", Port: 21, Banner: proftpd, LastSeen: "2026-10-30"})
		f.add(obsRecord(r))
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		wantEvidence(t, product(t, got, "198.51.100.5:21", "ProFTPD"), refTo(kinds.ReportedPort, r.Key))
	})
	t.Run("nyx's banner names no version", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		o := kinds.OpenPort.Obs(kinds.OpenPortAttrs{IP: "198.51.100.5", Port: 21})
		r := kinds.ReportedPort.Obs(kinds.ReportedPortAttrs{IP: "198.51.100.5", Port: 21, Banner: proftpd, LastSeen: "2026-10-30"})
		f.add(obsRecord(o))
		f.add(obsRecord(r))
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		wantEvidence(t, product(t, got, "198.51.100.5:21", "ProFTPD"), refTo(kinds.ReportedPort, r.Key))
	})
	t.Run("both banners name the version", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		o := kinds.OpenPort.Obs(kinds.OpenPortAttrs{IP: "198.51.100.5", Port: 21, Banner: proftpd})
		r := kinds.ReportedPort.Obs(kinds.ReportedPortAttrs{IP: "198.51.100.5", Port: 21, Banner: proftpd, LastSeen: "2026-10-30"})
		f.add(obsRecord(o))
		f.add(obsRecord(r))
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		// nyx's own banner gives the version, so the third party's report is not read.
		wantEvidence(t, product(t, got, "198.51.100.5:21", "ProFTPD"), refTo(kinds.OpenPort, o.Key))
	})
}

// An origin exposure names the origin check, the historical address that made the address a
// candidate and the fronted host's probe that the check is compared with.
func TestEvidence_OriginExposure(t *testing.T) {
	t.Parallel()
	const (
		host  = "www.example.com"
		addr  = "198.51.100.10" // in a netblock: its owner is known and it may be contacted
		probe = "https://www.example.com"
	)
	hist := kinds.HistoricalAddress.Obs(kinds.HistoricalAddressAttrs{Host: host, Type: "A", Addr: addr, LastSeen: "2026-01-01"})
	world := func() *fixture {
		f := newFixture()
		f.host(host, "203.0.113.1")
		f.cname(host, "d1.cloudfront.net")
		f.add(rec("web_service", probe, "url", probe, "host", host, "scheme", "https", "port", 443.0, "status", 200.0, "title", "Acme Portal"))
		f.add(obsRecord(hist))
		return f
	}
	checked := func(status int, title string) store.Obs {
		return kinds.OriginCheck.Obs(kinds.OriginCheckAttrs{Host: host, Addr: addr, Scheme: "https", Status: status, Title: title})
	}
	for _, tc := range []struct {
		name, typ string
		check     store.Obs
	}{
		{"confirmed", "confirmed", checked(200, "Acme Portal")},
		{"checked, not confirmed", "possible", checked(404, "Not Here")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := world()
			f.add(obsRecord(tc.check))
			got := f.derive(t)
			everyFindingHasEvidence(t, got)
			x := findingAt(t, got, findings.OriginExposure, host+" -> "+addr)
			if x.Type != tc.typ {
				t.Errorf("type = %q, want %q", x.Type, tc.typ)
			}
			wantEvidence(t, x, refTo(kinds.OriginCheck, tc.check.Key), refTo(kinds.HistoricalAddress, hist.Key), refTo(kinds.WebService, probe))
		})
	}
	// Before the check, the finding still names the history that made the address a candidate.
	t.Run("not checked yet", func(t *testing.T) {
		t.Parallel()
		got := world().derive(t)
		everyFindingHasEvidence(t, got)
		x := findingAt(t, got, findings.OriginExposure, host+" -> "+addr)
		if !slices.Contains(x.Evidence, refTo(kinds.HistoricalAddress, hist.Key)) {
			t.Errorf("evidence = %v, want it to name %s", x.Evidence, hist.Key)
		}
		for _, r := range x.Evidence {
			if r.Kind == kinds.OriginCheck.Name() {
				t.Errorf("evidence names an origin check that does not exist: %v", r)
			}
		}
	})
}

// A takeover finding names the records of each kind of evidence folded into it.
func TestEvidence_Takeovers(t *testing.T) {
	t.Parallel()
	t.Run("dns", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		f.host("shop.example.com")
		f.cname("shop.example.com", "shop.edge.example.com")
		f.cname("shop.edge.example.com", "acme.cloudapp.net")
		f.add(rec("unresolved", "shop.example.com", "rcode", "NXDOMAIN"))
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		x := findingAt(t, got, findings.Takeover, "shop.example.com")
		if x.Type != "dns-nxdomain" {
			t.Errorf("type = %q, want dns-nxdomain", x.Type)
		}
		wantEvidence(t, x, refTo(kinds.Unresolved, "shop.example.com"),
			resolutionRef("shop.example.com", "CNAME", "shop.edge.example.com"),
			resolutionRef("shop.edge.example.com", "CNAME", "acme.cloudapp.net"))
	})
	t.Run("http", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		f.host("app.example.com", "203.0.113.7")
		f.cname("app.example.com", "acme.herokuapp.com")
		f.add(rec("web_service", "https://app.example.com", "host", "app.example.com", "scheme", "https"))
		f.add(rec("takeover_http", "https://app.example.com", "host", "app.example.com", "service", "https://app.example.com",
			"url", "https://app.example.com/", "status", 404.0))
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		x := findingAt(t, got, findings.Takeover, "app.example.com")
		if x.Type != "http-fingerprint" {
			t.Errorf("type = %q, want http-fingerprint", x.Type)
		}
		wantEvidence(t, x, refTo(kinds.TakeoverHTTP, "https://app.example.com"))
	})
	t.Run("missing buckets an alias names", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		f.host("www.example.com")
		f.cname("www.example.com", "b-lost.s3.amazonaws.com")
		f.cname("www.example.com", "a-lost.s3.amazonaws.com")
		f.add(storageRec("s3", "a-lost", "", "exists", false))
		f.add(storageRec("s3", "b-lost", "", "exists", false))
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		wantEvidence(t, findingAt(t, got, findings.Takeover, "www.example.com"),
			refTo(kinds.Storage, cloudstorage.Key("s3", "a-lost", "")), refTo(kinds.Storage, cloudstorage.Key("s3", "b-lost", "")))
	})
	t.Run("missing account an alias names", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		f.host("files.example.com")
		f.cname("files.example.com", "acctone.blob.core.windows.net")
		f.add(rec("unresolved", "files.example.com", "rcode", "NODATA")) // not a dangling alias: the account is claimable
		f.add(rec("storage_account", "acctone", "exists", false))
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		x := findingAt(t, got, findings.Takeover, "files.example.com")
		if x.Type != "storage-missing" {
			t.Errorf("type = %q, want storage-missing", x.Type)
		}
		wantEvidence(t, x, refTo(kinds.StorageAccount, "acctone"))
	})
	t.Run("missing bucket a page links to", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		f.host("www.example.com")
		f.add(storageRec("s3", "lost-bucket", "", "exists", false))
		f.add(rec("storage_ref", "https://www.example.com/|a", "provider", "s3", "name", "lost-bucket", "container", "", "object", "x.js",
			"page", "https://www.example.com/", "page_host", "www.example.com", "via", "link"))
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		wantEvidence(t, findingAt(t, got, findings.Takeover, "s3:lost-bucket"), refTo(kinds.Storage, cloudstorage.Key("s3", "lost-bucket", "")))
	})
	t.Run("dns and storage evidence in one finding", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		f.host("files.example.com")
		f.cname("files.example.com", "acctone.blob.core.windows.net")
		f.add(rec("unresolved", "files.example.com", "rcode", "NXDOMAIN"))
		f.add(rec("storage_account", "acctone", "exists", false))
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		x := findingAt(t, got, findings.Takeover, "files.example.com")
		if x.Type != "dns-nxdomain;storage-missing" {
			t.Errorf("type = %q, want dns-nxdomain;storage-missing", x.Type)
		}
		wantEvidence(t, x, refTo(kinds.Unresolved, "files.example.com"),
			resolutionRef("files.example.com", "CNAME", "acctone.blob.core.windows.net"), refTo(kinds.StorageAccount, "acctone"))
	})
	t.Run("dangling alias", func(t *testing.T) {
		t.Parallel()
		f := newFixture()
		f.host("blog.example.com")
		f.cname("blog.example.com", "blog.edge.example.com")
		f.cname("blog.edge.example.com", "acme.cloudfront.net")
		f.add(rec("unresolved", "blog.example.com", "rcode", "NXDOMAIN"))
		got := f.derive(t)
		everyFindingHasEvidence(t, got)
		x := findingAt(t, got, findings.Takeover, "blog.example.com")
		if x.Type != "dangling-alias" {
			t.Errorf("type = %q, want dangling-alias", x.Type)
		}
		wantEvidence(t, x, refTo(kinds.Unresolved, "blog.example.com"),
			resolutionRef("blog.example.com", "CNAME", "blog.edge.example.com"),
			resolutionRef("blog.edge.example.com", "CNAME", "acme.cloudfront.net"))
	})
}

// An abusive-network finding names the address's ip record, or the resolutions that gave the
// address when it has none, and for an AS match the record that gave the AS.
func TestEvidence_AbusiveNetworks(t *testing.T) {
	t.Parallel()
	// resolved adds a current in-scope name resolving to addr, with its resolution record.
	resolved := func(w *abusiveWorld, name, addr string) kinds.Ref {
		w.host(name, addr)
		r := resolutionRef(name, "A", addr)
		w.recs[r.Kind] = append(w.recs[r.Kind], rec(r.Kind, r.Key, "name", name, "type", "A", "value", addr))
		return r
	}
	t.Run("ipapi.is", func(t *testing.T) {
		t.Parallel()
		w := newAbusiveWorld()
		w.snap = snapshotOf(
			[]abusive.NetworkEntry{netEntry(1, "203.0.113.0", "203.0.113.255", "High", 80, "Net Org", "hosting")},
			[]abusive.ASNEntry{{Rank: 2, ASN: 64050, ScoreTag: "Very High", AbuseScore: 100, Org: "Bad AS", OrgType: "hosting"}})
		// A network match on an address two names resolve to, whose AS is not listed.
		netA, netB := resolved(w, "a.example.com", "203.0.113.17"), resolved(w, "b.example.com", "203.0.113.17")
		w.owner("203.0.113.17", 64999)
		// A network match on an address with an ip record.
		resolved(w, "ip.example.com", "203.0.113.20")
		w.ipRec("203.0.113.20", "resolve")
		// An AS match from ip_owner, with and without a network match.
		asOnly := resolved(w, "as.example.com", "192.0.2.9")
		w.owner("192.0.2.9", 64050)
		both := resolved(w, "both.example.com", "203.0.113.5")
		w.owner("203.0.113.5", 64050)
		// An AS match from the netblock_owner of an address inside a netblock.
		w.ipRec("198.51.100.5", "rdns")
		w.netblockOwner("198.51.100.0/24", 64050)

		fs := derive(w.input(t))
		everyFindingHasEvidence(t, fs)
		got := w.derive(t)
		for _, tc := range []struct {
			addr, typ string
			want      []kinds.Ref
		}{
			{"203.0.113.17", "network", []kinds.Ref{netA, netB}},
			{"203.0.113.20", "network", []kinds.Ref{refTo(kinds.IP, "203.0.113.20")}},
			{"192.0.2.9", "asn", []kinds.Ref{asOnly, refTo(kinds.IPOwner, "192.0.2.9")}},
			{"203.0.113.5", "network", []kinds.Ref{both, refTo(kinds.IPOwner, "203.0.113.5")}},
			{"198.51.100.5", "asn", []kinds.Ref{refTo(kinds.IP, "198.51.100.5"), refTo(kinds.NetblockOwner, "198.51.100.0/24")}},
		} {
			x, ok := got[tc.addr]
			if !ok {
				t.Errorf("no finding on %s", tc.addr)
				continue
			}
			if x.Type != tc.typ {
				t.Errorf("%s type = %q, want %q", tc.addr, x.Type, tc.typ)
			}
			wantEvidence(t, x, tc.want...)
		}
	})
	t.Run("Spamhaus", func(t *testing.T) {
		t.Parallel()
		w := newAbusiveWorld()
		w.drop = dropListsOf(t, []string{tdt.NetRow("203.0.113.0/24", "SBL1", "arin")}, nil,
			[]string{tdt.ASNRow(64500, "BAD-AS", "RU", "bad.example", "ripencc")})
		net := resolved(w, "app.example.com", "203.0.113.17")
		w.owner("203.0.113.17", 64501)
		as := resolved(w, "as.example.com", "192.0.2.9")
		w.owner("192.0.2.9", 64500)

		fs := derive(w.input(t))
		everyFindingHasEvidence(t, fs)
		got := w.derive(t)
		if x, ok := got["203.0.113.17"]; !ok || x.Type != "drop-network" {
			t.Errorf("203.0.113.17 = %+v (found %v), want drop-network", x, ok)
		} else {
			wantEvidence(t, x, net)
		}
		if x, ok := got["192.0.2.9"]; !ok || x.Type != "drop-asn" {
			t.Errorf("192.0.2.9 = %+v (found %v), want drop-asn", x, ok)
		} else {
			wantEvidence(t, x, as, refTo(kinds.IPOwner, "192.0.2.9"))
		}
	})
}

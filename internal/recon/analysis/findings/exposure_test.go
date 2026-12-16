package findings_test

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// rdsChain records db.example.com as an alias of an Aurora cluster endpoint, through its instance
// endpoint and EC2 name, as AWS answers for a publicly accessible instance; the name resolves to
// addrs.
func rdsChain(f *fixture, addrs ...string) {
	f.cname("db.example.com", "app.cluster-abc123.ap-southeast-2.rds.amazonaws.com")
	f.cname("app.cluster-abc123.ap-southeast-2.rds.amazonaws.com", "app-1.abc123.ap-southeast-2.rds.amazonaws.com")
	f.cname("app-1.abc123.ap-southeast-2.rds.amazonaws.com", "ec2-203-0-113-10.ap-southeast-2.compute.amazonaws.com")
	f.host("db.example.com", addrs...)
}

// deriveDocPublic derives the fixture's findings, taking the documentation ranges as public as a
// test's egress does.
func deriveDocPublic(t *testing.T, f *fixture) []findings.Finding {
	t.Helper()
	in := f.input(t)
	in.Public = docPublic
	return findings.Derive(in)
}

// A public address at the end of a chain through a managed database endpoint is one high finding,
// with the endpoint, the public addresses and the answers that show them.
func TestPublicDatabase(t *testing.T) {
	t.Parallel()
	f := newFixture()
	rdsChain(f, "203.0.113.10")
	got := deriveDocPublic(t, f)
	wantSet(t, got, "exposure/public-database=high")
	x := got[0]
	if x.Target != "db.example.com" || x.Key() != "exposure|public-database|db.example.com" {
		t.Errorf("target %q, key %q", x.Target, x.Key())
	}
	for k, want := range map[string]string{
		"hostname": "db.example.com", "provider": "aws", "service": "RDS",
		"cname": "app.cluster-abc123.ap-southeast-2.rds.amazonaws.com",
	} {
		if x.Attrs[k] != want {
			t.Errorf("%s = %v, want %q", k, x.Attrs[k], want)
		}
	}
	if a, _ := x.Attrs["addresses"].([]string); !slices.Equal(a, []string{"203.0.113.10"}) {
		t.Errorf("addresses = %v", x.Attrs["addresses"])
	}
	want := []kinds.Ref{
		kinds.RefTo(kinds.Resolution, "db.example.com|A|203.0.113.10"),
		kinds.RefTo(kinds.Resolution, "db.example.com|CNAME|app.cluster-abc123.ap-southeast-2.rds.amazonaws.com"),
	}
	for _, r := range want {
		if !slices.Contains(x.Evidence, r) {
			t.Errorf("evidence %v lacks %v", x.Evidence, r)
		}
	}
	if x.FoundText() != "public RDS database db.example.com" {
		t.Errorf("found text = %q", x.FoundText())
	}
}

// A chain ending at a private address is a database that is not publicly accessible: no finding.
// Of a name with both, only the public addresses are listed.
func TestPublicDatabase_PrivateAddress(t *testing.T) {
	t.Parallel()
	f := newFixture()
	rdsChain(f, "10.0.1.20")
	wantSet(t, deriveDocPublic(t, f))

	f = newFixture()
	rdsChain(f, "10.0.1.20", "203.0.113.10")
	got := deriveDocPublic(t, f)
	wantSet(t, got, "exposure/public-database=high")
	if a, _ := got[0].Attrs["addresses"].([]string); !slices.Equal(a, []string{"203.0.113.10"}) {
		t.Errorf("addresses = %v, want the public one only", got[0].Attrs["addresses"])
	}
}

// Without a database endpoint on the chain, or with the name excluded or unresolved, there is no
// finding.
func TestPublicDatabase_NotADatabase(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.cname("app.example.com", "web-123.ap-southeast-2.elb.amazonaws.com")
	f.host("app.example.com", "203.0.113.11")
	wantSet(t, deriveDocPublic(t, f))

	f = newFixture()
	rdsChain(f, "203.0.113.10")
	f.excl = []string{"db.example.com"}
	wantSet(t, deriveDocPublic(t, f))

	f = newFixture()
	rdsChain(f) // no address
	wantSet(t, deriveDocPublic(t, f))
}

// The other managed database services are recognised too, by their endpoint suffixes.
func TestPublicDatabase_Services(t *testing.T) {
	t.Parallel()
	for endpoint, service := range map[string]string{
		"wh.abc123.us-west-2.redshift.amazonaws.com":        "Redshift",
		"docs.cluster-abc123.us-east-1.docdb.amazonaws.com": "DocumentDB",
		"kv.abc123.0001.use1.cache.amazonaws.com":           "ElastiCache",
		"app.postgres.database.azure.com":                   "Database for PostgreSQL",
		"app.mysql.database.azure.com":                      "Database for MySQL",
		"abc123.australia-southeast1.sql.goog":              "Cloud SQL",
	} {
		f := newFixture()
		f.cname("db.example.com", endpoint)
		f.host("db.example.com", "203.0.113.10")
		got := deriveDocPublic(t, f)
		if len(got) != 1 || got[0].Type != "public-database" || got[0].Attrs["service"] != service {
			t.Errorf("%s: findings = %v, want one public-database for %s", endpoint, summarise(got), service)
		}
	}
}

// A named host with a non-production word in its name that answers HTTP 200 is one low exposure,
// whatever its other services answered, with the services that answered as its evidence.
func TestNonProduction(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.host("uat2-portal.example.com", "203.0.113.10")
	f.service("https://uat2-portal.example.com", "uat2-portal.example.com", 200)
	f.service("https://uat2-portal.example.com:8443", "uat2-portal.example.com", 200)
	f.service("http://uat2-portal.example.com", "uat2-portal.example.com", 301)
	got := f.derive(t)
	wantSet(t, got, "exposure/non-production=low")
	if len(got) != 1 {
		return
	}
	x := got[0]
	if x.Key() != "exposure|non-production|uat2-portal.example.com" || x.Attrs["hostname"] != "uat2-portal.example.com" {
		t.Errorf("key %q, attrs %v", x.Key(), x.Attrs)
	}
	if want := `uat2-portal.example.com has the non-production word "uat" in its name and answers HTTP 200 from the internet at https://uat2-portal.example.com, https://uat2-portal.example.com:8443. Test and staging systems often run debug or development settings, test accounts or older builds; check whether it should be public`; x.Detail != want {
		t.Errorf("detail = %q, want %q", x.Detail, want)
	}
	want := []kinds.Ref{
		{Kind: "web_service", Key: "https://uat2-portal.example.com"},
		{Kind: "web_service", Key: "https://uat2-portal.example.com:8443"},
	}
	if !slices.Equal(x.Evidence, want) {
		t.Errorf("evidence = %v, want %v", x.Evidence, want)
	}
}

// Only a named host with a non-production word that served a page with HTTP 200 qualifies.
func TestNonProduction_Not(t *testing.T) {
	t.Parallel()
	for name, mod := range map[string]func(*fixture){
		"a production name": func(f *fixture) {
			f.host("portal.example.com", "203.0.113.10")
			f.service("https://portal.example.com", "portal.example.com", 200)
		},
		"a word inside a longer one": func(f *fixture) {
			f.host("developer.example.com", "203.0.113.10")
			f.service("https://developer.example.com", "developer.example.com", 200)
		},
		"a redirect to sign in": func(f *fixture) {
			f.host("qa.example.com", "203.0.113.10")
			f.service("https://qa.example.com", "qa.example.com", 302)
		},
		"forbidden": func(f *fixture) {
			f.host("qa.example.com", "203.0.113.10")
			f.service("https://qa.example.com", "qa.example.com", 403)
		},
		"a bot challenge": func(f *fixture) {
			f.host("qa.example.com", "203.0.113.10")
			f.service("https://qa.example.com", "qa.example.com", 200, "challenge", "cloudflare")
		},
		"the service is gone": func(f *fixture) {
			f.host("qa.example.com", "203.0.113.10")
			f.service("https://qa.example.com", "qa.example.com", 200)
			f.recs["web_service"][0].Current = false
		},
		"a name only through a wildcard": func(f *fixture) {
			f.wildcard("w.example.com", "203.0.113.20")
			f.host("dev.w.example.com", "203.0.113.20")
			f.service("https://dev.w.example.com", "dev.w.example.com", 200)
		},
	} {
		f := newFixture()
		mod(f)
		for _, x := range f.derive(t) {
			if x.Type == "non-production" {
				t.Errorf("%s: unexpected %v", name, x)
			}
		}
	}
}

package procedures_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// runRoot runs a passive engagement for example.com.
func runRoot(t *testing.T, w *world, extra ...string) {
	t.Helper()
	if code := w.run(rootArgs(extra)...); code != 0 {
		t.Fatalf("exit %d\n%s", code, w.h.Stdout.String())
	}
}

// runRootPartial checks exit 7 and verifies the failed procedure/count after partial output is
// written.
func runRootPartial(t *testing.T, w *world, procedure string, n int, extra ...string) clitest.Failure {
	t.Helper()
	return partialFailed(w.h, w.run(rootArgs(extra)...), procedure, n)
}

func rootArgs(extra []string) []string {
	args := append([]string{"--passive"}, extra...)
	if !slices.Contains(extra, "-e") { // a run of an existing engagement takes no inputs
		args = append(args, "example.com")
	}
	return args
}

func resolutionRow(w *world, name, typ string) map[string]string {
	for _, r := range w.table(clitest.Engagement, "resolutions.csv") {
		if r["name"] == name && r["type"] == typ {
			return r
		}
	}
	return nil
}

// NS, SOA, TXT and CAA answers are resolutions.csv rows in the stated formats.
func TestDNSRoot_RecordFormats(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.NS("example.com", "ns1.dns-host.test")
	w.dns.SOA("example.com", "ns1.dns-host.test", `john\.doe.example.com`)
	w.dns.TXT("example.com", "some=text")
	w.dns.CAA("example.com", 0, "issue", "letsencrypt.org")
	w.dns.CAA("example.com", 128, "iodef", "mailto:security@example.com")
	runRoot(t, w)

	rows := w.table(clitest.Engagement, "resolutions.csv")
	got := map[string]bool{}
	for _, r := range rows {
		if r["name"] == "example.com" && r["source"] == "resolve" {
			got[r["type"]+"|"+r["value"]] = true
		}
	}
	for _, want := range []string{
		"NS|ns1.dns-host.test",
		"SOA|ns1.dns-host.test john.doe@example.com",
		"TXT|some=text",
		`CAA|0 issue "letsencrypt.org"`,
		`CAA|128 iodef "mailto:security@example.com"`,
	} {
		if !got[want] {
			t.Errorf("resolutions.csv lacks %q:\n%s", want, w.file(clitest.Engagement, "resolutions.csv"))
		}
	}
}

// The first unescaped dot of the mailbox is the @; only that one.
func TestDNSRoot_SOAMailbox(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ rname, want string }{
		{"hostmaster.example.com", "hostmaster@example.com"},
		{`a\.b\.c.dept.example.com`, "a.b.c@dept.example.com"},
	} {
		t.Run(c.rname, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.dns.SOA("example.com", "ns1.dns-host.test", c.rname)
			runRoot(t, w)
			r := resolutionRow(w, "example.com", "SOA")
			if r == nil || r["value"] != "ns1.dns-host.test "+c.want {
				t.Errorf("SOA mailbox %q: row %v, want %q", c.rname, r, c.want)
			}
		})
	}
}

// Internal name servers become normal host discoveries; external ones remain third parties.
func TestDNSRoot_NameServers(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.NS("example.com", "ns1.example.com")
	w.dns.NS("example.com", "ns1.cloudflare.com")
	w.dns.NS("example.com", "ns1.unknown-dns.test")
	w.dns.SOA("example.com", "ns2.example.com", "hostmaster.example.com")
	w.dns.A("ns1.example.com", "203.0.113.11")
	w.dns.A("ns2.example.com", "203.0.113.12")
	w.owner("203.0.113.11", 64500, "ACME-NET")
	w.owner("203.0.113.12", 64500, "ACME-NET")
	w.dns.A("ns1.cloudflare.com", "203.0.113.99")
	runRoot(t, w)

	subs := w.lines(clitest.Engagement, "subdomains.txt")
	for _, h := range []string{"ns1.example.com", "ns2.example.com"} {
		if !slices.Contains(subs, h) {
			t.Errorf("in-scope target %s is not a hostname: %v", h, subs)
		}
		if !slices.Contains(w.probed(), h) {
			t.Errorf("%s was not offered for probing: %v", h, w.probed())
		}
		if r := resolutionRow(w, h, "A"); r == nil {
			t.Errorf("%s was not resolved", h)
		}
	}
	if ip := clitest.Find(w.table(clitest.Engagement, "ips.csv"), "ip", "203.0.113.11"); ip == nil || ip["port_eligible"] != "true" {
		t.Errorf("an in-scope name server's address is port-checked like any other: %v", ip)
	}

	tp := w.table(clitest.Engagement, "third-parties.csv")
	if len(tp) != 2 {
		t.Fatalf("third-parties.csv = %s", w.file(clitest.Engagement, "third-parties.csv"))
	}
	cf := clitest.Find(tp, "domain", "cloudflare.com")
	if cf == nil || cf["mechanism"] != "ns" || cf["provider"] != "Cloudflare" || cf["root"] != "example.com" || cf["depth"] != "0" {
		t.Errorf("cloudflare row = %v", cf)
	}
	unk := clitest.Find(tp, "domain", "unknown-dns.test")
	if unk == nil || unk["mechanism"] != "ns" || unk["provider"] != "" {
		t.Errorf("a name server of unknown provider is recorded by domain: %v", unk)
	}
	for _, r := range w.table(clitest.Engagement, "candidates.csv") {
		if strings.Contains(r["value"], "cloudflare") || strings.Contains(r["value"], "unknown-dns") {
			t.Errorf("an out-of-scope name server became a candidate: %v", r)
		}
	}
	// External server addresses support ownership checks only; known managed providers need
	// no address lookup.
	for _, n := range []string{"ns1.cloudflare.com", "ns1.unknown-dns.test"} {
		if r := resolutionRow(w, n, "A"); r != nil {
			t.Errorf("out-of-scope %s was resolved: %v", n, r)
		}
		if slices.Contains(w.lines(clitest.Engagement, "subdomains.txt"), n) {
			t.Errorf("out-of-scope %s is a hostname", n)
		}
	}
	if c := w.dns.Count("ns1.cloudflare.com", "A") + w.dns.Count("ns1.cloudflare.com", "AAAA"); c != 0 {
		t.Errorf("a known provider's name server was looked up (%d queries)", c)
	}
	if w.dns.Count("ns1.unknown-dns.test", "A") != 1 || w.dns.Count("ns1.unknown-dns.test", "AAAA") != 1 {
		t.Errorf("an unknown name server's addresses were asked %d and %d times, want once each",
			w.dns.Count("ns1.unknown-dns.test", "A"), w.dns.Count("ns1.unknown-dns.test", "AAAA"))
	}
	// A SOA primary outside scope is not a third party: only name servers are.
	w2 := newWorld(t)
	w2.dns.SOA("example.com", "ns.elsewhere.test", "hostmaster.example.com")
	runRoot(t, w2)
	if got := w2.file(clitest.Engagement, "third-parties.csv"); got != "" {
		t.Errorf("an out-of-scope SOA primary is a third party: %s", got)
	}
}

// verificationTXT is a verification TXT record and the platform it names.
type verificationTXT struct{ txt, platform string }

// Every listed prefix, in any case, is one row per platform and root, without the token.
func TestDNSRoot_VerificationPlatforms(t *testing.T) {
	t.Parallel()
	cases := []verificationTXT{
		{"google-site-verification=g0ogleTOKEN", "Google"},
		{"MS=ms12345678", "Microsoft 365"},
		{"atlassian-domain-verification=atlTOKEN", "Atlassian"},
		{"docusign=docTOKEN", "DocuSign"},
		{"facebook-domain-verification=fbTOKEN", "Facebook"},
		{"apple-domain-verification=appleTOKEN", "Apple"},
		{"stripe-verification=stripeTOKEN", "Stripe"},
		{"adobe-idp-site-verification=adobeTOKEN", "Adobe"},
		{"hubspot-developer-verification=hubTOKEN", "HubSpot"},
		{"zoom-domain-verification=zoomTOKEN", "Zoom"},
		{"dropbox-domain-verification=dropTOKEN", "Dropbox"},
		{"salesforce-domain-verification=sfTOKEN", "Salesforce"},
		{"have-i-been-pwned-verification=hibpTOKEN", "Have I Been Pwned"},
		{"webexdomainverification.AB12=webexTOKEN", "Cisco Webex"},
	}
	// Split fixture TXT records across requests to fit the UDP-only fake's datagrams.
	for _, upper := range []bool{false, true} {
		for chunk := range slices.Chunk(cases, 5) {
			w := newWorld(t)
			for _, c := range chunk {
				txt := c.txt
				if upper {
					txt = strings.ToUpper(txt)
				}
				w.dns.TXT("example.com", txt)
			}
			if chunk[0].platform == "Google" { // two tokens of one platform are one row
				w.dns.TXT("example.com", "google-site-verification=second")
			}
			runRoot(t, w)

			checkVerificationRows(t, w, chunk, upper)
		}
	}
}

// checkVerificationRows keeps verification tokens in resolutions.csv and out of dependency
// rows.
func checkVerificationRows(t *testing.T, w *world, chunk []verificationTXT, upper bool) {
	t.Helper()
	tp := w.table(clitest.Engagement, "third-parties.csv")
	if len(tp) != len(chunk) {
		t.Errorf("upper=%v: %d rows, want one per platform (%d):\n%s", upper, len(tp), len(chunk), w.file(clitest.Engagement, "third-parties.csv"))
	}
	for _, c := range chunk {
		r := clitest.Find(tp, "provider", c.platform)
		if r == nil || r["mechanism"] != "txt-verification" || r["root"] != "example.com" || r["domain"] != "" {
			t.Errorf("upper=%v: platform %s row = %v", upper, c.platform, r)
		}
		token := strings.ToLower(c.txt[strings.IndexAny(c.txt, "=.")+1:])
		if strings.Contains(strings.ToLower(w.file(clitest.Engagement, "third-parties.csv")), token) {
			t.Errorf("the token of %s reached third-parties.csv:\n%s", c.platform, w.file(clitest.Engagement, "third-parties.csv"))
		}
		if !strings.Contains(strings.ToLower(w.file(clitest.Engagement, "resolutions.csv")), token) {
			t.Errorf("upper=%v: the token of %s is public DNS and belongs in resolutions.csv", upper, c.platform)
		}
	}
}

// A TXT record that matches nothing is only a resolutions.csv row.
func TestDNSRoot_UnmatchedTXT(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.TXT("example.com", "v=spf1 -all")
	w.dns.TXT("example.com", "not-a-google-site=abc")
	w.dns.TXT("example.com", "something else")
	runRoot(t, w)
	for _, v := range []string{"v=spf1 -all", "not-a-google-site=abc", "something else"} {
		found := false
		for _, r := range w.table(clitest.Engagement, "resolutions.csv") {
			found = found || r["type"] == "TXT" && r["value"] == v
		}
		if !found {
			t.Errorf("TXT %q is not in resolutions.csv", v)
		}
	}
	if got := w.file(clitest.Engagement, "third-parties.csv"); got != "" {
		t.Errorf("an unmatched TXT inferred a third party:\n%s", got)
	}
}

// A TXT record shaped as a vendor's verification record names the vendor even when no prefix
// lists it, and the token stays out of third-parties.csv.
func TestDNSRoot_UnlistedVerificationTXT(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.TXT("example.com", "linear-domain-verification=s2pgvu2774jk")
	w.dns.TXT("example.com", "neat-pulse-domain-verification-rvqZKlX=fb2b2f5a")
	w.dns.TXT("example.com", "openai-domain-verification=dv-token")
	runRoot(t, w)
	var got []string
	for _, r := range w.table(clitest.Engagement, "third-parties.csv") {
		if r["mechanism"] != "txt-verification" || r["domain"] != "" || r["root"] != "example.com" {
			t.Errorf("row = %v", r)
		}
		got = append(got, r["provider"])
	}
	if want := []string{"Linear", "Neat Pulse", "OpenAI"}; !threatfixture.SameSet(got, want) {
		t.Errorf("verified platforms = %q, want %q", got, want)
	}
	for _, token := range []string{"s2pgvu2774jk", "fb2b2f5a", "dv-token"} {
		if strings.Contains(w.file(clitest.Engagement, "third-parties.csv"), token) {
			t.Errorf("third-parties.csv holds the token %s", token)
		}
	}
}

// Route 53 serves a zone from four numbered domains: they are one ns third party, named by the
// provider, and none of its name servers is looked up as a possible host of the organisation's.
func TestDNSRoot_Route53IsOneThirdParty(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for _, ns := range []string{"ns-1340.awsdns-39.org", "ns-1852.awsdns-39.co.uk", "ns-328.awsdns-41.com", "ns-737.awsdns-28.net"} {
		w.dns.NS("example.com", ns)
		w.dns.A(ns, "203.0.113.53")
	}
	runRoot(t, w)
	var ns []map[string]string
	for _, r := range w.table(clitest.Engagement, "third-parties.csv") {
		if r["mechanism"] == "ns" {
			ns = append(ns, r)
		}
	}
	if len(ns) != 1 || ns[0]["provider"] != "Amazon Route 53" || ns[0]["domain"] != "" || ns[0]["root"] != "example.com" {
		t.Errorf("ns third parties = %v, want one row for Amazon Route 53", ns)
	}
	if n := w.dns.Count("ns-1340.awsdns-39.org", "A"); n != 0 {
		t.Errorf("a Route 53 name server was looked up %d times: a managed DNS provider's servers are not the organisation's", n)
	}
}

// third-parties.csv ends with the standard columns and is not written when empty.
func TestDNSRoot_FileColumns(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	runRoot(t, w)
	if got := w.file(clitest.Engagement, "third-parties.csv"); got != "" {
		t.Errorf("an empty third-parties.csv was written:\n%s", got)
	}
	w.dns.TXT("example.com", "MS=ms99")
	runRoot(t, w, "--redo", "dnsroot", "-e", clitest.Engagement)
	header := clitest.CSVRows(t, w.file(clitest.Engagement, "third-parties.csv"))[0]
	want := []string{"root", "mechanism", "domain", "provider", "depth", "current", "first_seen", "last_seen"}
	if !slices.Equal(header, want) {
		t.Errorf("header = %v, want %v", header, want)
	}
	r := w.table(clitest.Engagement, "third-parties.csv")[0]
	if r["current"] != "true" || r["first_seen"] != "2026-11-01" || r["last_seen"] != "2026-11-01" {
		t.Errorf("row = %v", r)
	}
}

// --redo dnsroot marks a record the root no longer has as not current.
func TestDNSRoot_RedoMarksVanishedRecords(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.TXT("example.com", "google-site-verification=abc")
	w.dns.NS("example.com", "ns1.cloudflare.com")
	runRoot(t, w)
	if rows := w.table(clitest.Engagement, "third-parties.csv"); len(rows) != 2 || rows[0]["current"] != "true" {
		t.Fatalf("first run:\n%s", w.file(clitest.Engagement, "third-parties.csv"))
	}
	w.dns.ClearRoot("example.com")
	w.dns.TXT("example.com", "MS=ms1")
	runRoot(t, w, "--redo", "dnsroot", "-e", clitest.Engagement)

	tp := w.table(clitest.Engagement, "third-parties.csv")
	if r := clitest.Find(tp, "provider", "Google"); r == nil || r["current"] != "false" {
		t.Errorf("a vanished verification is not marked not current: %v", r)
	}
	if r := clitest.Find(tp, "domain", "cloudflare.com"); r == nil || r["current"] != "false" {
		t.Errorf("a vanished name server is not marked not current: %v", r)
	}
	if r := clitest.Find(tp, "provider", "Microsoft 365"); r == nil || r["current"] != "true" {
		t.Errorf("a new verification is current: %v", r)
	}
	if r := clitest.Find(w.table(clitest.Engagement, "resolutions.csv"), "value", "google-site-verification=abc"); r == nil || r["current"] != "false" {
		t.Errorf("the vanished TXT row is not marked not current: %v", r)
	}
}

// One job per root and type, and a posture job, run under --passive; the jobs are in the
// state database and no transfer is attempted.
func TestDNSRoot_JobsAndPassive(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.TXT("example.com", "MS=ms1")
	runRoot(t, w)
	if st, reason := stateOf(w, "dnsroot"); st != "done" {
		t.Errorf("dnsroot under --passive = %s (%s)", st, reason)
	}
	var got []string
	for _, k := range w.h.Completed(clitest.Engagement, "dnsroot") {
		if root, _, ok := strings.Cut(k, "|SRV|"); ok { // the SRV key ends in a hash of the service list
			k = root + "|SRV"
		}
		k = strings.TrimSuffix(k, "|addrs") // the NS key carries a token for its address lookups
		got = append(got, k)
	}
	want := []string{"example.com|CAA", "example.com|MX", "example.com|NS", "example.com|SOA", "example.com|SRV", "example.com|TXT",
		"example.com|posture"}
	if !slices.Equal(got, want) {
		t.Errorf("jobs = %v, want %v", got, want)
	}
	// The posture job asks SOA and CAA again, as a climb of its own.
	for ty, want := range map[string]int{"NS": 1, "SOA": 2, "TXT": 1, "CAA": 2, "MX": 1} {
		if n := w.dns.Count("example.com", ty); n != want {
			t.Errorf("%s queried %d times, want %d", ty, n, want)
		}
	}
	if len(w.dns.Queried("AXFR"))+len(w.dns.Queried("IXFR")) != 0 {
		t.Error("a zone transfer was attempted")
	}
	// A second run repeats nothing.
	runRoot(t, w, "--resume", "-e", clitest.Engagement)
	if n := w.dns.Count("example.com", "NS"); n != 1 {
		t.Errorf("NS queried %d times after a second run", n)
	}
}

// An aliased root owns none of its target's records: the target's NS, SOA, TXT, CAA and MX are
// not the root's, and nothing is taken from them.
func TestDNSRoot_AliasRootTakesNoTargetRecords(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.CNAME("example.com", "edge.cdn-host.test")
	w.dns.A("edge.cdn-host.test", "203.0.113.50")
	w.dns.NS("edge.cdn-host.test", "ns1.cdn-dns.test")
	w.dns.SOA("edge.cdn-host.test", "ns1.cdn-dns.test", "hostmaster.cdn-host.test")
	w.dns.TXT("edge.cdn-host.test", "google-site-verification=cdntoken")
	w.dns.TXT("edge.cdn-host.test", "v=spf1 ip4:192.0.3.0/24 include:spf.cdn-mail.test -all")
	w.dns.CAA("edge.cdn-host.test", 0, "issue", "pki.cdn-host.test")
	w.dns.MX("edge.cdn-host.test", 10, "mx.cdn-mail.test")
	runRoot(t, w)
	for _, ty := range []string{"NS", "SOA", "TXT", "CAA", "MX"} {
		if r := resolutionRow(w, "example.com", ty); r != nil {
			t.Errorf("the alias target's %s is recorded as the root's: %v", ty, r)
		}
	}
	// The alias itself hands the root to its target's domain; nothing else is a third party.
	tp := w.table(clitest.Engagement, "third-parties.csv")
	if len(tp) != 1 || tp[0]["mechanism"] != "cname" || tp[0]["domain"] != "cdn-host.test" {
		t.Errorf("third-parties.csv = %v, want only the alias target's domain", tp)
	}
	if c := clitest.Find(w.table(clitest.Engagement, "candidates.csv"), "value", "192.0.3.0/24"); c != nil {
		t.Errorf("an address in the alias target's SPF record is a candidate: %v", c)
	}
	if n := w.dns.Count("spf.cdn-mail.test", "TXT"); n != 0 {
		t.Errorf("the alias target's SPF include was asked for TXT %d times", n)
	}
}

// Only roots that are in scope are queried.
func TestDNSRoot_ExcludedRootNotQueried(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.NS("other.test", "ns1.dns-host.test")
	if code := w.run("--passive", "--exclude", "other.test", "example.com", "other.test"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, ty := range []string{"NS", "SOA", "TXT", "CAA"} {
		if n := w.dns.Count("other.test", ty); n != 0 {
			t.Errorf("excluded root queried for %s %d times", ty, n)
		}
	}
	if n := w.dns.Count("example.com", "NS"); n != 1 {
		t.Errorf("in-scope root NS queried %d times", n)
	}
}

// NODATA and NXDOMAIN complete a type's job with no rows; SERVFAIL fails
// only that type, and only it is retried.
func TestDNSRoot_Outcomes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.NS("example.com", "ns1.dns-host.test") // SOA, TXT and CAA are NODATA
	w.dns.RcodeType("example.com", "TXT", egress.RCodeServFail)
	if f := w.h.Partial(w.run("--passive", "example.com", "gone.example.org"), true); f.Message != "1 jobs failed: dnsroot 1" || !f.Transient {
		t.Errorf("error = %+v, want the one failed TXT job, transient", f)
	}
	done := w.h.Completed(clitest.Engagement, "dnsroot")
	for _, k := range []string{"example.com|NS|addrs", "example.com|SOA", "example.com|CAA",
		"gone.example.org|NS|addrs", "gone.example.org|SOA", "gone.example.org|TXT", "gone.example.org|CAA"} {
		if !slices.Contains(done, k) {
			t.Errorf("job %s did not complete (NODATA and NXDOMAIN are results): %v", k, done)
		}
	}
	if slices.Contains(done, "example.com|TXT") {
		t.Errorf("a SERVFAIL completed its job: %v", done)
	}
	if e := clitest.LastState(w.h.Events(), "dnsroot"); e.Num("failed") != 1 {
		t.Errorf("dnsroot state = %v, want exactly the TXT job failed", e)
	}
	if resolutionRow(w, "example.com", "NS") == nil {
		t.Errorf("the other types still recorded their rows:\n%s", w.file(clitest.Engagement, "resolutions.csv"))
	}
	if resolutionRow(w, "gone.example.org", "NS") != nil {
		t.Error("NXDOMAIN produced a row")
	}

	w.dns.ClearRcodeType("example.com", "TXT")
	w.dns.TXT("example.com", "MS=ms7")
	if code := w.run("--resume", "--passive", "-e", clitest.Engagement); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !slices.Contains(w.h.Completed(clitest.Engagement, "dnsroot"), "example.com|TXT") {
		t.Error("the failed TXT job was not retried")
	}
	if n := w.dns.Count("example.com", "NS"); n != 1 {
		t.Errorf("completed jobs were repeated: NS queried %d times", n)
	}
	if clitest.Find(w.table(clitest.Engagement, "third-parties.csv"), "provider", "Microsoft 365") == nil {
		t.Errorf("the retried job found nothing:\n%s", w.file(clitest.Engagement, "third-parties.csv"))
	}
}

// The console and --json announce a new third party.
func TestDNSRoot_FoundLine(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.TXT("example.com", "google-site-verification=abc")
	w.dns.NS("example.com", "ns1.cloudflare.com")
	if code := w.h.Recon("--passive", "--rate-per-source", "1000", "--rate-dns", "100000", "example.com"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	out := strings.Join(w.h.LogMsgs("INFO"), "\n")
	for _, want := range []string{
		"+ third-party Google via txt-verification on example.com",
		"+ third-party Cloudflare via ns on example.com",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("console lacks %q:\n%s", want, out)
		}
	}

	w2 := newWorld(t)
	w2.dns.TXT("example.com", "google-site-verification=abc")
	runRoot(t, w2)
	var found []clitest.Event
	for _, e := range clitest.OfType(w2.h.Events(), "found") {
		if e.StringValue("platform") != "" {
			found = append(found, e)
		}
	}
	if len(found) != 1 {
		t.Fatalf("found events with a platform = %v", found)
	}
	if e := found[0]; e.StringValue("platform") != "Google" || e.StringValue("mechanism") != "txt-verification" || e.StringValue("root") != "example.com" {
		t.Errorf("found event = %v", e)
	}
	// Re-running announces nothing new.
	runRoot(t, w2, "-e", clitest.Engagement)
	for _, e := range clitest.OfType(w2.h.Events(), "found") {
		if e.StringValue("platform") != "" {
			t.Errorf("a known third party was announced again: %v", e)
		}
	}
}

// The summary counts third parties.
func TestDNSRoot_SummaryCount(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.TXT("example.com", "google-site-verification=abc")
	w.dns.NS("example.com", "ns1.cloudflare.com")
	runRoot(t, w)
	if n := w.h.Total("third parties"); n != 2 {
		t.Errorf("third parties = %d, want 2", n)
	}
}

// A root added later that covers a third party's domain hides the row without a re-run.
func TestDNSRoot_DomainInScopeHidesRow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.NS("example.com", "ns1.dns-host.test")
	runRoot(t, w)
	if clitest.Find(w.table(clitest.Engagement, "third-parties.csv"), "domain", "dns-host.test") == nil {
		t.Fatalf("no row:\n%s", w.file(clitest.Engagement, "third-parties.csv"))
	}
	if code := w.run("--passive", "--skip", "dnsroot", "-e", clitest.Engagement, "dns-host.test"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := w.table(clitest.Engagement, "third-parties.csv"); clitest.Find(got, "domain", "dns-host.test") != nil {
		t.Errorf("a domain now in scope is still a third party:\n%s", w.file(clitest.Engagement, "third-parties.csv"))
	}
}

// Recover placement from old row keys so adding a covering root also hides non-current
// dependencies.
func TestDNSRoot_DomainInScopeHidesNotCurrentRow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.dns.NS("example.com", "ns1.dns-host.test")
	runRoot(t, w)
	w.dns.ClearRoot("example.com")
	runRoot(t, w, "--redo", "dnsroot", "-e", clitest.Engagement)
	if r := clitest.Find(w.table(clitest.Engagement, "third-parties.csv"), "domain", "dns-host.test"); r == nil || r["current"] != "false" {
		t.Fatalf("the vanished name server is not listed as not current:\n%s", w.file(clitest.Engagement, "third-parties.csv"))
	}
	if code := w.run("--passive", "--skip", "dnsroot", "-e", clitest.Engagement, "dns-host.test"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := w.file(clitest.Engagement, "third-parties.csv"); got != "" {
		t.Errorf("a not-current name server whose domain is now in scope is still listed:\n%s", got)
	}
}

// Rows of the new types do not create wildcard jobs: only A, AAAA and CNAME
// rows name zones.
func TestDNSRoot_RowsCreateNoWildcardJobs(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	feed := &testkit.Procedure{ProcedureName: "feed", Kind: run.ThirdParty,
		JobsFn: func(run.View) []run.Job { return []run.Job{{Key: "x"}} },
		RunFn: func(context.Context, run.Job, egress.Clients) ([]run.Observation, error) {
			var obs []run.Observation
			for _, ty := range []string{"NS", "SOA", "TXT", "CAA"} {
				obs = append(obs, testkit.ResolutionObs("_a."+strings.ToLower(ty)+".example.com", ty, "v"))
			}
			// A control: the same shape as a CNAME does name a zone.
			return append(obs, testkit.ResolutionObs("_c._ctl.example.com", "CNAME", "target.example.net")), nil
		}}
	w.h.Procedures = append(w.h.Procedures, feed)
	runRoot(t, w)
	done := w.h.Completed(clitest.Engagement, "wildcard")
	if !slices.Contains(done, "_ctl.example.com") {
		t.Fatalf("control: a CNAME row's parent was not checked: %v", done)
	}
	for _, ty := range []string{"ns", "soa", "txt", "caa"} {
		if slices.Contains(done, ty+".example.com") {
			t.Errorf("a %s row created a wildcard job for %s.example.com: %v", ty, ty, done)
		}
	}
}

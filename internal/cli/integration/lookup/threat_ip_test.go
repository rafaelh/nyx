package lookup_test

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
	"github.com/rafaelh/nyx/internal/threatdata/abusive"
	"github.com/rafaelh/nyx/internal/threatdata/spamhaus"
	tdt "github.com/rafaelh/nyx/internal/threatdata/threatdatatest"
)

// DROP fields match active local lists without requests, using fixed embedded/downloaded
// fixtures.

// ipDropLists covers duplicate CIDRs with distinct SBL IDs, narrower ranges, absent RIR and
// separately dated ASN data.
func ipDropLists(tb testing.TB) *spamhaus.Lists {
	tb.Helper()
	return tdt.DropListsOn(tb, time.Date(2026, 10, 20, 8, 30, 5, 0, time.UTC), threatfixture.BuiltInAt, time.Date(2026, 10, 21, 1, 2, 3, 0, time.UTC),
		[]spamhaus.NetworkEntry{
			tdt.DropNet("93.184.216.0/24", "SBL10", "ripencc"),
			tdt.DropNet("93.184.216.32/28", "SBL11", ""),
			tdt.DropNet("93.184.216.0/24", "SBL12", "arin"),
			tdt.DropNet("10.0.0.0/8", "SBL13", "arin"), // a private range, which nyx never matches
		},
		[]spamhaus.ASNEntry{tdt.DropASN(64050, "BAD-AS", "RU", "bad.example", "ripencc")})
}

var ipStamp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)

// DROP results preserve prefix/file ordering, metadata types and second-precision UTC dates.
func TestIPDrop_TheRecordCarriesTheMatches(t *testing.T) {
	t.Parallel()
	w := newIPWorld(t)
	w.h.Drop = ipDropLists(t)
	w.h.Abusive = threatfixture.IPAbusiveSnapshot()
	w.seed(threatfixture.IPAbusiveAddr, ipOwnedBy(64050, "BAD-AS"))
	w.sealProbes([]string{threatfixture.IPAbusiveAddr})
	rec := w.record(threatfixture.IPAbusiveAddr)
	if !slices.Equal(rec.keys, ipDefaultKeys) {
		t.Errorf("keys %v, want %v", rec.keys, ipDefaultKeys)
	}
	raw := string(rec.raw)
	for _, want := range []string{
		`"drop_networks":[{"cidr":"93.184.216.32/28","sbl_id":"SBL11","rir":"","updated":"2026-10-20T08:30:05Z"},` +
			`{"cidr":"93.184.216.0/24","sbl_id":"SBL10","rir":"ripencc","updated":"2026-10-20T08:30:05Z"},` +
			`{"cidr":"93.184.216.0/24","sbl_id":"SBL12","rir":"arin","updated":"2026-10-20T08:30:05Z"}]`,
		`"drop_asn":[{"asn":64050,"as_name":"BAD-AS","country":"RU","domain":"bad.example","rir":"ripencc","updated":"2026-10-21T01:02:03Z"}]`,
		`"abusive_asn":[{"asn":64050,`, // the keys follow abusive_asn
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("the record lacks %s:\n%s", want, raw)
		}
	}
	for _, key := range []string{"drop_networks", "drop_asn"} {
		for _, v := range rec.list(key) {
			if m, _ := v.(map[string]any); !ipStamp.MatchString(fmt.Sprint(m["updated"])) {
				t.Errorf("%s updated = %v, want RFC 3339 UTC to the second", key, m["updated"])
			}
		}
	}
	for _, v := range rec.list("abusive_networks") {
		if m, _ := v.(map[string]any); !ipDate.MatchString(fmt.Sprint(m["updated"])) {
			t.Errorf("abusive_networks updated = %v, want YYYY-MM-DD", m["updated"])
		}
	}
	if len(rec.failures()) != 0 {
		t.Errorf("failures %+v", rec.failures())
	}
}

// Unknown/unlisted AS ownership yields empty DROP lists rather than a source-failure null.
func TestIPDrop_NothingListedGivesEmptyLists(t *testing.T) {
	t.Parallel()
	w := newIPWorld(t)
	w.h.Drop = ipDropLists(t)
	w.seed("8.8.4.4")                                                   // an unlisted address of an unlisted AS
	w.seed("8.8.4.5", func(f *ipFacts) { f.ASN = 0 })                   // no origin: Team Cymru answers NXDOMAIN
	w.seed(threatfixture.IPAbusiveAddr, func(f *ipFacts) { f.ASN = 0 }) // listed networks, no owner
	env := w.lookup("8.8.4.4", "8.8.4.5", threatfixture.IPAbusiveAddr)
	if len(env.Records) != 3 {
		t.Fatalf("%d records, want 3", len(env.Records))
	}
	for _, r := range env.Records {
		nets, asn := len(r.list("drop_networks")), len(r.list("drop_asn"))
		if r.isNull("drop_networks") || r.isNull("drop_asn") || !r.emptyValue("drop_asn") || asn != 0 {
			t.Errorf("%s: drop_networks %v, drop_asn %v, want lists and an empty drop_asn", r.address(), r.m["drop_networks"], r.m["drop_asn"])
		}
		if want := map[bool]int{true: 3, false: 0}[r.address() == threatfixture.IPAbusiveAddr]; nets != want {
			t.Errorf("%s: %d DROP entries, want %d", r.address(), nets, want)
		}
	}
}

// Cymru failure leaves network evidence intact, ASN evidence unknown and the outcome partial.
func TestIPDrop_TeamCymruFailing(t *testing.T) { // mutation target
	t.Parallel()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"every source", nil},
		{"only the keys", []string{"--fields", "drop_networks,drop_asn"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newIPWorld(t)
			w.h.Drop = ipDropLists(t)
			w.seed(threatfixture.IPAbusiveAddr, ipOwnedBy(64050, "BAD-AS"))
			w.dns.Rcode(cymruOriginName(threatfixture.IPAbusiveAddr), 2) // SERVFAIL
			env, _ := w.partial(append([]string{threatfixture.IPAbusiveAddr}, tc.args...)...)
			if len(env.Records) != 1 {
				t.Fatalf("%d records, want the address's record to be kept", len(env.Records))
			}
			rec := env.Records[0]
			if !rec.isNull("drop_asn") {
				t.Errorf("drop_asn = %v, want null", rec.m["drop_asn"])
			}
			if len(rec.list("drop_networks")) != 3 {
				t.Errorf("drop_networks = %v, want the three entries", rec.m["drop_networks"])
			}
			if f := rec.failureOf("cymru"); !f.Transient {
				t.Errorf("failure %+v", f)
			}
		})
	}
}

// A non-public address has both keys null, even inside a listed range, and is sent nowhere.
func TestIPDrop_NonPublicAddressHasNullKeys(t *testing.T) {
	t.Parallel()
	w := newIPWorld(t)
	w.h.Drop = ipDropLists(t)
	rec := w.record("10.0.0.1")
	if !rec.isNull("drop_networks") || !rec.isNull("drop_asn") {
		t.Errorf("drop_networks = %v, drop_asn = %v, want both null", rec.m["drop_networks"], rec.m["drop_asn"])
	}
	w.untouched()
}

// drop_networks selected alone asks nothing, and the address answers: a listed one with its entries
// and an unlisted one with [].
func TestIPDrop_NetworksAloneAnswerWithNoRequest(t *testing.T) {
	t.Parallel()
	w := newIPWorld(t)
	w.h.Drop = ipDropLists(t)
	env := w.lookup(threatfixture.IPAbusiveAddr, "8.8.4.4", "--fields", "drop_networks")
	if len(env.Records) != 2 {
		t.Fatalf("%d records, want 2", len(env.Records))
	}
	for _, rec := range env.Records {
		if want := ipExpectKeys("drop_networks"); !slices.Equal(rec.keys, want) {
			t.Errorf("keys %v, want %v", rec.keys, want)
		}
		if want := map[bool]int{true: 3, false: 0}[rec.address() == threatfixture.IPAbusiveAddr]; rec.isNull("drop_networks") || len(rec.list("drop_networks")) != want {
			t.Errorf("%s: drop_networks = %v, want %d entries", rec.address(), rec.m["drop_networks"], want)
		}
		if len(rec.failures()) != 0 {
			t.Errorf("%s: failures %+v", rec.address(), rec.failures())
		}
	}
	w.untouched() // no request of any kind
}

// drop_asn asks Team Cymru for the origin AS once, with abusive_asn, and gives its ASN-DROP entry.
func TestIPDrop_ASNAsksTheOriginOnce(t *testing.T) {
	t.Parallel()
	w := newIPWorld(t)
	w.h.Drop = ipDropLists(t)
	w.h.Abusive = threatfixture.IPAbusiveSnapshot()
	w.seed(threatfixture.IPAbusiveAddr, ipOwnedBy(64050, "BAD-AS"))
	rec := w.record(threatfixture.IPAbusiveAddr, "--fields", "abusive_asn,drop_asn")
	if want := ipExpectKeys("abusive_asn", "drop_asn"); !slices.Equal(rec.keys, want) {
		t.Errorf("keys %v, want %v", rec.keys, want)
	}
	if l := rec.list("drop_asn"); len(l) != 1 || l[0].(map[string]any)["asn"] != 64050.0 {
		t.Errorf("drop_asn = %v, want AS64050's entry", rec.m["drop_asn"])
	}
	if n := w.dns.Count(cymruOriginName(threatfixture.IPAbusiveAddr), "TXT"); n != 1 {
		t.Errorf("Team Cymru's origin was asked %d times, want once", n)
	}
	if w.httpRequests() != 0 {
		t.Errorf("HTTP requests %d", w.httpRequests())
	}
}

// nyx ip --help lists drop_networks and drop_asn right after abusive_asn among the --fields names.
func TestIPDrop_HelpListsTheKeysInOrder(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	if code := h.Run("ip", "--help"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	fields := ipoFieldsLine(t, h.Stdout.String())
	var names []string
	for _, tok := range strings.FieldsFunc(fields, func(r rune) bool { return r == ',' || r == ' ' || r == ':' || r == '(' || r == ')' }) {
		if slices.Contains(ipoFieldNames(), tok) {
			names = append(names, tok)
		}
	}
	at := slices.Index(names, "abusive_asn")
	if at < 0 || at+2 >= len(names) || names[at+1] != "drop_networks" || names[at+2] != "drop_asn" {
		t.Errorf("the --fields names %v do not have drop_networks, drop_asn right after abusive_asn: %s", names, fields)
	}
}

func TestThreatDates_TheRecordAndTheRiskFileAgree(t *testing.T) {
	t.Parallel()
	drop, snap, want := threatfixture.ThreatDateFixture(t)
	w := newIPWorld(t)
	w.h.Drop, w.h.Abusive = drop, snap
	w.seed(threatfixture.IPAbusiveAddr, ipOwnedBy(64050, "BAD-AS"))
	rec := w.record(threatfixture.IPAbusiveAddr)
	for key, date := range want {
		l := rec.list(key)
		if len(l) != 1 || l[0].(map[string]any)["updated"] != date {
			t.Errorf("nyx ip %s = %v, want one entry updated %s", key, rec.m[key], date)
		}
	}
}

// Without config base directories, use embedded data without stale/fallback notices.
func TestIPDrop_NoDirectoryUsesTheBuiltInCopy(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		w := newIPWorld(t)
		w.h.Abusive = tdt.AbSnapshotOn(threatfixture.StaleIpapiNets, threatfixture.StaleIpapiASNs, nil, nil)
		w.h.Drop = threatfixture.StaleDrop(t, []spamhaus.NetworkEntry{tdt.DropNet("93.184.216.0/24", "SBL10", "ripencc")}, nil)
		threatfixture.WriteThreatFile(t, w.h, "spamhaus.jsonl", "this is not a bundle\n") // where the directory was: never read
		w.h.SetEnv("XDG_CONFIG_HOME", "")
		w.h.SetEnv("HOME", "")
		args := []string{threatfixture.IPAbusiveAddr, "--fields", "drop_networks,abusive_networks"}
		if !jsonMode {
			if code := w.run(args...); code != 0 {
				t.Fatalf("exit %d: %s", code, w.h.Stderr.String())
			}
			if s := w.h.Stderr.String(); strings.Contains(s, "unreadable") || strings.Contains(s, "threat") || strings.Contains(s, "hint:") {
				t.Errorf("stderr = %q, want no warning or hint", s)
			}
			if !strings.Contains(w.h.Stdout.String(), "SBL10") {
				t.Errorf("the built-in copy's entry is not in the output:\n%s", w.h.Stdout.String())
			}
			continue
		}
		rec := w.record(args...)
		if l := rec.list("drop_networks"); len(l) != 1 {
			t.Errorf("drop_networks = %v, want the built-in copy's entry", rec.m["drop_networks"])
		}
		if ws := readIPEnvelope(w.h).Meta.Warnings; len(ws) != 0 {
			t.Errorf("meta.warnings = %q, want none", ws)
		}
	}
}

// unreadableIPWorld is an ip world whose built-in copies hold 93.184.216.0/24 (DROP and ipapi.is),
// with an unreadable downloaded copy of each source.
func unreadableIPWorld(t *testing.T) *ipWorld {
	t.Helper()
	w := newIPWorld(t)
	w.h.Drop = tdt.DropListsAt(t, threatfixture.BuiltInAt, []spamhaus.NetworkEntry{tdt.DropNet("93.184.216.0/24", "SBL10", "ripencc")}, nil)
	w.h.Abusive = tdt.AbSnapshotOn(threatfixture.BuiltInDay, threatfixture.BuiltInDay, []abusive.NetworkEntry{tdt.AbNet(1, "93.184.216.0", "93.184.216.255", "High", 80, "Old Org", "isp")}, nil)
	threatfixture.WriteThreatFile(t, w.h, "spamhaus.jsonl", threatfixture.UnreadableDrop[1].Body) // drop_v6 has no metadata row
	threatfixture.WriteAbusiveSnapshot(t, w.h, threatfixture.UnreadableIpapi[0].Snap)             // under 90% of its stated count
	return w
}

// wantUnreadable requires one fallback warning per expected source and no extras.
func wantUnreadable(t *testing.T, h *clitest.Harness, msgs []string, sources ...string) {
	t.Helper()
	var got []string
	for _, m := range msgs {
		for _, s := range []string{"spamhaus", "ipapi.is"} {
			if threatfixture.IsUnreadableWarning(m, s, threatfixture.ThreatDir(h)) {
				got = append(got, s)
			}
		}
	}
	if !threatfixture.SameSet(got, sources) {
		t.Errorf("warnings of %v, want one each of %v: %q", got, sources, msgs)
	}
}

// Unreadable bundles fall back per source and warn even in quiet mode, stopping after a valid
// replacement.
func TestIPDrop_AnUnreadableCopyFallsBackToTheBuiltInOne(t *testing.T) {
	t.Parallel()
	t.Run("human and quiet", func(t *testing.T) {
		t.Parallel()
		w := unreadableIPWorld(t)
		for _, extra := range [][]string{nil, {"--quiet"}} {
			if code := w.run(append([]string{threatfixture.IPAbusiveAddr, "--fields", "drop_networks,abusive_networks"}, extra...)...); code != 0 {
				t.Fatalf("%v: exit %d: %s", extra, code, w.h.Stderr.String())
			}
			wantUnreadable(t, w.h, w.h.LogMsgs("WARN"), "spamhaus", "ipapi.is")
			if n := len(threatfixture.UnreadableLines(w.h)); n != 2 {
				t.Errorf("%v: %d warning lines, want 2:\n%s", extra, n, w.h.Stderr.String())
			}
		}
	})
	t.Run("json", func(t *testing.T) {
		t.Parallel()
		w := unreadableIPWorld(t)
		env := w.lookup(threatfixture.IPAbusiveAddr, "8.8.4.4", "--fields", "drop_networks,abusive_networks")
		wantUnreadable(t, w.h, env.Meta.Warnings, "spamhaus", "ipapi.is")
		if l := threatfixture.UnreadableLines(w.h); len(l) != 0 {
			t.Errorf("under --json the warning is on stderr: %q", l)
		}
		if len(env.Records) != 2 {
			t.Fatalf("%d records, want 2", len(env.Records))
		}
		for _, r := range env.Records {
			want := map[bool]int{true: 1, false: 0}[r.address() == threatfixture.IPAbusiveAddr] // the built-in copies' entries
			if len(r.list("drop_networks")) != want || len(r.list("abusive_networks")) != want {
				t.Errorf("%s: drop_networks %v, abusive_networks %v, want the built-in copies' matches", r.address(), r.m["drop_networks"], r.m["abusive_networks"])
			}
		}
	})
	t.Run("only the sources the keys read", func(t *testing.T) {
		t.Parallel()
		w := unreadableIPWorld(t)
		w.seed(threatfixture.IPAbusiveAddr)
		for _, c := range []struct {
			fields  string
			sources []string
		}{
			{"asn", nil},
			{"drop_networks", []string{"spamhaus"}},
			{"abusive_networks", []string{"ipapi.is"}},
		} {
			env := w.lookup(threatfixture.IPAbusiveAddr, "--fields", c.fields)
			wantUnreadable(t, w.h, env.Meta.Warnings, c.sources...)
		}
	})
	t.Run("after a good copy", func(t *testing.T) {
		t.Parallel()
		w := unreadableIPWorld(t)
		threatfixture.WriteDownloadedDrop(t, w.h, threatfixture.DownloadedAt, []spamhaus.NetworkEntry{tdt.DropNet("8.8.4.0/24", "SBL20", "arin")}, nil)
		threatfixture.WriteDownloadedAbusive(t, w.h, threatfixture.DownloadedDay, threatfixture.DownloadedDay, []abusive.NetworkEntry{tdt.AbNet(1, "8.8.4.0", "8.8.4.255", "High", 80, "New Org", "isp")}, nil)
		rec := w.record("8.8.4.4", "--fields", "drop_networks,abusive_networks")
		wantUnreadable(t, w.h, readIPEnvelope(w.h).Meta.Warnings)
		if len(rec.list("drop_networks")) != 1 || len(rec.list("abusive_networks")) != 1 {
			t.Errorf("drop_networks %v, abusive_networks %v, want the downloaded copies' matches", rec.m["drop_networks"], rec.m["abusive_networks"])
		}
	})
}

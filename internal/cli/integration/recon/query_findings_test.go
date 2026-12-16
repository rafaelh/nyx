package recon_test

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// assetQFinding is a finding of nyx recon findings, as these tests compare it: its severity,
// category and type, and the asset that tells it apart from the others of its kind in
// assetQWorld (the hostname of an email finding, the address and port of a ports finding, the
// URL of any other).
func assetQFinding(f map[string]any) string {
	sev, cat, typ := assetQStr(f, assetQFieldSeverity), assetQStr(f, assetQFieldCategory), assetQStr(f, assetQFieldFindingType)
	var asset string
	switch cat {
	case "email":
		asset = assetQStr(f, assetQFieldHostname)
	case "ports":
		asset = assetQStr(f, assetQFieldAddress) + ":" + assetQStr(f, assetQFieldPort)
	default:
		asset = assetQStr(f, assetQFieldURL)
	}
	return sev + " " + cat + " " + typ + " " + asset
}

// assetQFindings are the entries of a group of nyx recon findings, as assetQFinding gives them.
func assetQFindings(t *testing.T, data map[string]any, group string) []string {
	t.Helper()
	var out []string
	for _, f := range assetQList(t, data, group) {
		out = append(out, assetQFinding(f))
	}
	return out
}

// assetQAllFindings are assetQWorld's findings in the order B5 lists them: by severity, then
// category, then the finding's first known name (its first known hostname, else its address, else
// its URL), hostnames before addresses before URLs, then by value. The medium ports findings pin
// the first known name: 198.51.100.9 (a.a.com) and 198.51.100.5 (app.a.com, www.a.com) sort by
// hostname, a.a.com first, and come before 198.51.100.6, which no name resolves to, though
// sorting by the row's own address would put .9 last.
var assetQAllFindings = []string{
	"high email spf-all-plus " + assetQEng,
	"medium email dmarc-missing " + assetQEng,
	"medium ports risky-port " + assetQAddr9 + ":3389",
	"medium ports risky-port " + assetQAddr + ":3389",
	"medium ports risky-port " + assetQAddr6 + ":3389",
	"low email no-mx-spf " + assetQEng,
	"low ports risky-port " + assetQAddr7 + ":23",
	"low web-posture missing-hsts " + assetQAppSite,
	"low web-posture missing-hsts " + assetQSite,
}

// assetQStorageFinding is assetQWorld's guessed bucket, in the separate group.
var assetQStorageFinding = "low storage-unattributed listable " + assetQBucket

// The findings list holds every current finding, sorted, each resolved to what it concerns, with
// the unconfirmed one marked, and the guessed bucket in a separate group (B5, D19, D3).
func TestFindingsQuery_SortedResolvedAndMarked(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	env := assetQJSON(t, h, "findings", "-e", assetQEng)
	assetQCheckMetaRun(t, h, env)
	if got := assetQFindings(t, env.Data, assetQFieldFindings); !slices.Equal(got, assetQAllFindings) {
		t.Errorf("findings are\n %q\nwant\n %q", got, assetQAllFindings)
	}
	if got := assetQFindings(t, env.Data, assetQFieldStorage); !slices.Equal(got, []string{assetQStorageFinding}) {
		t.Errorf("the separate storage group is %q, want %q", got, []string{assetQStorageFinding})
	}

	assetQCheckResolved(t, assetQList(t, env.Data, assetQFieldFindings))

	// The ungrouped text lists the same findings, marks the unconfirmed one, and lists the guessed bucket
	// after the rest, marked as not known to be the organisation's.
	out := assetQText(t, h, "findings", "-e", assetQEng, "--ungrouped")
	for _, s := range []string{"spf-all-plus", "dmarc-missing", "no-mx-spf", assetQAddr, assetQAddr6, assetQAddr7, assetQAppSite, assetQSite, assetQBucket, "2026-11-01"} {
		if !strings.Contains(out, s) {
			t.Errorf("the findings text lacks %q:\n%s", s, out)
		}
	}
	lines := strings.Split(out, "\n")
	if !slices.ContainsFunc(lines, func(l string) bool {
		return strings.Contains(l, assetQAddr7) && strings.Contains(strings.ToLower(l), "unconfirmed")
	}) {
		t.Errorf("no line of the text marks the finding on %s unconfirmed:\n%s", assetQAddr7, out)
	}
	if slices.ContainsFunc(lines, func(l string) bool {
		return strings.Contains(l, assetQAddr6) && strings.Contains(strings.ToLower(l), "unconfirmed")
	}) {
		t.Errorf("the text marks the confirmed finding on %s unconfirmed:\n%s", assetQAddr6, out)
	}
	bucket := strings.Index(out, assetQBucket)
	for _, s := range []string{assetQSite, assetQAppSite, assetQAddr7} {
		if i := strings.Index(out, s); i < 0 || bucket < i {
			t.Errorf("the guessed bucket is not listed after %s:\n%s", s, out)
		}
	}
	if i := strings.Index(strings.ToLower(out), "not known to be"); i < 0 || i > bucket {
		t.Errorf("the guessed bucket's group is not marked as not known to be the organisation's:\n%s", out)
	}
}

// The text view writes one line per severity, category, type and distinguishing value, with a count of
// the assets it concerns and the first few of them; an unconfirmed group is apart and marked, and
// the guessed bucket's group is still listed apart.
func TestFindingsQuery_Grouped(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	out := assetQText(t, h, "findings", "-e", assetQEng)
	want := []string{
		"Findings (9 in 6 groups)",
		"  high email spf-all-plus (1 asset): " + assetQEng,
		"  medium email dmarc-missing (1 asset): " + assetQEng,
		"  medium ports risky-port port 3389 (3 assets): " + assetQAddr9 + ", " + assetQAddr + ", " + assetQAddr6,
		"  low email no-mx-spf (1 asset): " + assetQEng,
		"  low ports risky-port port 23 (1 asset; unconfirmed: only a third party reports them): " + assetQAddr7,
		"  low web-posture missing-hsts (2 assets): " + assetQApp + ", " + assetQWWW,
		"",
		"Guessed storage buckets that nothing in scope references: not known to be the organisation's (1 in 1 group)",
		"  low storage-unattributed listable (1 asset): " + assetQBucket,
		"",
	}
	_, body, ok := strings.Cut(out, "\n\n")
	if got := strings.Split(strings.TrimSuffix(body, "\n"), "\n"); !ok || !slices.Equal(got, want) {
		t.Errorf("the grouped text after the header is\n %q\nwant\n %q\n%s", got, want, out)
	}
}

// --min-severity applies to both groups (B5, D19).
func TestFindingsQuery_MinSeverity(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	for _, c := range []struct {
		min     string
		main    []string
		storage []string
	}{
		{"high", assetQAllFindings[:1], nil},
		{"medium", assetQAllFindings[:5], nil},
		{"low", assetQAllFindings, []string{assetQStorageFinding}},
	} {
		env := assetQJSON(t, h, "findings", "-e", assetQEng, "--min-severity", c.min)
		if got := assetQFindings(t, env.Data, assetQFieldFindings); !slices.Equal(got, c.main) {
			t.Errorf("--min-severity %s: findings are\n %q\nwant\n %q", c.min, got, c.main)
		}
		if got := assetQFindings(t, env.Data, assetQFieldStorage); !slices.Equal(got, c.storage) {
			t.Errorf("--min-severity %s: the storage group is %q, want %q", c.min, got, c.storage)
		}
	}
}

// --asset gives the findings the asset view shows for the asset, and leaves out the storage group
// (B5, D19).
func TestFindingsQuery_AssetFilter(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	want := []string{"medium ports risky-port " + assetQAddr + ":3389", "low web-posture missing-hsts " + assetQSite}
	env := assetQJSON(t, h, "findings", "-e", assetQEng, "--asset", assetQWWW)
	if got := assetQFindings(t, env.Data, assetQFieldFindings); !slices.Equal(got, want) {
		t.Errorf("--asset %s: findings are\n %q\nwant\n %q", assetQWWW, got, want)
	}
	if got := assetQList(t, env.Data, assetQFieldStorage); len(got) != 0 {
		t.Errorf("--asset keeps the storage group: %v", got)
	}

	// The same findings as the asset view's, by severity, category and type.
	brief := func(fs []map[string]any) []string {
		var out []string
		for _, f := range fs {
			out = append(out, assetQStr(f, assetQFieldSeverity)+" "+assetQStr(f, assetQFieldCategory)+" "+assetQStr(f, assetQFieldFindingType))
		}
		return clitest.Sorted(out)
	}
	listed := brief(assetQList(t, env.Data, assetQFieldFindings))
	view := assetQJSON(t, h, "asset", "-e", assetQEng, assetQWWW)
	if shown := brief(assetQList(t, view.Data, assetQFieldFindings)); !slices.Equal(listed, shown) {
		t.Errorf("--asset %s lists %q, the asset view shows %q", assetQWWW, listed, shown)
	}
}

// --contactable leaves out the findings whose every hostname, address and URL the verdict refuses
// both HTTP and port checks: those on a.com, whose only address is not public and lies outside
// the netblock. It keeps the rest, and leaves out the storage group (B5, D19). [mutation]
func TestFindingsQuery_ContactableLeavesOutRefusedAssets(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	all := assetQFindings(t, assetQJSON(t, h, "findings", "-e", assetQEng).Data, assetQFieldFindings)
	if !slices.ContainsFunc(all, func(f string) bool { return strings.HasSuffix(f, " "+assetQEng) }) {
		t.Fatalf("precondition: no finding on %s without --contactable: %q", assetQEng, all)
	}
	want := slices.DeleteFunc(slices.Clone(assetQAllFindings), func(f string) bool { return strings.HasSuffix(f, " "+assetQEng) })
	env := assetQJSON(t, h, "findings", "-e", assetQEng, "--contactable")
	if got := assetQFindings(t, env.Data, assetQFieldFindings); !slices.Equal(got, want) {
		t.Errorf("--contactable: findings are\n %q\nwant\n %q", got, want)
	}
	if got := assetQList(t, env.Data, assetQFieldStorage); len(got) != 0 {
		t.Errorf("--contactable keeps the storage group: %v", got)
	}

	// Combined with --min-severity, each filter still applies.
	env = assetQJSON(t, h, "findings", "-e", assetQEng, "--contactable", "--min-severity", "medium")
	if got, want := assetQFindings(t, env.Data, assetQFieldFindings), want[:3]; !slices.Equal(got, want) {
		t.Errorf("--contactable --min-severity medium: findings are\n %q\nwant\n %q", got, want)
	}
}

// --category and --type keep only the findings they name, --exclude-category and --exclude-type
// leave them out, each in both groups and ignoring case, and they combine with each other and
// with --min-severity.
func TestFindingsQuery_CategoryAndTypeFilters(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	pick := func(match func(string) bool) []string {
		return slices.DeleteFunc(slices.Clone(assetQAllFindings), func(f string) bool { return !match(f) })
	}
	in := func(cat string) func(string) bool {
		return func(f string) bool { return strings.Fields(f)[1] == cat }
	}
	of := func(typ string) func(string) bool {
		return func(f string) bool { return strings.Fields(f)[2] == typ }
	}
	not := func(m func(string) bool) func(string) bool { return func(f string) bool { return !m(f) } }
	storage := []string{assetQStorageFinding}
	for _, c := range []struct {
		args          []string
		main, storage []string
	}{
		{[]string{"--category", "email"}, pick(in("email")), nil},
		{[]string{"--category", "Email", "--category", "ports"}, pick(func(f string) bool { return in("email")(f) || in("ports")(f) }), nil},
		{[]string{"--category", "storage-unattributed"}, nil, storage},
		{[]string{"--exclude-category", "ports"}, pick(not(in("ports"))), storage},
		{[]string{"--exclude-category", "storage-unattributed"}, assetQAllFindings, nil},
		{[]string{"--type", "risky-port"}, pick(of("risky-port")), nil},
		{[]string{"--type", "listable"}, nil, storage},
		{[]string{"--exclude-type", "risky-port", "--exclude-type", "MISSING-HSTS"}, pick(func(f string) bool { return !of("risky-port")(f) && !of("missing-hsts")(f) }), storage},
		{[]string{"--category", "email", "--exclude-type", "no-mx-spf"}, pick(func(f string) bool { return in("email")(f) && !of("no-mx-spf")(f) }), nil},
		{[]string{"--category", "ports", "--min-severity", "medium"}, assetQAllFindings[2:5], nil},
	} {
		env := assetQJSON(t, h, "findings", append([]string{"-e", assetQEng}, c.args...)...)
		if got := assetQFindings(t, env.Data, assetQFieldFindings); !slices.Equal(got, c.main) {
			t.Errorf("%v: findings are\n %q\nwant\n %q", c.args, got, c.main)
		}
		if got := assetQFindings(t, env.Data, assetQFieldStorage); !slices.Equal(got, c.storage) {
			t.Errorf("%v: the storage group is %q, want %q", c.args, got, c.storage)
		}
	}
}

// An unknown category, or a category given to --type or --exclude-type, is INVALID_INPUT that
// names the flag and says what would work.
func TestFindingsQuery_RefusesUnknownCategory(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	for _, c := range []struct {
		args       []string
		input, say string
	}{
		{[]string{"--category", "mail"}, "category", "email"},
		{[]string{"--exclude-category", "mail"}, "exclude-category", "email"},
		{[]string{"--type", "origin-exposure"}, "type", "--category origin-exposure"},
		{[]string{"--exclude-type", "origin-exposure"}, "exclude-type", "--exclude-category origin-exposure"},
	} {
		code := assetQRun(h, "findings", append([]string{"-e", assetQEng, "--json"}, c.args...)...)
		f := h.Failed(code, 2, true)
		if f.Code != "INVALID_INPUT" || !f.HasInput(c.input) || !strings.Contains(f.Message+" "+f.Hint, c.say) {
			t.Errorf("%v: error = %s %q (hint %q, input %v), want INVALID_INPUT on %s saying %q", c.args, f.Code, f.Message, f.Hint, f.Input, c.input, c.say)
		}
	}
}

// Every hostname, address and URL the findings list names carries the class and contact verdict
// nyx recon scope gives it (B7).
func TestFindingsQuery_LabelsAreTheScopeCheck(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	env := assetQJSON(t, h, "findings", "-e", assetQEng)
	labels := assetQLabels(t, env.Data)
	named := 0
	for _, group := range []string{assetQFieldFindings, assetQFieldStorage} {
		for _, f := range assetQList(t, env.Data, group) {
			for _, field := range []string{assetQFieldHostname, assetQFieldAddress, assetQFieldURL} {
				v := assetQStr(f, field)
				if v == "" {
					continue
				}
				named++
				if _, ok := labels[v]; !ok {
					t.Errorf("%s names the %s %s, which data.%s does not label", assetQFinding(f), field, v, assetQFieldAssets)
				}
			}
		}
	}
	if named == 0 {
		t.Fatal("no finding names a hostname, address or URL")
	}
	for _, v := range []string{assetQEng, assetQAddr6, assetQSite, assetQBucket} {
		if _, ok := labels[v]; !ok {
			t.Errorf("data.%s does not label %s", assetQFieldAssets, v)
		}
	}
	assetQCheckSameAsScope(t, h, labels)
}

// The unfiltered findings list's totals by severity, both groups together, are the engagement's
// current finding records, which nyx recon export holds, and nyx recon list's counts (D24).
func TestFindingsQuery_TotalsAreTheListCounts(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	e := clitest.Export(h, "-e", assetQEng)
	if e.Code != 0 {
		t.Fatalf("export exit %d: %s", e.Code, e.Stderr)
	}
	recorded := map[string]int{}
	for _, l := range e.Lines(t) {
		if l.StringValue("kind") == "finding" && l["current"] == true {
			sev, _ := l.Attrs()["severity"].(string)
			recorded[sev]++
		}
	}
	if want := map[string]int{"high": 1, "medium": 4, "low": 5}; !maps.Equal(recorded, want) {
		t.Fatalf("precondition: current findings by severity are %v, want %v", recorded, want)
	}

	env := assetQJSON(t, h, "findings", "-e", assetQEng)
	listed := map[string]int{}
	for _, group := range []string{assetQFieldFindings, assetQFieldStorage} {
		for _, f := range assetQList(t, env.Data, group) {
			listed[assetQStr(f, assetQFieldSeverity)]++
		}
	}
	if !maps.Equal(listed, recorded) {
		t.Errorf("the findings list's totals are %v, the engagement's current findings %v", listed, recorded)
	}

	// nyx recon list gives the same counts: an object of counts by high, medium and low.
	if code := h.Run("recon", "list", "--output-dir", h.OutputDir, "--json"); code != 0 {
		t.Fatalf("nyx recon list exit %d: %s", code, h.Stderr.String())
	}
	var list any
	dec := json.NewDecoder(strings.NewReader(h.Stdout.String()))
	if err := dec.Decode(&list); err != nil {
		t.Fatalf("nyx recon list --json: %v\n%s", err, h.Stdout.String())
	}
	data, _ := list.(map[string]any)
	if !assetQHolds(data["data"], func(o map[string]any) bool {
		for sev, n := range listed {
			if got, ok := o[sev].(float64); !ok || int(got) != n {
				return false
			}
		}
		return len(listed) > 0
	}) {
		t.Errorf("nyx recon list does not count %v findings by severity:\n%s", listed, h.Stdout.String())
	}
}

// assetQCheckResolved checks that each finding is resolved to the hostname it concerns, where one
// is known, and that only the finding Shodan alone reports is marked unconfirmed (B5, D19).
func assetQCheckResolved(t *testing.T, fs []map[string]any) {
	t.Helper()
	for _, f := range fs {
		want := assetQStr(f, assetQFieldAddress) == assetQAddr7
		if got := f[assetQFieldUnconfirmed] == true; got != want {
			t.Errorf("%s: %s = %v, want %v", assetQFinding(f), assetQFieldUnconfirmed, f[assetQFieldUnconfirmed], want)
		}
		switch assetQStr(f, assetQFieldURL) {
		case assetQSite:
			if got := assetQStr(f, assetQFieldHostname); got != assetQWWW {
				t.Errorf("%s: hostname = %q, want the URL's host %s", assetQFinding(f), got, assetQWWW)
			}
		case assetQAppSite:
			if got := assetQStr(f, assetQFieldHostname); got != assetQApp {
				t.Errorf("%s: hostname = %q, want the URL's host %s", assetQFinding(f), got, assetQApp)
			}
		}
		if assetQStr(f, assetQFieldAddress) == assetQAddr9 && assetQStr(f, assetQFieldHostname) != assetQA {
			t.Errorf("%s: hostname = %q, want %s, which resolves to %s", assetQFinding(f), assetQStr(f, assetQFieldHostname), assetQA, assetQAddr9)
		}
		if assetQStr(f, assetQFieldAddress) == assetQAddr6 && assetQStr(f, assetQFieldHostname) != "" {
			t.Errorf("%s: hostname = %q, but no name resolves to %s", assetQFinding(f), assetQStr(f, assetQFieldHostname), assetQAddr6)
		}
	}
}

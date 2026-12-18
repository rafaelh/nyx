package recon_test

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// assetQKindFiles are the files of the entries of one of the asset view's kinds, sorted and
// distinct. It fails the test when an entry names no file.
func assetQKindFiles(t *testing.T, data map[string]any, kind string) []string {
	t.Helper()
	var out []string
	for _, e := range assetQList(t, data, kind) {
		f := assetQStr(e, assetQFieldFile)
		if f == "" {
			t.Errorf("an entry of %s names no file: %v", kind, e)
			continue
		}
		out = append(out, f)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// The asset view of a hostname shows B4's six kinds, each entry naming the output file it is in,
// and labels the hostname and the assets one link away (B4, D18).
func TestAssetQuery_SixKindsEachWithItsFile(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	env := assetQJSON(t, h, "asset", "-e", assetQEng, assetQWWW)
	assetQCheckMetaRun(t, h, env)
	if env.Data[assetQFieldRecorded] != true {
		t.Errorf("data.%s = %v, want true", assetQFieldRecorded, env.Data[assetQFieldRecorded])
	}
	want := map[string][]string{
		assetQResolutions:   {"ips.csv", "resolutions.csv"},
		assetQOpenPorts:     {"open-ports.csv"},
		assetQWebServices:   {"urls.csv", "web-services.csv"},
		assetQTechnologies:  {"technologies.csv"},
		assetQProviders:     {"ips.csv"},
		assetQFieldFindings: {"risk-ports.csv", "risk-web-posture.csv"},
	}
	for _, k := range assetQKinds {
		got := assetQKindFiles(t, env.Data, k.field)
		if !slices.Equal(got, want[k.field]) {
			t.Errorf("%s come from %q, want %q", k.field, got, want[k.field])
		}
		for _, f := range got {
			if k.files != nil && !slices.Contains(k.files, f) || k.files == nil && !strings.HasPrefix(f, "risk-") {
				t.Errorf("%s has an entry from %s, which D18 does not draw it from", k.field, f)
			}
		}
	}
	for _, c := range []struct{ kind, holds string }{
		{assetQResolutions, assetQAddr}, {assetQResolutions, assetQHistory}, {assetQResolutions, assetQChecked},
		{assetQOpenPorts, "3389"},
		{assetQWebServices, assetQSite}, {assetQWebServices, assetQLogin},
		{assetQTechnologies, assetQTech},
		{assetQProviders, "aws"},
		{assetQFieldFindings, "missing-hsts"}, {assetQFieldFindings, "risky-port"},
	} {
		if !assetQMentions(assetQList(t, env.Data, c.kind), c.holds) {
			t.Errorf("%s do not name %q: %v", c.kind, c.holds, env.Data[c.kind])
		}
	}
	labels := assetQLabels(t, env.Data)
	for _, c := range []struct{ item, typ string }{
		{assetQWWW, "hostname"}, {assetQAddr, "address"}, {assetQHistory, "address"}, {assetQSite, "url"}, {assetQLogin, "url"},
	} {
		if l, ok := labels[c.item]; !ok {
			t.Errorf("data.%s has no label for %s: %v", assetQFieldAssets, c.item, slices.Sorted(maps.Keys(labels)))
		} else if got := assetQStr(l, assetQFieldType); got != c.typ {
			t.Errorf("%s is labelled a %q, want %q", c.item, got, c.typ)
		}
	}

	// The text names the same items and the file each is in, and when the data was recorded.
	out := assetQText(t, h, "asset", "-e", assetQEng, assetQWWW)
	for _, s := range []string{
		"resolutions.csv", "ips.csv", "open-ports.csv", "web-services.csv", "urls.csv", "technologies.csv", "risk-ports.csv",
		"risk-web-posture.csv", assetQAddr, "3389", assetQSite, assetQLogin, assetQTech, "aws", "missing-hsts", "2026-11-01",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("the asset view's text lacks %q:\n%s", s, out)
		}
	}
}

// The asset view of an address and of a URL holds the rows that name them, and only those: a
// port_check record, which no output file holds, is not shown (B4, D18).
func TestAssetQuery_AddressAndURL(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)

	addr := assetQJSON(t, h, "asset", "-e", assetQEng, assetQAddr)
	for kind, want := range map[string][]string{
		assetQResolutions:   {"ips.csv", "resolutions.csv"},
		assetQOpenPorts:     {"open-ports.csv"},
		assetQProviders:     {"ips.csv"},
		assetQFieldFindings: {"risk-ports.csv"},
	} {
		if got := assetQKindFiles(t, addr.Data, kind); !slices.Equal(got, want) {
			t.Errorf("%s of %s come from %q, want %q", kind, assetQAddr, got, want)
		}
	}
	for _, s := range []string{assetQWWW, assetQApp, "3389", "aws"} {
		if !assetQMentions(addr.Data, s) {
			t.Errorf("the asset view of %s does not name %q", assetQAddr, s)
		}
	}
	if assetQMentions(addr.Data, assetQCheckedPort) {
		t.Errorf("the asset view of %s shows the port_check of %s, which no output file holds", assetQAddr, assetQCheckedPort)
	}
	if out := assetQText(t, h, "asset", "-e", assetQEng, assetQAddr); strings.Contains(out, assetQCheckedPort) {
		t.Errorf("the asset view's text shows the port_check of %s, which no output file holds:\n%s", assetQCheckedPort, out)
	}

	site := assetQJSON(t, h, "asset", "-e", assetQEng, assetQSite)
	for kind, want := range map[string][]string{
		assetQWebServices:   {"web-services.csv"},
		assetQTechnologies:  {"technologies.csv"},
		assetQFieldFindings: {"risk-web-posture.csv"},
	} {
		if got := assetQKindFiles(t, site.Data, kind); !slices.Equal(got, want) {
			t.Errorf("%s of %s come from %q, want %q", kind, assetQSite, got, want)
		}
	}
	if !assetQMentions(assetQList(t, site.Data, assetQTechnologies), assetQTech) {
		t.Errorf("the asset view of %s does not show %s: %v", assetQSite, assetQTech, site.Data[assetQTechnologies])
	}
}

// An item the engagement holds no record of is reported as not recorded, with nothing shown.
func TestAssetQuery_NotRecorded(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	for _, item := range []string{"nothere.a.com", "203.0.113.99"} {
		env := assetQJSON(t, h, "asset", "-e", assetQEng, item)
		if v, ok := env.Data[assetQFieldRecorded]; !ok || v != false {
			t.Errorf("%s: data.%s = %v, want false", item, assetQFieldRecorded, v)
		}
		for _, k := range assetQKinds {
			if got := assetQList(t, env.Data, k.field); len(got) != 0 {
				t.Errorf("%s: an item with no record shows %s: %v", item, k.field, got)
			}
		}
		if out := assetQText(t, h, "asset", "-e", assetQEng, item); !strings.Contains(strings.ToLower(out), "not recorded") {
			t.Errorf("%s: the text does not say it is not recorded:\n%s", item, out)
		}
	}
}

// An address known only from DNS history is labelled as such wherever it is named, and as never
// contacted only where nyx holds no port_check, open_port or HTTP response record for it (B4, D2).
func TestAssetQuery_HistoryOnlyAddress(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	// Whether each address is known only from DNS history, and never contacted.
	want := map[string][2]bool{assetQHistory: {true, true}, assetQChecked: {true, false}, assetQAddr: {false, false}}
	check := func(view string, labels map[string]map[string]any, addrs ...string) {
		t.Helper()
		for _, addr := range addrs {
			l, ok := labels[addr]
			if !ok {
				t.Errorf("the asset view of %s does not label %s", view, addr)
				continue
			}
			if got := l[assetQFieldHistoryOnly] == true; got != want[addr][0] {
				t.Errorf("the asset view of %s: %s %s = %v, want %v", view, addr, assetQFieldHistoryOnly, l[assetQFieldHistoryOnly], want[addr][0])
			}
			if got := l[assetQFieldNeverContacted] == true; got != want[addr][1] {
				t.Errorf("the asset view of %s: %s %s = %v, want %v", view, addr, assetQFieldNeverContacted, l[assetQFieldNeverContacted], want[addr][1])
			}
		}
	}
	check(assetQWWW, assetQLabels(t, assetQJSON(t, h, "asset", "-e", assetQEng, assetQWWW).Data), assetQHistory, assetQChecked, assetQAddr)
	for _, addr := range []string{assetQHistory, assetQChecked, assetQAddr} {
		check(addr, assetQLabels(t, assetQJSON(t, h, "asset", "-e", assetQEng, addr).Data), addr)
	}

	for _, c := range []struct {
		addr          string
		history, none bool
	}{
		{assetQHistory, true, true},
		{assetQChecked, true, false},
	} {
		out := strings.ToLower(assetQText(t, h, "asset", "-e", assetQEng, c.addr))
		if strings.Contains(out, "history") != c.history {
			t.Errorf("the text of %s says DNS history: %v, want %v:\n%s", c.addr, !c.history, c.history, out)
		}
		if strings.Contains(out, "never contacted") != c.none {
			t.Errorf("the text of %s says never contacted: %v, want %v:\n%s", c.addr, !c.none, c.none, out)
		}
	}
}

// Every hostname, address and URL the asset view names carries the class and contact verdict
// nyx recon scope gives it (B7).
func TestAssetQuery_LabelsAreTheScopeCheck(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	for _, item := range []string{assetQWWW, assetQAddr, assetQSite, assetQEng} {
		labels := assetQLabels(t, assetQJSON(t, h, "asset", "-e", assetQEng, item).Data)
		if _, ok := labels[item]; !ok {
			t.Errorf("the asset view of %s does not label %s itself", item, item)
		}
		assetQCheckSameAsScope(t, h, labels)
	}
}

// The findings the asset view shows are the ones nyx view shows for the same rows: by host for
// a hostname or an address, and about the URL's rows for a URL (B4, D17, D18).
func TestAssetQuery_FindingsAreNyxViews(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	res, err := new(results.Reader).Read(context.Background(), h.Engagement(assetQEng))
	if err != nil {
		t.Fatal(err)
	}
	fs := results.FindingsOf(res.Tabs)
	var about []results.Finding
	for _, tab := range res.Tabs {
		for _, sec := range tab.Sections {
			if sec.File != "web-services.csv" {
				continue
			}
			for _, row := range sec.Rows {
				if sec.Value(row, "url") == assetQSite {
					about = append(about, fs.About(sec, row)...)
				}
			}
		}
	}
	for _, c := range []struct {
		item string
		want []results.Finding
	}{
		{assetQWWW, fs.Of(assetQWWW)},
		{assetQAddr, fs.Of(assetQAddr)},
		{assetQSite, about},
	} {
		if len(c.want) == 0 {
			t.Fatalf("precondition: nyx view shows no finding for %s", c.item)
		}
		var want []string
		bare := map[string]bool{} // findings whose view gives no type beyond the category
		for _, f := range c.want {
			want = append(want, f.Severity+"|"+f.Category+"|"+f.What+"|"+f.Detail)
			if f.What == f.Category {
				bare[f.Severity+"|"+f.Category+"|"+f.Detail] = true
			}
		}
		env := assetQJSON(t, h, "asset", "-e", assetQEng, c.item)
		var got []string
		for _, f := range assetQList(t, env.Data, assetQFieldFindings) {
			cat := assetQStr(f, assetQFieldCategory)
			what := strings.TrimSpace(cat + " " + assetQStr(f, assetQFieldFindingType))
			if bare[assetQStr(f, assetQFieldSeverity)+"|"+cat+"|"+assetQStr(f, assetQFieldDetail)] {
				// A risk file with no type column gives the viewer nothing to name beyond its
				// category: the list adds the type.
				what = cat
			}
			got = append(got, assetQStr(f, assetQFieldSeverity)+"|"+cat+"|"+what+"|"+assetQStr(f, assetQFieldDetail))
		}
		if !slices.Equal(clitest.Sorted(got), clitest.Sorted(want)) {
			t.Errorf("the findings of %s are\n %q\nnyx view shows\n %q", c.item, clitest.Sorted(got), clitest.Sorted(want))
		}
	}
}

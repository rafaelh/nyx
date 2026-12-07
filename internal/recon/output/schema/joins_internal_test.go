package schema

import (
	"slices"
	"strings"
	"testing"
)

// inGroup reports whether a join group holds the member of file with columns.
func inGroup(key, file string, columns ...string) bool {
	return slices.ContainsFunc(Joins(), func(j Join) bool {
		return j.Key == key && slices.ContainsFunc(j.Members, func(m JoinMember) bool {
			return m.File == file && slices.Equal(m.Columns, columns)
		})
	})
}

// A column that names an asset is in a join group, unless notAssets says it does not: a column
// typed as a host, an address or a URL, one that is either by its row's type or by its content,
// and the columns of extraMembers.
func TestJoins_HoldEveryAssetColumnOrSayWhyNot(t *testing.T) {
	t.Parallel()
	skipped := func(file, column string) bool {
		return slices.ContainsFunc(notAssets, func(n struct{ file, column, why string }) bool { return n.file == file && n.column == column })
	}
	for _, f := range Files() {
		for _, c := range f.Columns {
			var keys []string
			switch c.Type {
			case Host:
				keys = []string{keyHostname}
			case Address:
				keys = []string{keyAddress}
			case URL:
				keys = []string{keyURL}
			case ByColumn, ByContent:
				keys = []string{keyHostname, keyAddress}
			case Text, Date, Number, Severity, Confidence, YesNo, Status, Code:
				continue
			}
			for _, key := range keys {
				switch held := inGroup(key, f.Name, c.Name); {
				case skipped(f.Name, c.Name) && held:
					t.Errorf("%s %s is in the %s group, but notAssets leaves it out", f.Name, c.Name, key)
				case !skipped(f.Name, c.Name) && !held:
					t.Errorf("%s %s is not in the %s group: name it in notAssets, with the reason", f.Name, c.Name, key)
				}
			}
		}
	}
}

// What the schema cannot say by hand is checked: notAssets and extraMembers name columns the
// schema has, each notAssets entry says why, and the root columns are in the hostname group.
func TestJoins_HandWrittenEntriesNameExistingColumns(t *testing.T) {
	t.Parallel()
	for _, n := range notAssets {
		f, ok := Lookup(n.file)
		if !ok {
			t.Errorf("notAssets names the file %s, which the schema lacks", n.file)
			continue
		}
		if _, ok := f.Column(n.column); !ok || strings.TrimSpace(n.why) == "" {
			t.Errorf("notAssets entry %s %s names no column of the file, or gives no reason (%q)", n.file, n.column, n.why)
		}
	}
	for _, x := range extraMembers {
		if f, ok := Lookup(x.file); !ok {
			t.Errorf("extraMembers names the file %s, which the schema lacks", x.file)
		} else if _, ok := f.Column(x.column); !ok {
			t.Errorf("extraMembers names %s %s, which the file lacks", x.file, x.column)
		}
		if !inGroup(x.key, x.file, x.column) {
			t.Errorf("%s %s is not in the %s group", x.file, x.column, x.key)
		}
	}
}

// A join group has the members that its key's name implies, and says how a list column's value
// is read: a list column's separator is named, and the AS number and netblock of ips.csv are in
// no group.
func TestJoins_GroupsHoldTheirColumns(t *testing.T) {
	t.Parallel()
	for _, want := range []struct {
		key, file string
		columns   []string
	}{
		{keyHostname, "ips.csv", []string{"hostnames"}},
		{keyHostname, "web-services.csv", []string{"host"}},
		{keyHostname, "scope.csv", []string{"value"}},
		{keyAddress, "ips.csv", []string{"ip"}},
		{keyAddress, "risk-origin-exposure.csv", []string{"address"}},
		{keyAddressPort, "open-ports.csv", []string{"ip", "port"}},
		{keyAddressPort, "risk-eol-software.csv", []string{"target"}},
		{keyOrigin, "risk-sensitive-paths.csv", []string{"url", "path"}},
		{keyURL, "risk-eol-software.csv", []string{"target"}},
		{keyURL, "urls.csv", []string{"url"}},
	} {
		if !inGroup(want.key, want.file, want.columns...) {
			t.Errorf("the %s group lacks %s %v", want.key, want.file, want.columns)
		}
	}
	for _, j := range Joins() {
		for _, m := range j.Members {
			if m.File == "ips.csv" && (slices.Contains(m.Columns, "asn") || slices.Contains(m.Columns, "registrant_netblock")) {
				t.Errorf("the %s group holds %s %v, which is no address", j.Key, m.File, m.Columns)
			}
			if m.File == "ips.csv" && slices.Equal(m.Columns, []string{"hostnames"}) && !strings.Contains(m.How, `";"`) {
				t.Errorf("ips.csv hostnames is a list joined with ;, but its how is %q", m.How)
			}
		}
	}
}

// A findings link whose key reads no host, address or URL column has no group to go in, which
// panics rather than leaves the link out of the file map.
func TestLinkKey_PanicsWithoutAnAssetType(t *testing.T) {
	t.Parallel()
	f, risk := MustLookup("web-services.csv"), MustLookup("risk-web-posture.csv")
	if got := linkKey(f, risk, Link{Category: "web-posture", Row: Key{Column: "url"}, Finding: Key{Column: "url"}}); got != keyURL {
		t.Errorf("linkKey of url columns = %q, want %q", got, keyURL)
	}
	defer func() {
		if recover() == nil {
			t.Error("linkKey of two title columns did not panic")
		}
	}()
	linkKey(f, risk, Link{Category: "web-posture", Row: Key{Column: "title"}, Finding: Key{Column: "detail"}})
}

// Every column that nyx ends a CSV with has a one-line description, and no other column does.
func TestRunColumnDoc_DescribesEachRunColumn(t *testing.T) {
	t.Parallel()
	for _, name := range RunColumns {
		if doc := RunColumnDoc(name); strings.TrimSpace(doc) == "" || strings.ContainsAny(doc, "\r\n") {
			t.Errorf("RunColumnDoc(%q) = %q, want one line", name, doc)
		}
	}
	if doc := RunColumnDoc("severity"); doc != "" {
		t.Errorf("RunColumnDoc(severity) = %q, want none: it is no run column", doc)
	}
}

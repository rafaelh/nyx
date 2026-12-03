package results

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output"
)

// listColumns are the columns nyx writes as joined lists, by file, and the separator of each.
var listColumns = []struct {
	sep, file string
	columns   []string
}{
	{";", "ips.csv", []string{"hostnames", "provider", "service", "srv_ports"}},
	{";", "provider-hosts.csv", []string{"provider", "service"}},
	{";", "resolutions.csv", []string{"source"}},
	{";", "open-ports.csv", []string{"hostnames", "source"}},
	{";", "web-services.csv", []string{"technologies", "tls_sans", "insecure_cookies", "version_disclosure", "analytics_ids", "pixel_ids", "favicon_hash", "copyright"}},
	{";", "email-posture.csv", []string{"mx", "dkim_selectors", "mx_self_hosted"}},
	{";", "candidates.csv", []string{"sources"}},
	{";", "code-mentions.csv", []string{"hostnames"}},
	{";", "storage-unattributed.csv", []string{"first_keys", "generated_from"}},
	{";", "risk-storage.csv", []string{"first_keys", "referenced_by"}},
	{";", "risk-ports.csv", []string{"hostnames"}},
	{";", "risk-eol-software.csv", []string{"hostnames"}},
	{";", "risk-abusive-network.csv", []string{"hostnames", "drop_networks", "drop_asn", "networks", "asn"}},
	{";", "risk-origin-exposure.csv", []string{"found_by"}},
	{";", "risk-takeover.csv", []string{"type"}},
	{";", "risk-certificates.csv", []string{"type"}},
	{",", "urls.csv", []string{"found_by"}},
}

// wholeColumns are free text that may hold a separator but is shown whole.
var wholeColumns = []struct{ file, column string }{
	{"risk-takeover.csv", "detail"},
	{"email-posture.csv", "spf"},
	{"email-posture.csv", "dmarc"},
	{"web-services.csv", "title"},
	{"open-ports.csv", "banner"},
	{"resolutions.csv", "value"},
}

func TestListSeparator_ListColumnsHaveTheirSeparator(t *testing.T) {
	t.Parallel()
	for _, l := range listColumns {
		for _, c := range l.columns {
			if got := ListSeparator(l.file, c); got != l.sep {
				t.Errorf("ListSeparator(%q, %q) = %q, want %q", l.file, c, got, l.sep)
			}
		}
	}
}

func TestListSeparator_FreeTextIsShownWhole(t *testing.T) {
	t.Parallel()
	for _, w := range wholeColumns {
		if got := ListSeparator(w.file, w.column); got != "" {
			t.Errorf("ListSeparator(%q, %q) = %q, want none", w.file, w.column, got)
		}
	}
}

// The list columns are file-qualified: a column that is a list in one file is not in another,
// and nothing in an Other-tab file is split.
func TestListSeparator_IsQualifiedByFile(t *testing.T) {
	t.Parallel()
	cases := []struct{ file, column string }{
		{"risk-email.csv", "type"},
		{"risk-web-posture.csv", "type"},
		{"candidates.csv", "type"},
		{"resolutions.csv", "type"},
		{"risk-origin-exposure.csv", "confirmed_by"},
		{"third-parties.csv", "provider"},
		{"ips.csv", "owner"},
		{"ips.csv", "current"},
		{"notes.csv", "hostnames"},
		{"notes.csv", "found_by"},
		{"extra.txt", "hostnames"},
		{"urls.csv", "url"},
	}
	for _, c := range cases {
		if got := ListSeparator(c.file, c.column); got != "" {
			t.Errorf("ListSeparator(%q, %q) = %q, want none", c.file, c.column, got)
		}
	}
	// The Other tab splits nothing, whatever its files' columns are called.
	for _, l := range listColumns {
		for _, c := range l.columns {
			if got := ListSeparator("other-"+l.file, c); got != "" {
				t.Errorf("ListSeparator(%q, %q) = %q, want none for an Other-tab file", "other-"+l.file, c, got)
			}
		}
	}
}

// Every file and column the list and free-text tables name is one nyx recon writes.
func TestListSeparator_TablesMatchTheOutputFiles(t *testing.T) {
	t.Parallel()
	columns := map[string][]string{}
	for _, f := range output.Default() {
		columns[f.Name] = append(slices.Clone(f.Columns), "current", "first_seen", "last_seen")
	}
	check := func(file, column string) {
		cols, ok := columns[file]
		switch {
		case !ok:
			t.Errorf("%s is not a file output.Default() writes", file)
		case !slices.Contains(cols, column):
			t.Errorf("%s has no column %q; its columns are %q", file, column, cols)
		}
	}
	for _, l := range listColumns {
		for _, c := range l.columns {
			check(l.file, c)
		}
	}
	for _, w := range wholeColumns {
		check(w.file, w.column)
	}

	// Every other column nyx recon writes is shown whole.
	want := map[[2]string]string{}
	for _, l := range listColumns {
		for _, c := range l.columns {
			want[[2]string{l.file, c}] = l.sep
		}
	}
	for file, cols := range columns {
		for _, c := range cols {
			if got, w := ListSeparator(file, c), want[[2]string{file, c}]; got != w {
				t.Errorf("ListSeparator(%q, %q) = %q, want %q", file, c, got, w)
			}
		}
	}
}

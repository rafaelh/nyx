package results

import (
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// A row of a TXT file offers what its line does, and a line out of range, a TXT file the schema
// doesn't know and a section with a problem offer nothing.
func TestOffers_TXTAndOutOfRange(t *testing.T) {
	t.Parallel()
	sec := NewTXT("subdomains.txt", "WWW.Example.com.", "not a host")
	checkOffers(t, "the row of a subdomains.txt line", RowOffers(sec, sec.Rows[0], Technologies{}), []notes.Value{hostname("www.example.com")}, nil)
	checkOffers(t, "a line that is no hostname", LineOffers(sec, 1), nil, nil)
	checkOffers(t, "a line out of range", LineOffers(sec, 2), nil, nil)
	checkOffers(t, "a line before the first", LineOffers(sec, -1), nil, nil)
	other := NewTXT("other.txt", "www.example.com")
	checkOffers(t, "the row of an unknown TXT file", RowOffers(other, other.Rows[0], Technologies{}), nil, nil)
	bad := Section{File: "ips.csv", Format: CSV, Problem: "cannot parse: x"}
	checkOffers(t, "a section with a problem", RowOffers(bad, nil, Technologies{}), nil, nil)
	checkOffers(t, "a heading of a section with a problem", GroupOffers(bad, 0), nil, nil)
	checkOffers(t, "a detail line of a section with a problem", DetailOffers(bad, nil, 0, "x", Technologies{}), nil, nil)
}

// A group index out of range, and a section that isn't grouped, offer nothing.
func TestGroupOffers_OutOfRange(t *testing.T) {
	t.Parallel()
	sec := NewCSV("ips.csv", []string{"ip"}, []string{"192.0.2.10"})
	checkOffers(t, "the heading of an ungrouped section", GroupOffers(sec, 0), nil, nil)
	grouped := NewCSV("resolutions.csv", []string{"name", "type", "value"}, []string{"www.example.com", "A", "192.0.2.10"})
	checkOffers(t, "a heading past the last", GroupOffers(grouped, 5), nil, nil)
	checkOffers(t, "a heading before the first", GroupOffers(grouped, -1), nil, nil)
}

// An item the wrapped detail breaks across lines is offered on each of them, and a piece shared by
// several items is offered for each; a line that is on none of the items offers the row's values.
func TestDetailOffers_WrappedItems(t *testing.T) {
	t.Parallel()
	sec := NewCSV("resolutions.csv", []string{"name", "type", "value"},
		[]string{"example.com", "MX", "10 mail.example.com"},
		[]string{"_sip._tcp.example.com", "SRV", "10 5 5060 sip.example.com"})
	mx, srv := sec.Rows[0], sec.Rows[1]
	value := ColumnIndex(sec.Header, "value")
	for _, c := range []struct {
		what string
		row  []Cell
		line string
		want []notes.Value
	}{
		{"the preference of an MX record", mx, "10", []notes.Value{hostname("mail.example.com")}},
		{"the host of an MX record", mx, "mail.example.com", []notes.Value{hostname("mail.example.com")}},
		{"a piece of the host", mx, "il.exam", []notes.Value{hostname("mail.example.com")}},
		{"a line of an SRV record", srv, "5060 sip.example.com", []notes.Value{hostname("sip.example.com")}},
		{"a line on no item", mx, "elsewhere", []notes.Value{hostname("example.com"), hostname("mail.example.com")}},
		{"a blank line", mx, "  ", []notes.Value{hostname("example.com"), hostname("mail.example.com")}},
	} {
		checkOffers(t, c.what, DetailOffers(sec, c.row, value, c.line, Technologies{}), c.want, nil)
	}
	checkOffers(t, "a column out of range", DetailOffers(sec, mx, 9, "x", Technologies{}),
		[]notes.Value{hostname("example.com"), hostname("mail.example.com")}, nil)
}

// A line equal to one item offers only it, though it is part of another.
func TestDetailOffers_WholeItemBeforePart(t *testing.T) {
	t.Parallel()
	sec := NewCSV("ips.csv", []string{"ip", "hostnames"}, []string{"192.0.2.10", "mail.example.com;example.com"})
	col := ColumnIndex(sec.Header, "hostnames")
	got := DetailOffers(sec, sec.Rows[0], col, "example.com", Technologies{})
	checkOffers(t, "the example.com line", got, []notes.Value{hostname("example.com")}, nil)
}

// A page's variants offer full URLs on the page row, and a page of the unfetched file, which has
// no page row to fold into, offers its own.
func TestRowOffers_VariantsOfAnUnfetchedPage(t *testing.T) {
	t.Parallel()
	sec := NewCSV("unfetched-urls.csv", []string{"url", "host", "variants"},
		[]string{"https://old.example.com/b", "old.example.com", "?page=2 http://old.example.com/b"})
	want := []notes.Value{
		webURL("https://old.example.com/b"), hostname("old.example.com"),
		webURL("https://old.example.com/b?page=2"), webURL("http://old.example.com/b"),
	}
	checkOffers(t, "the unfetched page", RowOffers(sec, sec.Rows[0], Technologies{}), want, nil)
}

// A finding is offered only with an asset of its kind: a target that is neither an ip:port nor a
// URL, a URL that doesn't normalise, and a row with no pair, offer no finding; a risk file the
// schema knows and a storage row with no severity offer none either.
func TestRowOffers_FindingNeedsAnAsset(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		file   string
		header []string
		row    []string
	}{
		{"risk-eol-software.csv", []string{"severity", "target"}, []string{"high", "not a target"}},
		{"risk-web-posture.csv", []string{"severity", "url"}, []string{"low", "ftp://www.example.com"}},
		{"risk-certificates.csv", []string{"severity", "url"}, []string{"low", ""}},
		{"risk-origin-exposure.csv", []string{"severity", "hostname", "address"}, []string{"high", "www.example.com", ""}},
		{"risk-ports.csv", []string{"severity", "ip", "port"}, []string{"high", "192.0.2.10", ""}},
		{"storage-unattributed.csv", []string{"url", "severity"}, []string{"https://s3.amazonaws.com/b", ""}},
	} {
		sec := NewCSV(c.file, c.header, c.row)
		for _, v := range RowOffers(sec, sec.Rows[0], Technologies{}) {
			if v.Kind == notes.Finding {
				t.Errorf("a %s row %q offers %s", c.file, c.row, labels([]notes.Value{v}))
			}
		}
	}
}

// A finding's asset is its URL's origin when the URL has a default port or a different case, and
// the URL as the file writes it for storage.
func TestRowOffers_FindingAssetForms(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		file   string
		header []string
		row    []string
		want   string
	}{
		{"risk-web-posture.csv", []string{"severity", "url"}, []string{"low", "HTTPS://WWW.Example.com:443/login?x=1"}, "web-posture https://www.example.com"},
		{"risk-sensitive-paths.csv", []string{"severity", "url", "path"}, []string{"high", "http://a.example.com/.env", "/.env"}, "sensitive-paths http://a.example.com"},
		{"risk-ports.csv", []string{"severity", "ip", "port"}, []string{"high", "2001:DB8::1", "23"}, "ports [2001:db8::1]:23"},
	} {
		sec := NewCSV(c.file, c.header, c.row)
		var got []notes.Value
		for _, v := range RowOffers(sec, sec.Rows[0], Technologies{}) {
			if v.Kind == notes.Finding {
				got = append(got, v)
			}
		}
		if len(got) != 1 || !sameValue(got[0], finding(c.want)) {
			t.Errorf("%s row %q offers findings %s, want %s", c.file, c.row, labels(got), c.want)
		}
	}
}

// A value in a list column that two cells name is offered once, and a file the schema doesn't
// know, or a column it doesn't type, offers nothing.
func TestRowOffers_OnceAndUnknown(t *testing.T) {
	t.Parallel()
	sec := NewCSV("ips.csv", []string{"ip", "hostnames"}, []string{"192.0.2.10", "WWW.example.com;www.example.com.;;bad_host"})
	checkOffers(t, "the ips row", RowOffers(sec, sec.Rows[0], Technologies{}),
		[]notes.Value{ip("192.0.2.10"), hostname("www.example.com")}, nil)
	unknown := NewCSV("mine.csv", []string{"host"}, []string{"www.example.com"})
	checkOffers(t, "a row of an unknown file", RowOffers(unknown, unknown.Rows[0], Technologies{}), nil, nil)
	checkOffers(t, "a heading of an unknown file", GroupOffers(unknown, 0), nil, nil)
}

// A variant that is only a query, on a row with no page to add it to, offers no URL.
func TestRowOffers_QueryVariantWithNoPage(t *testing.T) {
	t.Parallel()
	sec := NewCSV("unfetched-urls.csv", []string{"url", "host", "variants"},
		[]string{"", "old.example.com", "?a=1 http://old.example.com/b"})
	want := []notes.Value{hostname("old.example.com"), webURL("http://old.example.com/b")}
	checkOffers(t, "the row with no page", RowOffers(sec, sec.Rows[0], Technologies{}), want, nil)
}

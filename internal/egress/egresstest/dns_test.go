package egresstest_test

import (
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// query asks d for name and qtype over UDP. A nil reply means the query timed out.
func query(t *testing.T, d *egresstest.DNS, name string, qtype uint16, timeout time.Duration) *mdns.Msg {
	t.Helper()
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(name), qtype)
	c := &mdns.Client{Timeout: timeout}
	r, _, err := c.Exchange(m, d.Addr)
	if err != nil {
		if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
			return nil
		}
		t.Fatalf("query %s: %v", name, err)
	}
	return r
}

// The deepest RcodeSuffix covering a name decides its answer, every time, whatever order the
// suffixes are held in.
func TestDNS_TheDeepestRcodeSuffixWins(t *testing.T) {
	t.Parallel()
	d := egresstest.NewDNS(t)
	d.RcodeSuffix("example.com", mdns.RcodeServerFailure)
	d.RcodeSuffix("dev.example.com", mdns.RcodeNameError)
	d.RcodeSuffix("x.dev.example.com", mdns.RcodeRefused)
	for range 20 {
		if r := query(t, d, "a.dev.example.com", mdns.TypeA, 2*time.Second); r.Rcode != mdns.RcodeNameError {
			t.Fatalf("a.dev.example.com answered %s, want NXDOMAIN", mdns.RcodeToString[r.Rcode])
		}
		if r := query(t, d, "b.example.com", mdns.TypeA, 2*time.Second); r.Rcode != mdns.RcodeServerFailure {
			t.Fatalf("b.example.com answered %s, want SERVFAIL", mdns.RcodeToString[r.Rcode])
		}
	}
}

// The deepest AnySuffix covering a name decides its answer, and its except alone decides
// whether the name is left unanswered.
func TestDNS_TheDeepestAnySuffixWins(t *testing.T) {
	t.Parallel()
	d := egresstest.NewDNS(t)
	d.AnySuffix("example.com", nil, "192.0.2.1")
	d.AnySuffix("dev.example.com", func(n string) bool { return n == "skip.dev.example.com" }, "192.0.2.2")
	for range 20 {
		r := query(t, d, "a.dev.example.com", mdns.TypeA, 2*time.Second)
		if len(r.Answer) != 1 || r.Answer[0].(*mdns.A).A.String() != "192.0.2.2" {
			t.Fatalf("a.dev.example.com answered %v, want 192.0.2.2", r.Answer)
		}
		if r := query(t, d, "skip.dev.example.com", mdns.TypeA, 2*time.Second); r.Rcode != mdns.RcodeNameError {
			t.Fatalf("skip.dev.example.com answered %s %v, want NXDOMAIN", mdns.RcodeToString[r.Rcode], r.Answer)
		}
	}
}

// Names lists every name asked about, whatever the query type, including types no helper
// configures.
func TestDNS_NamesCoversEveryType(t *testing.T) {
	t.Parallel()
	d := egresstest.NewDNS(t)
	query(t, d, "b.test", mdns.TypeA, 2*time.Second)
	query(t, d, "a.test", mdns.TypeHTTPS, 2*time.Second)
	query(t, d, "c.test", mdns.TypeDS, 2*time.Second)
	query(t, d, "b.test", mdns.TypeAAAA, 2*time.Second)
	if got, want := d.Names(), []string{"a.test", "b.test", "c.test"}; !slices.Equal(got, want) {
		t.Errorf("Names() = %v, want %v", got, want)
	}
}

// The per-type helpers accept a query type in lower case, as Count and Queried do.
func TestDNS_TypeHelpersIgnoreCase(t *testing.T) {
	t.Parallel()
	d := egresstest.NewDNS(t)
	d.A("x.test", "192.0.2.1", "2001:db8::1")
	d.DropType("x.test", "aaaa")
	d.RcodeType("x.test", "txt", mdns.RcodeRefused)

	if r := query(t, d, "x.test", mdns.TypeAAAA, 300*time.Millisecond); r != nil {
		t.Errorf("DropType(aaaa) did not drop the AAAA query: %v", r)
	}
	if r := query(t, d, "x.test", mdns.TypeTXT, 2*time.Second); r.Rcode != mdns.RcodeRefused {
		t.Errorf("RcodeType(txt) answered %s, want REFUSED", mdns.RcodeToString[r.Rcode])
	}
	if r := query(t, d, "x.test", mdns.TypeA, 2*time.Second); len(r.Answer) != 1 {
		t.Errorf("the A query answered %v", r.Answer)
	}
	if n := d.Count("x.test", "a"); n != 1 {
		t.Errorf(`Count("a") = %d, want 1`, n)
	}
	if got := d.Queried("aaaa"); !slices.Equal(got, []string{"x.test"}) {
		t.Errorf(`Queried("aaaa") = %v`, got)
	}

	d.UndropType("x.test", "aaaa")
	d.ClearRcodeType("x.test", "Txt")
	if r := query(t, d, "x.test", mdns.TypeAAAA, 2*time.Second); r == nil || len(r.Answer) != 1 {
		t.Errorf("UndropType(aaaa) left the AAAA query dropped: %v", r)
	}
	if r := query(t, d, "x.test", mdns.TypeTXT, 2*time.Second); r.Rcode != mdns.RcodeSuccess {
		t.Errorf("ClearRcodeType(Txt) left %s", mdns.RcodeToString[r.Rcode])
	}
}

// PTR panics on an address it cannot reverse rather than scripting nothing.
func TestDNS_PTRPanicsOnABadAddress(t *testing.T) {
	t.Parallel()
	d := egresstest.NewDNS(t)
	defer func() {
		if recover() == nil {
			t.Error("PTR accepted 192.0.2.300")
		}
	}()
	d.PTR("192.0.2.300", "host.test")
}

package notes_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// A URL implies its host, as a hostname or an IP whatever its brackets, and an IP:port implies
// its IP. A value of any other kind implies nothing.
func TestImplied(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		val  notes.Value
		want notes.Value // the zero Value when it implies nothing
	}{
		{v(notes.URL, "https://WWW.Example.com/a?x=1"), v(notes.Hostname, "www.example.com")},
		{v(notes.URL, "https://www.example.com"), v(notes.Hostname, "www.example.com")},
		{v(notes.URL, "http://192.0.2.10:8080/admin"), v(notes.IP, "192.0.2.10")},
		{v(notes.URL, "https://[2001:db8::1]:8443/x"), v(notes.IP, "2001:db8::1")},
		{v(notes.IPPort, "192.0.2.10:443"), v(notes.IP, "192.0.2.10")},
		{v(notes.IPPort, "[2001:DB8::1]:22"), v(notes.IP, "2001:db8::1")},

		{v(notes.Finding, "ports 192.0.2.10:443"), notes.Value{}},
		{v(notes.Finding, "web-posture https://www.example.com"), notes.Value{}},
		{v(notes.Hostname, "www.example.com"), notes.Value{}},
		{v(notes.Technology, "nginx:1.18.0"), notes.Value{}},
		{v(notes.IP, "192.0.2.10"), notes.Value{}},
		{v(notes.ASN, "AS64500"), notes.Value{}},
		{v(notes.Netblock, "192.0.2.0/24"), notes.Value{}},
	} {
		got, ok := c.val.Implied()
		if c.want == (notes.Value{}) {
			if ok {
				t.Errorf("%s implies %s, want nothing", label(c.val), label(got))
			}
			continue
		}
		if !ok {
			t.Errorf("%s implies nothing, want %s", label(c.val), label(c.want))
			continue
		}
		gk, gok := got.Key()
		wk, _ := c.want.Key()
		if got.Kind != c.want.Kind || !gok || gk != wk {
			t.Errorf("%s implies %s, want %s", label(c.val), label(got), label(c.want))
		}
	}
}

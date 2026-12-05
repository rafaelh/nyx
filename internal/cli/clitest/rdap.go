package clitest

import (
	"net/netip"
)

// RDAP tests use real procedures with loopback IANA/registry responses matching each registry's
// formats.

const (
	HostIANA    = "data.iana.org"
	HostARIN    = "rdap.arin.net"
	HostRIPE    = "rdap.db.ripe.net"
	HostAPNIC   = "rdap.apnic.net"
	HostLACNIC  = "rdap.lacnic.net"
	HostAFRINIC = "rdap.afrinic.net"
)

// RDAPBase supplies bootstrap service paths per registry.
var RDAPBase = map[string]string{HostARIN: "/registry/", HostRIPE: "/", HostAPNIC: "/", HostLACNIC: "/rdap/", HostAFRINIC: "/rdap/"}

var RDAPRegistries = []string{HostARIN, HostRIPE, HostAPNIC, HostLACNIC, HostAFRINIC}

// RDAPNet is a registered netblock and the registrant of it.
type RDAPNet struct{ Start, End, Handle, Registrant string }

func Vcard(name string) []any {
	return []any{"vcard", []any{[]any{"version", map[string]any{}, "text", "4.0"}, []any{"fn", map[string]any{}, "text", name}}}
}

func (n RDAPNet) Json() map[string]any {
	version := "v4"
	if netip.MustParseAddr(n.Start).Is6() {
		version = "v6"
	}
	return map[string]any{"objectClassName": "ip network", "handle": n.Handle, "startAddress": n.Start, "endAddress": n.End,
		"ipVersion": version, "name": "NET-" + n.Handle,
		"entities": []any{
			map[string]any{"objectClassName": "entity", "handle": "ABUSE", "roles": []string{"abuse"}, "vcardArray": Vcard("Abuse Desk")},
			map[string]any{"objectClassName": "entity", "handle": "ORG-" + n.Handle, "roles": []string{"registrant"}, "vcardArray": Vcard(n.Registrant)},
		}}
}

func InRange(addr, start, end string) bool {
	a, s, e := netip.MustParseAddr(addr), netip.MustParseAddr(start), netip.MustParseAddr(end)
	return a.Compare(s) >= 0 && a.Compare(e) <= 0
}

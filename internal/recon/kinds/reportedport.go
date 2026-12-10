package kinds

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/webpage"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// ReportedPort records a third party's open TCP service. It is visible while its address is
// port-eligible, but never grants permission to contact anything.
var ReportedPort = defineKeyed(Kind{Name: "reported_port", Singular: "reported port", Category: "open ports (third-party reported)", PortKey: true, ClosedHides: true, Change: "open port"},
	func(a ReportedPortAttrs) string { return portKey(a.IP, a.Port) },
	func(key string, a *ReportedPortAttrs) { rebuildPort(key, &a.IP, &a.Port) })

// ReportedPortAttrs holds a ShodanBanner-formatted banner, the source's last-seen date and the
// technologies the source's HTTP response showed, ";"-joined.
type ReportedPortAttrs struct {
	IP           string `json:"ip"`
	Port         int    `json:"port"`
	Banner       string `json:"banner"`
	LastSeen     string `json:"last_seen,omitempty"`
	Technologies string `json:"technologies,omitempty"`
}

// ParsePortKey parses an address/port key and unmaps the address so all port kinds compare
// consistently.
func ParsePortKey(key string) (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(key)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

// portKey formats the canonical address/port key, including brackets for IPv6. The address is
// unmapped, as ParsePortKey unmaps it, so one port has one key.
func portKey(ip string, port int) string {
	if addr, err := netip.ParseAddr(ip); err == nil && port >= 0 && port <= 0xffff {
		return netip.AddrPortFrom(addr.Unmap(), uint16(port)).String()
	}
	return ip + ":" + strconv.Itoa(port)
}

// rebuildPort sets an empty *ip and a zero *port from a port key.
func rebuildPort(key string, ip *string, port *int) {
	if *ip != "" && *port != 0 {
		return
	}
	if ap, ok := ParsePortKey(key); ok {
		if *ip == "" {
			*ip = ap.Addr().String()
		}
		if *port == 0 {
			*port = int(ap.Port())
		}
	}
}

// EncodeBanner preserves binary data and invalid UTF-8 through escaping while keeping text
// readable. DecodeBanner reverses it.
func EncodeBanner(b string) string {
	q := strconv.Quote(b)
	return q[1 : len(q)-1]
}

// DecodeBanner reverses EncodeBanner, leaving unrecognised stored text unchanged.
func DecodeBanner(b string) string {
	if s, err := strconv.Unquote(`"` + b + `"`); err == nil {
		return s
	}
	return b
}

// ShodanBanner keeps the first line or 256 characters, whichever is shorter, then applies the
// same escaping as nyx's own banners.
func ShodanBanner(b string) string {
	if i := strings.IndexAny(b, "\r\n"); i >= 0 {
		b = b[:i]
	}
	return EncodeBanner(webpage.CutRunes(b, maxReportedBanner))
}

// maxReportedBanner is how many characters of a third party's banner are kept.
const maxReportedBanner = 256

// ReportStatus is how nyx's own checks settle a third party's report of a port.
type ReportStatus int

const (
	// ReportHidden: the report is not current or not shown, as when its address is not
	// port-eligible or nyx found the port closed.
	ReportHidden ReportStatus = iota
	// ReportConfirmed: nyx found the port open. Its open_port record stands for the report, so
	// the report is listed with it but not counted, or raised as a finding, on its own.
	ReportConfirmed
	// ReportUnconfirmed: the report stands on its own; nyx has not found the port open.
	ReportUnconfirmed
)

// PortReports applies the rule that nyx's own check of a port supersedes a third party's report
// of it, for counts, findings and any other reader that treats reports apart from nyx's ports.
// A report of a port nyx found closed is hidden (see Kind.ClosedHides); one nyx found open is
// confirmed.
type PortReports struct {
	vis    *Visibility
	opened map[netip.AddrPort]bool
}

// PortReports binds the rule to the open_port records; only current ones confirm a report.
func (v *Visibility) PortReports(openPorts []store.Record) PortReports {
	opened := map[netip.AddrPort]bool{}
	for _, r := range openPorts {
		if ap, ok := ParsePortKey(r.Key); ok && r.Current {
			opened[ap] = true
		}
	}
	return PortReports{vis: v, opened: opened}
}

// Of returns the address/port of r, a reported_port record, and how nyx's checks settle it.
func (p PortReports) Of(r store.Record) (netip.AddrPort, ReportStatus) {
	ap, ok := ParsePortKey(r.Key)
	switch {
	case !ok || !r.Current || !p.vis.shown(ReportedPort.kind(), r):
		return ap, ReportHidden
	case p.opened[ap]:
		return ap, ReportConfirmed
	}
	return ap, ReportUnconfirmed
}

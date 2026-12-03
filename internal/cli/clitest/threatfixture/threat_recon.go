package threatfixture

import (
	"strings"
	"time"

	"github.com/rafaelh/nyx/internal/threatdata/abusive"
	"github.com/rafaelh/nyx/internal/threatdata/spamhaus"
	tdt "github.com/rafaelh/nyx/internal/threatdata/threatdatatest"
)

// Recon DROP tests cover matching, origin-AS lookup, active-copy selection and fallback
// warnings.

// Keep built-in/download fixture dates within the harness clock's fresh window.
var (
	BuiltInAt    = time.Date(2026, 10, 20, 8, 0, 0, 0, time.UTC)
	DownloadedAt = time.Date(2026, 10, 30, 6, 0, 0, 0, time.UTC)
)

const (
	BuiltInDay    = "2026-10-20"
	DownloadedDay = "2026-10-30"
)

// UnreadableDrop supplies newer corrupt downloads with an address absent from built-ins.
var UnreadableDrop = []struct{ Name, Body string }{
	{"not a bundle", "this is not a bundle\n"},
	{"drop_v6 without its metadata row", string(spamhaus.Bundle(
		tdt.DropFile(DownloadedAt, tdt.DropRows([]spamhaus.NetworkEntry{tdt.DropFillerV4, tdt.DropNet("203.0.113.6/32", "SBL6006", "arin")})...),
		[]byte(strings.Join(tdt.DropRows([]spamhaus.NetworkEntry{tdt.DropFillerV6}), "\n")+"\n"),
		tdt.DropFile(DownloadedAt, tdt.AsnDropRows([]spamhaus.ASNEntry{tdt.DropFillerASN})...)))},
	{"an entry listed twice", string(spamhaus.Bundle(
		tdt.DropFile(DownloadedAt, tdt.DropRows([]spamhaus.NetworkEntry{tdt.DropFillerV4, tdt.DropNet("203.0.113.6/32", "SBL6006", "arin"), tdt.DropNet("203.0.113.6/32", "SBL6006", "arin")})...),
		tdt.DropFile(DownloadedAt, tdt.DropRows([]spamhaus.NetworkEntry{tdt.DropFillerV6})...),
		tdt.DropFile(DownloadedAt, tdt.AsnDropRows([]spamhaus.ASNEntry{tdt.DropFillerASN})...)))},
}

// UnreadableIpapi supplies newer corrupt downloads with an address absent from built-ins.
var UnreadableIpapi = []struct {
	Name string
	Snap abusive.Snapshot
}{
	{"under 90% of the stated count", abusive.Snapshot{
		Nets: abusive.List[abusive.NetworkEntry]{Updated: DownloadedDay, Stated: 10, Entries: []abusive.NetworkEntry{tdt.AbNet(1, "203.0.113.6", "203.0.113.6", "High", 70, "New Org", "isp")}},
		ASNs: abusive.List[abusive.ASNEntry]{Updated: DownloadedDay, Stated: 1, Entries: []abusive.ASNEntry{tdt.AbASN(2, 64999, "High", 70, "New AS", "isp")}}}},
	{"a control character", abusive.Snapshot{
		Nets: abusive.List[abusive.NetworkEntry]{Updated: DownloadedDay, Stated: 1, Entries: []abusive.NetworkEntry{tdt.AbNet(1, "203.0.113.6", "203.0.113.6", "High", 70, "New\x07 Org", "isp")}},
		ASNs: abusive.List[abusive.ASNEntry]{Updated: DownloadedDay, Stated: 1, Entries: []abusive.ASNEntry{tdt.AbASN(2, 64999, "High", 70, "New AS", "isp")}}}},
}

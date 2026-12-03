package threatfixture

import (
	"github.com/rafaelh/nyx/internal/threatdata/abusive"
	tdt "github.com/rafaelh/nyx/internal/threatdata/threatdatatest"
)

// Abuse-field tests supply fixed local snapshots because real lists do not contain fixture
// addresses. Matching sends no requests.

const IPAbusiveAddr = "93.184.216.34"

// IPAbusiveSnapshot lists the address in a /24 and a /28 inside it, and AS 64050.
func IPAbusiveSnapshot() *abusive.Snapshot {
	return tdt.AbSnapshot([]abusive.NetworkEntry{
		tdt.AbNet(4001, "93.184.216.0", "93.184.216.255", "High", 80.5, "Outer Org", "isp"),
		tdt.AbNet(4002, "93.184.216.32", "93.184.216.47", "Very High", 100, "Inner, Org & Co", "hosting"),
	}, []abusive.ASNEntry{tdt.AbASN(4003, 64050, "Very High", 99.25, "Bad AS Pty Ltd", "Spamhaus ASN-DROP")})
}

// ---- recon and nyx ip agree ----

// For the same address, origin AS and snapshot, recon's finding names exactly the entries nyx ip reports.
const (
	AbusiveWantNetworks = "93.184.216.32/28 Very High 100% Inner, Org & Co (hosting);93.184.216.0/24 High 80.5% Outer Org (isp)"
	AbusiveWantASN      = "AS64050 Very High 99.25% Bad AS Pty Ltd (Spamhaus ASN-DROP)"
)

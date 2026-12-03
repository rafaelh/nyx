package threatdatatest

import (
	"net/netip"

	"github.com/rafaelh/nyx/internal/threatdata/abusive"
)

func AbNet(rank int, start, end, tag string, score float64, org, typ string) abusive.NetworkEntry {
	return abusive.NetworkEntry{Rank: rank, Start: netip.MustParseAddr(start), End: netip.MustParseAddr(end), ScoreTag: tag, AbuseScore: score, Org: org, OrgType: typ}
}

func AbASN(rank, asn int, tag string, score float64, org, typ string) abusive.ASNEntry {
	return abusive.ASNEntry{Rank: rank, ASN: asn, ScoreTag: tag, AbuseScore: score, Org: org, OrgType: typ}
}

// AbSnapshot is a snapshot of the entries, ready to match, whose lists are dated 2026-11-21
// (networks) and 2026-11-20 (ASNs).
func AbSnapshot(nets []abusive.NetworkEntry, asns []abusive.ASNEntry) *abusive.Snapshot {
	return AbSnapshotOn("2026-11-21", "2026-11-20", nets, asns)
}

// AbSnapshotOn fixes both list dates and accurate stated counts.
func AbSnapshotOn(netsDate, asnsDate string, nets []abusive.NetworkEntry, asns []abusive.ASNEntry) *abusive.Snapshot {
	return abusive.Load(abusive.Snapshot{
		Nets: abusive.List[abusive.NetworkEntry]{Updated: netsDate, Stated: len(nets), Entries: nets},
		ASNs: abusive.List[abusive.ASNEntry]{Updated: asnsDate, Stated: len(asns), Entries: asns},
	})
}

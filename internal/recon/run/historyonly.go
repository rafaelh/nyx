package run

import (
	"net/netip"
	"slices"

	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// HistoryOnly returns a predicate for addresses that only Historical procedures observe, given
// the stored ip records. Such addresses may no longer belong to the engagement. It returns nil
// when none of the procedures is Historical.
func HistoryOnly(procedures []Procedure, ips []store.Record) func(netip.Addr) bool {
	return historyOnly(historicalNames(procedures), ips)
}

// historicalNames are the names of the Historical procedures.
func historicalNames(procedures []Procedure) map[string]bool {
	historical := map[string]bool{}
	for _, p := range procedures {
		if _, ok := p.(Historical); ok {
			historical[p.Name()] = true
		}
	}
	return historical
}

// historyOnly is HistoryOnly given the names of the Historical procedures.
func historyOnly(historical map[string]bool, ips []store.Record) func(netip.Addr) bool {
	if len(historical) == 0 {
		return nil
	}
	only := map[netip.Addr]bool{}
	for _, rec := range ips {
		a, ok := ipaddr.Parse(rec.Key)
		if !ok || !rec.Current || len(rec.Producers) == 0 {
			continue
		}
		if slices.ContainsFunc(rec.Producers, func(s string) bool { return !historical[s] }) {
			continue
		}
		only[a] = true
	}
	return func(a netip.Addr) bool { return only[a] }
}

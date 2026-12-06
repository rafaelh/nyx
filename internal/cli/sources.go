package cli

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/lookup/cve"
	"github.com/rafaelh/nyx/internal/lookup/iplookup"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/setup/keycheck"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// declaredSources is every hostname or pattern nyx contacts as a third-party source: each
// procedure's Sources() in procs (the full list, not the one --skip or --only leaves), nyx ip's and
// nyx cve's sources, the threat-data sources and the key tests' hosts.
func declaredSources(procs []run.Procedure) []string {
	var out []string
	for _, p := range procs {
		out = append(out, p.Sources()...)
	}
	out = append(out, iplookup.SourceHosts()...)
	out = append(out, cve.Host, threatdata.SpamhausHost, threatdata.IpapiHost)
	return append(out, keycheck.Hosts()...)
}

// sourceProblems adds a problem named sources.base_urls for each key of src.BaseURLs that no
// declared source matches, and, when relaySet, for each http base URL: a relay would carry it
// unencrypted.
func sourceProblems(src config.Sources, declared []string, relaySet bool, probs *clierr.Problems) {
	const key = "sources.base_urls"
	for _, host := range slices.Sorted(maps.Keys(src.BaseURLs)) {
		if !slices.ContainsFunc(declared, func(d string) bool { return egress.MatchSource(d, host) }) {
			probs.Add(key, host, fmt.Sprintf("%s: %s: no source nyx contacts has this hostname", key, host),
				"give a hostname one of nyx's sources contacts, such as api.shodan.io")
			continue
		}
		if base := src.BaseURLs[host]; relaySet && strings.HasPrefix(base, "http://") {
			probs.Add(key, base, fmt.Sprintf("%s: %s: invalid value %q: http is not allowed while a SOCKS5 relay is set", key, host, base),
				"use an https base URL, or remove the relay")
		}
	}
}

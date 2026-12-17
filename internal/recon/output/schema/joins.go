package schema

import (
	"fmt"
	"slices"
	"strings"
	"sync"
)

// The asset keys of a Join, in the order Joins lists the groups.
const (
	keyHostname    = "hostname"
	keyAddress     = "address"
	keyAddressPort = "address:port"
	keyOrigin      = "origin"
	keyURL         = "url"
)

// notAssets are the columns that are typed as a host, an address or a URL but do not name the
// row's own asset, so that no join group holds them: a value that matches another file's asset
// there is by chance.
var notAssets = []struct{ file, column, why string }{
	{"ips.csv", "asn", "an AS number, not an address"},
	{"ips.csv", "registrant_netblock", "a netblock, not an address"},
	{"risk-abusive-network.csv", "asn", "listed AS numbers, not addresses"},
	{"web-services.csv", "redirect", "where the service leads to, not the service"},
	{"web-services.csv", "final_url", "where the service leads to, not the service"},
	{"code-mentions.csv", "url", "a link to a file on GitHub, not an asset of the engagement"},
	{"risk-code-secret.csv", "url", "a link to a file on GitHub, not an asset of the engagement"},
}

// extraMembers are the members that neither a column's type nor a findings link gives: the root
// columns, which hold a domain name that the schema types as text.
var extraMembers = []struct{ key, file, column string }{
	{keyHostname, "third-parties.csv", "root"},
	{keyHostname, "code-mentions.csv", "root"},
	{keyHostname, "risk-code-secret.csv", "root"},
}

// joins is built from the schema once, when nyx help files first asks, not at every start.
var joins = sync.OnceValue(buildJoins)

// Joins are the groups of file columns that describe the same asset, for nyx help files. A group
// is one asset key, and its members are the columns of the files whose values, made into that
// key, name an asset: every column typed as a host, an address or a URL, and the key columns of
// every findings link. The caller may not change them.
func Joins() []Join { return joins() }

// buildJoins collects the members of each group from the typed columns, the findings links and
// extraMembers. A group lists its members in the order of the files. It panics on a link whose key
// it cannot classify, so that a new kind of link is given a group.
func buildJoins() []Join {
	keys := []string{keyHostname, keyAddress, keyAddressPort, keyOrigin, keyURL}
	members := map[string][]JoinMember{}
	seen := map[string]bool{}
	put := func(key string, f File, k Key) {
		id := key + "|" + f.Name + "|" + strings.Join(k.Columns(), ",")
		if !seen[id] {
			seen[id] = true
			members[key] = append(members[key], JoinMember{File: f.Name, Columns: k.Columns(), How: howKey(key, f, k)})
		}
	}
	for _, f := range files {
		for _, c := range f.Columns {
			if slices.ContainsFunc(notAssets, func(n struct{ file, column, why string }) bool { return n.file == f.Name && n.column == c.Name }) {
				continue
			}
			switch c.Type {
			case Host:
				put(keyHostname, f, Key{Column: c.Name})
			case Address:
				put(keyAddress, f, Key{Column: c.Name})
				if p, ok := f.Column("port"); ok && p.Type == Number {
					put(keyAddressPort, f, Key{Column: c.Name, Port: p.Name})
				}
			case URL:
				put(keyURL, f, Key{Column: c.Name})
			case ByColumn, ByContent:
				put(keyHostname, f, Key{Column: c.Name})
				put(keyAddress, f, Key{Column: c.Name})
			case Text, Date, Number, Severity, Confidence, YesNo, Status, Code:
			}
		}
	}
	for _, f := range files {
		for _, ln := range f.Findings {
			risk := MustLookup(RiskFile(ln.Category))
			key := linkKey(f, risk, ln)
			put(key, f, ln.Row)
			put(key, risk, ln.Finding)
		}
	}
	for _, x := range extraMembers {
		put(x.key, MustLookup(x.file), Key{Column: x.column})
	}
	order := map[string]int{}
	for i, f := range files {
		order[f.Name] = i
	}
	var out []Join
	for _, key := range keys {
		ms := members[key]
		slices.SortStableFunc(ms, func(a, b JoinMember) int { return order[a.File] - order[b.File] })
		out = append(out, Join{Key: key, Members: ms})
	}
	return out
}

// linkKey is the asset key of the group that holds both sides of ln: address:port when a key adds
// a port, origin when a key cuts a path, and otherwise the type of the columns it reads.
func linkKey(f, risk File, ln Link) string {
	switch {
	case ln.Row.Port != "" || ln.Finding.Port != "":
		return keyAddressPort
	case ln.Row.Less != "" || ln.Finding.Less != "":
		return keyOrigin
	}
	for _, t := range []Type{ColumnOf(f.Name, ln.Row.Column).Type, ColumnOf(risk.Name, ln.Finding.Column).Type} {
		switch t {
		case Host:
			return keyHostname
		case Address:
			return keyAddress
		case URL:
			return keyURL
		case Text, Date, Number, Severity, Confidence, YesNo, Status, ByColumn, ByContent, Code:
		}
	}
	panic(fmt.Sprintf("schema: the link of %s to %s findings has a key of no asset type", f.Name, ln.Category))
}

// howKey says in one line how the value of k's columns in a row of f becomes the key of a group.
func howKey(group string, f File, k Key) string {
	switch {
	case k.Port != "":
		return fmt.Sprintf("combine %s and %s as address:port, with brackets around IPv6 addresses (e.g. [2001:db8::1]:443). Compare ignoring case",
			k.Column, k.Port)
	case k.Less != "":
		return fmt.Sprintf("remove the trailing %s from the %s to get the origin. Compare ignoring case", k.Less, k.Column)
	}
	how := howColumn(group, ColumnOf(f.Name, k.Column))
	if group == keyHostname && f.Name == "resolutions.csv" && k.Column == "value" {
		how += ". For MX, take the hostname after the preference. For SRV, take the hostname after the priority, weight and port"
	}
	return how
}

// howColumn says how a column's value becomes the key of group when the column alone makes it.
func howColumn(group string, c Column) string {
	list := ""
	if c.Sep != "" {
		list = fmt.Sprintf("each of the values in the list, separated by %q: ", c.Sep)
	}
	switch group {
	case keyHostname:
		switch c.Type {
		case Host:
			return list + "a host name, compared ignoring case"
		case ByColumn:
			return fmt.Sprintf("use the value if %s identifies a hostname. Compare ignoring case", c.By)
		case ByContent:
			return "use the value if it contains a hostname. Compare ignoring case"
		case Text, Address, URL, Date, Number, Severity, Confidence, YesNo, Status, Code:
		}
		return list + "a domain name, compared ignoring case"
	case keyAddress:
		switch c.Type {
		case ByColumn:
			return fmt.Sprintf("use the value if %s identifies an IP address. Compare ignoring case", c.By)
		case ByContent:
			return "use the value if it contains an IP address. Compare ignoring case"
		case Text, Host, Address, URL, Date, Number, Severity, Confidence, YesNo, Status, Code:
		}
		return list + "an IP address, compared ignoring case"
	case keyAddressPort:
		return "use the address:port value of a banner finding as written, including brackets around IPv6 addresses. Compare ignoring case"
	case keyOrigin:
		return "use the stored origin (scheme, host and port) and compare ignoring case"
	}
	return list + "the whole URL, compared ignoring case"
}

package config

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/viper"

	"github.com/rafaelh/nyx/internal/clierr"
)

// The dns section of the config file and its three settings.
const (
	dnsKey          = "dns"
	dnsResolversKey = "dns.resolvers"
	dnsTCPOnlyKey   = "dns.tcp_only"
	dnsLocalKey     = "dns.local_resolver"

	// defaultDNSPort is the port of a resolver address given without one.
	defaultDNSPort = 53
)

// PublicResolvers are the resolvers nyx's own resolver asks while dns.resolvers is not set.
var PublicResolvers = []netip.AddrPort{
	netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("8.8.8.8:53"), netip.MustParseAddrPort("9.9.9.9:53"),
}

// ResolverText writes a resolver address as ParseResolver reads it back: the IP alone on port 53,
// and IP:port or [IPv6]:port on any other.
func ResolverText(a netip.AddrPort) string {
	if a.Port() == defaultDNSPort {
		return a.Addr().String()
	}
	return a.String()
}

// resolverList writes resolver addresses as setup shows a list of them.
func resolverList(addrs []netip.AddrPort) string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = ResolverText(a)
	}
	return strings.Join(out, ", ")
}

// dnsDefaultText is how setup shows the default of a dns setting, and ok is whether key is one.
func dnsDefaultText(key string) (text string, ok bool) {
	switch key {
	case dnsResolversKey:
		return resolverList(PublicResolvers), true
	case dnsTCPOnlyKey:
		return "false", true
	case dnsLocalKey:
		return "this machine's resolver", true
	}
	return "", false
}

// dnsSettingText formats a dns setting of d as setup shows it: the resolvers as ResolverText
// writes them, separated by ", ", and tcp_only as true or false. ok is whether key is one.
func dnsSettingText(d DNS, key string) (text string, ok bool) {
	switch key {
	case dnsResolversKey:
		return resolverList(d.Resolvers), true
	case dnsTCPOnlyKey:
		return strconv.FormatBool(d.TCPOnly), true
	case dnsLocalKey:
		if !d.Local.IsValid() {
			return "", true
		}
		return ResolverText(d.Local), true
	}
	return "", false
}

// DNS is the dns settings: the resolvers nyx's own resolver asks, whether every query goes over
// TCP, and the resolver nyx ip asks for its machine-local lookups. The zero value is the
// default: the public resolvers, UDP with TCP after a truncated answer, and this machine's
// resolver.
type DNS struct {
	// Resolvers replace the public resolvers when set. Each is unmapped; localhost is 127.0.0.1.
	Resolvers []netip.AddrPort
	TCPOnly   bool
	// Local, when valid, replaces this machine's resolver for nyx ip's machine-local lookups.
	Local netip.AddrPort
}

// LocalName is how messages name dns.local_resolver, with its address, or "" when it is not set.
func (d DNS) LocalName() string {
	if !d.Local.IsValid() {
		return ""
	}
	return dnsLocalKey + " (" + d.Local.String() + ")"
}

// ParseResolver parses one resolver address: an IP, localhost, IP:port or [IPv6]:port, the port
// defaulting to 53. The address is unmapped, and localhost is 127.0.0.1 with no name lookup. When
// it is invalid, why says what is wrong and hint, when set, how to fix it.
func ParseResolver(s string) (addr netip.AddrPort, why, hint string) {
	const asIP = "nyx does no name lookup for a resolver; give its IP address"
	switch {
	case s == "":
		return netip.AddrPort{}, "it is empty", "give the resolver's IP address, for example 10.0.0.2 or 10.0.0.2:53"
	case strings.TrimSpace(s) != s:
		return netip.AddrPort{}, "it has blanks around the address", "remove the blanks"
	case strings.ContainsAny(s, " \t,"):
		return netip.AddrPort{}, "it holds several addresses in one string", "give each address as its own list entry"
	case strings.Contains(s, "://"):
		return netip.AddrPort{}, "it has a scheme prefix", "give the resolver as an IP address or IP:port, with no scheme"
	case strings.ContainsAny(s, "@/"):
		return netip.AddrPort{}, "it is not an IP address or IP:port", asIP
	}
	ip, err := netip.ParseAddr(s)
	port := uint16(defaultDNSPort)
	switch {
	case err == nil:
	case strings.EqualFold(s, "localhost"):
		ip = localhostAddr
	case strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]"):
		return netip.AddrPort{}, "an IPv6 address in brackets needs a port", "drop the brackets, or add a port, for example [::1]:53"
	default:
		host, portText, bracketed, ok := splitRelay(s)
		if !ok {
			return netip.AddrPort{}, "it is not an IP address or IP:port", asIP
		}
		if port, ok = parsePort(portText); !ok {
			return netip.AddrPort{}, badPort, ""
		}
		if !bracketed && strings.EqualFold(host, "localhost") {
			ip = localhostAddr
			break
		}
		ip, err = netip.ParseAddr(host)
		switch {
		case err != nil:
			return netip.AddrPort{}, "the host must be an IP address or localhost", asIP
		case ip.Zone() == "" && bracketed != ip.Is6():
			return netip.AddrPort{}, "it is not IP:port", "put an IPv6 address, and only an IPv6 address, in brackets, for example [::1]:53"
		}
	}
	switch {
	case ip.Zone() != "":
		return netip.AddrPort{}, "an address with a zone is not supported", ""
	case ip.Unmap().IsUnspecified():
		return netip.AddrPort{}, "an unspecified address is not a resolver", ""
	case ip.Unmap().IsMulticast():
		return netip.AddrPort{}, "a multicast address is not a resolver", ""
	}
	return netip.AddrPortFrom(ip.Unmap(), port), "", ""
}

// checkDNS validates the dns section of v, adding a problem named dns or dns.<key> for each
// fault, and returns the settings it holds. An invalid setting is left at its default.
func checkDNS(v *viper.Viper, probs *clierr.Problems) DNS {
	var d DNS
	raw := v.Get(dnsKey)
	if raw == nil {
		return d
	}
	section, ok := raw.(map[string]any)
	if !ok {
		probs.Add(dnsKey, fmt.Sprint(raw), "dns: must be a section holding resolvers, tcp_only or local_resolver", "")
		return d
	}
	for _, k := range slices.Sorted(maps.Keys(section)) {
		if k != "resolvers" && k != "tcp_only" && k != "local_resolver" {
			probs.Add(dnsKey+"."+k, "", fmt.Sprintf("dns.%s: unknown setting", k), "the dns settings are resolvers, tcp_only and local_resolver")
		}
	}
	d.Resolvers = checkResolvers(section["resolvers"], probs)
	d.TCPOnly = checkTCPOnly(section["tcp_only"], probs)
	d.Local = checkLocalResolver(section["local_resolver"], probs)
	return d
}

// checkResolvers reads dns.resolvers: one address as a string, or a list of them. An empty
// string or list is the default.
func checkResolvers(raw any, probs *clierr.Problems) []netip.AddrPort {
	var entries []string
	ok := true // false once an entry is invalid
	switch val := raw.(type) {
	case nil:
		return nil
	case string:
		if val == "" {
			return nil
		}
		if strings.ContainsAny(strings.TrimSpace(val), " \t,") {
			probs.Add(dnsResolversKey, val, fmt.Sprintf("%s: invalid value %q: several addresses in one string", dnsResolversKey, val),
				`make it a list, for example ["10.0.0.2", "10.0.0.3"]`)
			return nil
		}
		entries = []string{val}
	case []any:
		for _, e := range val {
			s, isText := e.(string)
			if !isText || s == "" {
				probs.Add(dnsResolversKey, fmt.Sprint(e), fmt.Sprintf("%s: invalid entry %v: each entry must be an address", dnsResolversKey, e),
					`give each resolver as an address, for example ["10.0.0.2", "10.0.0.3:53"]`)
				ok = false // the string entries are still checked below, so every problem is reported
				continue
			}
			entries = append(entries, s)
		}
	default:
		probs.Add(dnsResolversKey, fmt.Sprint(raw), fmt.Sprintf("%s: invalid value %v: must be an address or a list of addresses", dnsResolversKey, raw),
			`for example ["10.0.0.2", "10.0.0.3:53"]`)
		return nil
	}
	var out []netip.AddrPort
	written := map[netip.AddrPort]string{}
	for _, e := range entries {
		addr, why, hint := ParseResolver(e)
		if why != "" {
			probs.Add(dnsResolversKey, e, fmt.Sprintf("%s: invalid value %q: %s", dnsResolversKey, e, why), hint)
			ok = false
			continue
		}
		if first, dup := written[addr]; dup {
			probs.Add(dnsResolversKey, e, fmt.Sprintf("%s: %q and %q are the same resolver (%s)", dnsResolversKey, first, e, addr), "list each resolver once")
			ok = false
			continue
		}
		written[addr] = e
		out = append(out, addr)
	}
	if !ok {
		return nil
	}
	return out
}

// checkTCPOnly reads dns.tcp_only as an on/off setting, as permutations.enabled is read. An
// empty value is false.
func checkTCPOnly(raw any, probs *clierr.Problems) bool {
	var text string
	switch val := raw.(type) {
	case nil:
		return false
	case bool:
		return val
	case []any, map[string]any:
		probs.Add(dnsTCPOnlyKey, fmt.Sprint(raw), fmt.Sprintf("%s: invalid value %v: not true or false", dnsTCPOnlyKey, raw), "")
		return false
	default:
		text = strings.TrimSpace(fmt.Sprint(val))
	}
	if text == "" {
		return false
	}
	on, err := strconv.ParseBool(text)
	if err != nil {
		probs.Add(dnsTCPOnlyKey, text, fmt.Sprintf("%s: invalid value %q: not true or false", dnsTCPOnlyKey, text), "")
		return false
	}
	return on
}

// checkLocalResolver reads dns.local_resolver: one address. An empty value is the default.
func checkLocalResolver(raw any, probs *clierr.Problems) netip.AddrPort {
	switch val := raw.(type) {
	case nil:
		return netip.AddrPort{}
	case string:
		if val == "" {
			return netip.AddrPort{}
		}
		addr, why, hint := ParseResolver(val)
		if why != "" {
			if strings.TrimSpace(val) == val && strings.ContainsAny(val, " \t,") {
				hint = "give one address"
			}
			probs.Add(dnsLocalKey, val, fmt.Sprintf("%s: invalid value %q: %s", dnsLocalKey, val, why), hint)
		}
		return addr
	case []any:
		probs.Add(dnsLocalKey, fmt.Sprint(raw), dnsLocalKey+": it is a list", "give one address; quote an IPv6 address")
	default:
		probs.Add(dnsLocalKey, fmt.Sprint(raw), fmt.Sprintf("%s: invalid value %v: must be one address", dnsLocalKey, raw), "")
	}
	return netip.AddrPort{}
}

// Network is the settings that decide where nyx's traffic goes: the relay, the dns settings and
// the sources settings.
type Network struct {
	Relay   Relay
	DNS     DNS
	Sources Sources
}

// LoadNetwork reads only the relay, dns and sources settings from the config file at path
// (the default path when explicit is false), checking them as Load does. A missing default file
// is the defaults; an explicit missing file, or an unreadable or unparseable file, is an error.
// Every other setting, including unknown keys, is ignored. The error is a clierr.Problems that
// quotes no credential.
func LoadNetwork(path string, explicit bool, env Env) (Network, error) {
	var probs clierr.Problems
	v, data := readNetworkConfig(path, explicit, env, &probs)
	if v == nil {
		return Network{}, probs.Err()
	}
	// With an invalid address the relay is not set, but its valid credentials are kept so that
	// the caller can redact them (see relaySettings.check).
	n := Network{Relay: readRelaySettings(v).check(&probs)}
	n.DNS = checkDNS(v, &probs)
	n.Sources = checkSources(data, env.home(), &probs)
	return n, probs.Err()
}

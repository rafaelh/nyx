package config

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
)

// The sources section of the config file and its two settings.
const (
	sourcesKey         = "sources"
	sourcesBaseURLsKey = "sources.base_urls"
	sourcesCAFileKey   = "sources.ca_file"
)

// Sources is the sources section of the config file: where third-party source requests go and
// which extra CAs they trust. The zero value is the default: every source contacted directly,
// trusting only the system roots.
type Sources struct {
	// BaseURLs maps a normalised source hostname to the base URL its requests go to, normalised
	// as scheme://host[:port].
	BaseURLs map[string]string
	// CAFile is sources.ca_file as written, after ~ expansion, for messages.
	CAFile string
	// CAs are the certificates parsed from CAFile.
	CAs []*x509.Certificate
}

// checkSources reads and validates the sources section of the config file's bytes, adding a
// problem named sources or sources.<key> for each fault, and returns the settings it holds. An
// invalid setting is left at its default. It reads the file with yaml.v3 rather than viper,
// which lowercases keys and so merges two keys that differ only in case. Section and setting
// names still match case-insensitively, as viper matches them. A file that doesn't parse adds
// nothing here: the caller reports it.
func checkSources(data []byte, home string, probs *clierr.Problems) Sources {
	var s Sources
	section, names := sourcesSection(data)
	if len(names) > 1 {
		// Two sections differing only in case are reported, not merged or one dropped.
		probs.Add(sourcesKey, "", fmt.Sprintf("sources: %q and %q name the same section", names[0], names[1]),
			"write the sources section once")
		return s
	}
	if section == nil || section.Tag == "!!null" {
		return s
	}
	if section.Kind != yaml.MappingNode {
		probs.Add(sourcesKey, "", "sources: must be a section holding base_urls or ca_file", "")
		return s
	}
	written := map[string]string{} // setting name → the name as written
	for i := 0; i+1 < len(section.Content); i += 2 {
		k, v := section.Content[i], resolveAlias(section.Content[i+1])
		name := strings.ToLower(k.Value)
		if first, ok := written[name]; ok && (name == "base_urls" || name == "ca_file") {
			// A setting written twice, differing only in case, is reported and not used.
			probs.Add(sourcesKey+"."+name, "", fmt.Sprintf("sources.%s: %q and %q name the same setting", name, first, k.Value),
				"give each setting once")
			if name == "base_urls" {
				s.BaseURLs = nil
			} else {
				s.CAFile, s.CAs = "", nil
			}
			continue
		}
		written[name] = k.Value
		switch name {
		case "base_urls":
			s.BaseURLs = checkBaseURLs(v, probs)
		case "ca_file":
			s.CAFile, s.CAs = checkCAFile(v, home, probs)
		default:
			probs.Add(sourcesKey+"."+k.Value, "", fmt.Sprintf("sources.%s: unknown setting", k.Value),
				"the sources settings are base_urls and ca_file")
		}
	}
	return s
}

// sourcesSection is the value of the file's top-level sources key, matched case-insensitively,
// or nil when there is none or the file doesn't parse as a mapping. names are the keys that
// matched, as written: more than one is a section written twice in different case.
func sourcesSection(data []byte) (section *yaml.Node, names []string) {
	// Decoding into a node keeps a key written twice, which decoding into a map rejects as the
	// parse error the caller reports.
	var doc yaml.Node
	var asMap map[string]any
	if len(data) == 0 || yaml.Unmarshal(data, &asMap) != nil || yaml.Unmarshal(data, &doc) != nil || len(doc.Content) == 0 {
		return nil, nil
	}
	root := resolveAlias(doc.Content[0])
	if root.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if strings.EqualFold(root.Content[i].Value, sourcesKey) {
			section = resolveAlias(root.Content[i+1])
			names = append(names, root.Content[i].Value)
		}
	}
	return section, names
}

// resolveAlias is the node an alias points to, or n itself.
func resolveAlias(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// isText reports whether n is a scalar YAML reads as a string.
func isText(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.Tag == "!!str" }

// checkBaseURLs reads sources.base_urls: a mapping from source hostnames to base URLs. Every
// entry is checked, so every problem is reported, but no broker is kept for an invalid one.
func checkBaseURLs(n *yaml.Node, probs *clierr.Problems) map[string]string {
	if n.Tag == "!!null" {
		return nil
	}
	if n.Kind != yaml.MappingNode {
		probs.Add(sourcesBaseURLsKey, "", sourcesBaseURLsKey+": must be a mapping from source hostnames to base URLs",
			`for example {"api.shodan.io": "https://shodan.broker.example"}`)
		return nil
	}
	out := map[string]string{}
	written := map[string]string{} // normalised host → the key as written
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := resolveAlias(n.Content[i]), resolveAlias(n.Content[i+1])
		if !isText(k) {
			probs.Add(sourcesBaseURLsKey, "", fmt.Sprintf("%s: key %s: must be a hostname", sourcesBaseURLsKey, k.Value), "")
			continue
		}
		host, why := sourceHostKey(k.Value)
		if why != "" {
			probs.Add(sourcesBaseURLsKey, k.Value, fmt.Sprintf("%s: key %q: %s", sourcesBaseURLsKey, k.Value, why),
				"give one hostname a source contacts, such as api.shodan.io")
			continue
		}
		if first, ok := written[host]; ok {
			probs.Add(sourcesBaseURLsKey, k.Value, fmt.Sprintf("%s: %q and %q name the same host, %s", sourcesBaseURLsKey, first, k.Value, host),
				"give each hostname once")
			delete(out, host) // no broker for a host given twice
			continue
		}
		written[host] = k.Value
		if !isText(v) {
			probs.Add(sourcesBaseURLsKey, "", fmt.Sprintf("%s: %s: must be a base URL", sourcesBaseURLsKey, k.Value), "")
			continue
		}
		base, why := parseBaseURL(v.Value)
		if why != "" {
			probs.Add(sourcesBaseURLsKey, relayValue(v.Value), baseURLMessage(k.Value, v.Value, why),
				"give the broker as https://host[:port]")
			continue
		}
		out[host] = base
	}
	return out
}

// sourceHostKey normalises a key of sources.base_urls, or says why it is not one hostname.
func sourceHostKey(k string) (host, why string) {
	host = dnsname.Normalise(k)
	switch {
	case host == "":
		return "", "it is empty"
	case strings.Contains(host, "*"):
		return "", "a pattern is not accepted; give one hostname"
	}
	return host, ""
}

// baseURLMessage words a problem with a base URL, quoting it unless it holds an @, which may
// mean a username or password.
func baseURLMessage(key, val, why string) string {
	if v := relayValue(val); v != "" || val == "" {
		return fmt.Sprintf("%s: %s: invalid value %q: %s", sourcesBaseURLsKey, key, v, why)
	}
	return fmt.Sprintf("%s: %s: invalid value: %s", sourcesBaseURLsKey, key, why)
}

// parseBaseURL checks a base URL, which must be scheme://host[:port] with at most a lone trailing
// slash, and returns it normalised: the host lowercased without a trailing dot, an IPv6 literal
// in brackets, and the port without leading zeros. why says what is wrong with an invalid one.
// The raw string is checked as well as url.Parse's fields, which keep no trace of a lone ? or #
// and don't range-check the port.
func parseBaseURL(s string) (base, why string) {
	const shape = "it must be scheme://host[:port]"
	if strings.ContainsAny(s, "?#") {
		return "", "it has a query or fragment; " + shape
	}
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Opaque != "" || u.Scheme == "":
		return "", shape
	case u.User != nil:
		return "", "it has a username or password"
	case u.Path != "" && u.Path != "/":
		return "", "it has a path; " + shape
	case u.Hostname() == "":
		return "", "it has no host"
	}
	hostport := u.Host
	var port string
	if i := strings.LastIndex(hostport, ":"); i >= 0 && !strings.HasSuffix(hostport, "]") {
		p, ok := parsePort(hostport[i+1:])
		if !ok {
			return "", badPort
		}
		port = fmt.Sprint(p)
	}
	host := dnsname.Normalise(u.Hostname())
	var loopback bool
	if ip, err := netip.ParseAddr(host); err == nil {
		switch {
		case ip.Zone() != "":
			return "", "an address with a zone is not supported"
		case ip.Is6() != strings.HasPrefix(hostport, "["):
			return "", shape
		}
		loopback = ip.Unmap().IsLoopback()
		host = ip.String()
		if ip.Is6() {
			host = "[" + host + "]"
		}
	} else {
		loopback = host == "localhost"
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !loopback {
			return "", "http is allowed only to a loopback host"
		}
	default:
		return "", "the scheme must be https, or http to a loopback host"
	}
	base = u.Scheme + "://" + host
	if port != "" {
		base += ":" + port
	}
	return base, ""
}

// checkCAFile reads sources.ca_file: the path of a PEM file holding one or more CA certificates.
// It returns the path after ~ expansion and the certificates, or neither when the setting is
// unset or invalid. Problems give the path, never the file's content.
func checkCAFile(n *yaml.Node, home string, probs *clierr.Problems) (string, []*x509.Certificate) {
	if n.Tag == "!!null" {
		return "", nil
	}
	if !isText(n) {
		probs.Add(sourcesCAFileKey, "", sourcesCAFileKey+": must be the path of a PEM file", "")
		return "", nil
	}
	if n.Value == "" {
		return "", nil
	}
	path := expandHome(n.Value, home)
	data, err := os.ReadFile(path)
	if err != nil {
		probs.Add(sourcesCAFileKey, path, fmt.Sprintf("%s: %s: %s", sourcesCAFileKey, path, ErrorText(err)), "")
		return "", nil
	}
	var cas []*x509.Certificate
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			probs.Add(sourcesCAFileKey, path, fmt.Sprintf("%s: %s: a certificate in it can't be parsed", sourcesCAFileKey, path),
				"check that every CERTIFICATE block is complete")
			return "", nil
		}
		cas = append(cas, c)
	}
	if len(cas) == 0 {
		probs.Add(sourcesCAFileKey, path, fmt.Sprintf("%s: %s: holds no PEM certificate", sourcesCAFileKey, path), "")
		return "", nil
	}
	return path, cas
}

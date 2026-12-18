package notes

import (
	"net/netip"
	"strings"

	"github.com/rafaelh/nyx/internal/input"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/knowledge/ipaddr"
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// Value is one value a note can be about: its kind and its text as nyx's files write it. A
// finding's text is "<category> <asset>", and a technology's is "<name>" or "<name>:<version>".
type Value struct {
	Kind Kind
	Text string
}

// String is the value as the viewer labels it: "<kind> <text>".
func (v Value) String() string {
	return v.Kind.String() + " " + v.Text
}

// Key is the canonical form two values compare by. Two values are the same value when their
// keys are equal, and values of different kinds never are.
type Key string

// Key is the value's canonical key. ok is false when the text isn't a value of its kind. A URL
// that doesn't normalise is still a value, and compares exactly.
func (v Value) Key() (k Key, ok bool) {
	text := strings.TrimSpace(v.Text)
	var s string
	switch v.Kind {
	case Hostname:
		s, ok = hostnameKey(text)
	case IP:
		s, ok = ipKey(text)
	case IPPort:
		s, ok = ipPortKey(text)
	case URL:
		s, ok = urlKey(text)
	case Finding:
		s, ok = findingKey(text)
	case Technology:
		s, ok = technologyKey(text)
	case ASN:
		s, ok = asnKey(text)
	case Netblock:
		s, ok = netblockKey(text)
	}
	if !ok {
		return "", false
	}
	return Key(v.Kind.String() + " " + s), true
}

// Implied is the value a line that shows v also shows: a URL's host, as a hostname or an IP,
// and an IP:port's IP. ok is false for a value of any other kind, which implies nothing.
func (v Value) Implied() (implied Value, ok bool) {
	text := strings.TrimSpace(v.Text)
	switch v.Kind {
	case URL:
		host := weburl.HostOfURL(text)
		if host == "" {
			return Value{}, false
		}
		if h, ok := Classify(host, ""); ok && (h.Kind == Hostname || h.Kind == IP) {
			return h, true
		}
		return Value{}, false
	case IPPort:
		ap, ok := parseIPPort(text)
		if !ok {
			return Value{}, false
		}
		return Value{IP, ap.Addr().String()}, true
	case Hostname, IP, Finding, Technology, ASN, Netblock:
	}
	return Value{}, false
}

// Unversioned reports whether v is a technology with no version, such as the technologies
// file's heading offers: a note on it applies only where no version is known.
func (v Value) Unversioned() bool {
	if v.Kind != Technology {
		return false
	}
	name, version := splitTechnology(strings.TrimSpace(v.Text))
	return name != "" && version == ""
}

// splitTechnology splits a technology at its first ":", as the CSVs write it.
func splitTechnology(text string) (name, version string) {
	name, version, _ = strings.Cut(text, ":")
	return name, version
}

func technologyKey(text string) (string, bool) {
	name, version := splitTechnology(text)
	if name == "" {
		return "", false
	}
	if version == "" {
		return strings.ToLower(name), true
	}
	return strings.ToLower(name) + ":" + strings.ToLower(version), true
}

func hostnameKey(text string) (string, bool) {
	h := dnsname.Normalise(text)
	return h, isHostname(h)
}

// wildcardNameKey is a wildcard certificate name, such as *.example.com, normalised as a hostname.
func wildcardNameKey(text string) (string, bool) {
	h := dnsname.Normalise(text)
	base, ok := strings.CutPrefix(h, "*.")
	return h, ok && isHostname(base)
}

// isHostname reports whether the normalised h is a dotted hostname. A name of only digits and
// dots, such as an invalid address, is not one, as input.ParseHostname says.
func isHostname(h string) bool {
	return dnsname.IsHostname(h) && strings.Trim(h, "0123456789.") != ""
}

func ipKey(text string) (string, bool) {
	a, ok := input.IPLiteral(text)
	if !ok {
		return "", false
	}
	return a.String(), true
}

func ipPortKey(text string) (string, bool) {
	ap, ok := parseIPPort(text)
	if !ok {
		return "", false
	}
	return ap.String(), true
}

// parseIPPort is text as an IP:port with its address normalised (ipaddr.OfPort), or false when
// it isn't one or its address has a zone.
func parseIPPort(text string) (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(text)
	if err != nil || ap.Addr().Zone() != "" {
		return netip.AddrPort{}, false
	}
	return ipaddr.OfPort(ap), true
}

// urlKey is the normalised URL, or the text itself, marked so that it never equals a normalised
// one, when the URL doesn't normalise.
func urlKey(text string) (string, bool) {
	if text == "" {
		return "", false
	}
	if n, ok := weburl.NormaliseURL(text); ok {
		return "n " + n, true
	}
	return "x " + text, true
}

// Origin is the normalised URL cut to its scheme and authority, the asset of a finding about a
// web origin. ok is false when the URL doesn't normalise.
func Origin(text string) (string, bool) {
	n, ok := weburl.NormaliseURL(text)
	if !ok {
		return "", false
	}
	o := weburl.OriginOfURL(n)
	return o, o != ""
}

func asnKey(text string) (string, bool) {
	s, err := input.ParseASN(text)
	return s, err == nil
}

func netblockKey(text string) (string, bool) {
	p, err := input.ParseCIDR(text)
	if err != nil {
		return "", false
	}
	return p.String(), true
}

// knownCategory reports whether category is a category of finding this nyx knows: one the schema
// has a findings file for. A finding of any other category belongs to a newer nyx and is kept as
// written.
func knownCategory(category string) bool {
	_, ok := schema.Lookup(schema.RiskFile(category))
	return ok
}

// splitFinding splits a finding's text into its category, in lower case, and its asset.
func splitFinding(text string) (category, asset string) {
	i := strings.IndexFunc(text, func(r rune) bool { return r == ' ' || r == '\t' })
	if i < 0 {
		return strings.ToLower(text), ""
	}
	return strings.ToLower(text[:i]), strings.TrimSpace(text[i+1:])
}

// knownFinding reports whether the finding's category is one this nyx knows.
func knownFinding(text string) bool {
	category, _ := splitFinding(strings.TrimSpace(text))
	return knownCategory(category)
}

// findingKey is the finding's category, then its asset's key by the asset's kind.
func findingKey(text string) (string, bool) {
	category, asset := splitFinding(text)
	if !knownCategory(category) {
		return "", false
	}
	var s string
	var ok bool
	switch category {
	case "takeover":
		s, ok = takeoverAssetKey(asset)
	case "storage", "code-secret":
		s, ok = urlKey(asset)
	default:
		s, ok = findingAsset(category, asset)
	}
	if !ok {
		return "", false
	}
	return category + " " + s, true
}

// findingAssets reads a finding's asset by its category, in the form of the category's findings
// file, for the categories whose key and value read it the same way. A takeover, storage or
// code-secret finding's key and value each read its asset their own way.
var findingAssets = map[string]func(string) (string, bool){
	"web-posture":        Origin,
	"certificates":       Origin,
	"sensitive-paths":    Origin,
	"email":              hostnameKey,
	"dns":                hostnameKey,
	"exposure":           hostnameKey,
	"wildcard":           hostnameKey,
	"same-page":          hostnameKey,
	"shared-certificate": wildcardNameKey,
	"ports":              ipPortKey,
	"eol-software":       firstAsset(ipPortKey, Origin),
	"origin-exposure":    pairAssetKey,
	"abusive-network":    ipKey,
	"threatfox":          firstAsset(ipKey, hostnameKey),
}

// findingAsset is the asset as findingAssets reads it for the category. ok is false for a
// category it has no reader for.
func findingAsset(category, asset string) (string, bool) {
	read, ok := findingAssets[category]
	if !ok {
		return "", false
	}
	return read(asset)
}

// firstAsset reads an asset with the first reader that accepts it.
func firstAsset(first, second func(string) (string, bool)) func(string) (string, bool) {
	return func(asset string) (string, bool) {
		if s, ok := first(asset); ok {
			return s, true
		}
		return second(asset)
	}
}

// takeoverAssetKey is a hostname, or for a storage bucket label such as "s3:name" the text
// without its case.
func takeoverAssetKey(asset string) (string, bool) {
	if h, ok := hostnameKey(asset); ok {
		return "host " + h, true
	}
	if asset == "" || strings.ContainsAny(asset, " \t") {
		return "", false
	}
	return "text " + strings.ToLower(asset), true
}

// pairAssetKey is an origin-exposure asset, a hostname and an address.
func pairAssetKey(asset string) (string, bool) {
	f := strings.Fields(asset)
	if len(f) != 2 {
		return "", false
	}
	h, ok := hostnameKey(f[0])
	if !ok {
		return "", false
	}
	a, ok := ipKey(f[1])
	if !ok {
		return "", false
	}
	return h + " " + a, true
}

// Classify is the value a cell of a same-asset column names, by its content: an IP literal is
// an IP, a CIDR a netblock, AS<n> an ASN, and a dotted hostname a hostname. typ is the row's
// value in the column that says what the cell holds, for a column typed by another (as
// resolutions.csv's value is by its type), and "" for any other. A typ of org, organisation or
// TXT names nothing, MX and SRV name the record's host, and a -historical suffix is ignored. ok
// is false when the cell names none of these.
func Classify(text, typ string) (v Value, ok bool) {
	typ = strings.TrimSuffix(strings.ToUpper(strings.TrimSpace(typ)), "-HISTORICAL")
	switch typ {
	case "ORG", "ORGANISATION", "TXT":
		return Value{}, false
	case "MX":
		if text, ok = dnsname.MX(text); !ok {
			return Value{}, false
		}
	case "SRV":
		if _, text, ok = dnsname.SRV(text); !ok {
			return Value{}, false
		}
	}
	text = strings.TrimSpace(text)
	if a, ok := input.IPLiteral(text); ok {
		return Value{IP, a.String()}, true
	}
	if strings.Contains(text, "/") {
		if p, err := input.ParseCIDR(text); err == nil {
			return Value{Netblock, p.String()}, true
		}
		return Value{}, false
	}
	if len(text) > 2 && strings.EqualFold(text[:2], "AS") {
		if s, err := input.ParseASN(text); err == nil {
			return Value{ASN, s}, true
		}
	}
	if h := dnsname.Normalise(text); isHostname(h) {
		return Value{Hostname, h}, true
	}
	return Value{}, false
}

// Package dnsname supplies pure helpers for reverse names, zones, registrable roots, MX and SRV
// record values and name generation.
package dnsname

import (
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// ReverseName builds IPv4/IPv6 PTR owner names.
func ReverseName(a netip.Addr) string { return reverse(a) + suffix(a, "in-addr.arpa", "ip6.arpa") }

// CymruOrigin builds an address's origin-AS TXT query name.
func CymruOrigin(a netip.Addr) string {
	return reverse(a) + suffix(a, "origin.asn.cymru.com", "origin6.asn.cymru.com")
}

func suffix(a netip.Addr, v4, v6 string) string {
	if a.Unmap().Is4() {
		return "." + v4
	}
	return "." + v6
}

func reverse(a netip.Addr) string {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	}
	b := a.As16()
	var parts []string
	for i := 15; i >= 0; i-- {
		parts = append(parts, fmt.Sprintf("%x", b[i]&0xf), fmt.Sprintf("%x", b[i]>>4))
	}
	return strings.Join(parts, ".")
}

// Normalise trims whitespace, lowercases and removes the final DNS dot.
func Normalise(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

// MXValue writes an MX record's value as "preference host", the form MX parses. The host is
// normalised, and the null host "." (no mail accepted) is kept.
func MXValue(preference uint16, host string) string {
	return fmt.Sprintf("%d %s", preference, recordHost(host))
}

// MX parses "preference host", the form MXValue writes, and rejects malformed records or the
// null host ".", which means the domain accepts no mail.
func MX(value string) (host string, ok bool) {
	f := strings.Fields(value)
	if len(f) != 2 || f[1] == "." {
		return "", false
	}
	if _, err := strconv.ParseUint(f[0], 10, 16); err != nil {
		return "", false
	}
	return f[1], true
}

// SRVValue writes an SRV record's value as "priority weight port target", the form SRV parses.
// The target is normalised, and the null target "." (no service) is kept.
func SRVValue(priority, weight, port uint16, target string) string {
	return fmt.Sprintf("%d %d %d %s", priority, weight, port, recordHost(target))
}

// SRV parses "priority weight port target", the form SRVValue writes, and rejects malformed
// records or the null target ".", which means no service.
func SRV(value string) (port uint16, target string, ok bool) {
	f := strings.Fields(value)
	if len(f) != 4 || f[3] == "." {
		return 0, "", false
	}
	var p uint64
	for _, s := range f[:3] { // priority, weight and port
		var err error
		if p, err = strconv.ParseUint(s, 10, 16); err != nil {
			return 0, "", false
		}
	}
	return uint16(p), f[3], true
}

// recordHost normalises a record's host name, keeping the root "." that a null MX or SRV names.
func recordHost(h string) string {
	if h == "." {
		return h
	}
	return Normalise(h)
}

// Under compares normalised names on label boundaries, including equality.
func Under(name, zone string) bool { return name == zone || strings.HasSuffix(name, "."+zone) }

// ETLDPlusOne is the registrable domain of name.
func ETLDPlusOne(name string) (string, bool) {
	d, err := publicsuffix.EffectiveTLDPlusOne(Normalise(name))
	return d, err == nil
}

// BelowPublicDomain reports whether a normalised name is strictly below its registrable domain
// and ends in a top-level domain on the ICANN part of the public suffix list: a name some
// registrable input root could have below it. In script text this leaves out most property
// chains (e.target.value) while keeping a name such as api.example.com.
func BelowPublicDomain(name string) bool {
	d, ok := ETLDPlusOne(name)
	if !ok || d == name {
		return false
	}
	tld := name[strings.LastIndexByte(name, '.')+1:]
	_, icann := publicsuffix.PublicSuffix(tld)
	return icann
}

// Registrable falls back to the normalised name for public suffixes and single labels.
func Registrable(name string) string {
	if d, ok := ETLDPlusOne(name); ok {
		return d
	}
	return Normalise(name)
}

// Parents returns ancestors nearest first through the registrable domain. Registrable domains
// and public suffixes have no returned parents.
func Parents(name string) []string {
	name = Normalise(name)
	reg, ok := ETLDPlusOne(name)
	if !ok {
		return nil
	}
	var out []string
	for name != reg {
		_, rest, found := strings.Cut(name, ".")
		if !found {
			break
		}
		name = rest
		out = append(out, name)
	}
	return out
}

// ValidLabel validates one hostname component.
func ValidLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

// IsHostname reports whether s, in any case, is a dotted hostname: two or more valid labels and
// at most MaxNameLen bytes.
func IsHostname(s string) bool {
	if !strings.Contains(s, ".") || len(s) > MaxNameLen {
		return false
	}
	for label := range strings.SplitSeq(strings.ToLower(s), ".") {
		if !ValidLabel(label) {
			return false
		}
	}
	return true
}

// lookupable matches dot-separated labels of lower-case letters, digits, "-" and "_", none
// starting or ending with "-".
var lookupable = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)+$`)

// Lookupable reports whether a normalised name is a domain a record can name for lookup: two or
// more labels of letters, digits, "-" and "_" (so service names such as _spf.example.com count),
// at most MaxNameLen bytes, and not an address literal. A macro's % fails it too.
func Lookupable(name string) bool {
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	return len(name) <= MaxNameLen && lookupable.MatchString(name)
}

// LearnableForms returns the forms of a label that name guessing learns: the label itself and,
// unless it begins "xn--", its hyphen-separated parts, leaving out empty, digits-only and
// invalid forms and repeats.
func LearnableForms(label string) []string {
	forms := []string{label}
	if !strings.HasPrefix(label, "xn--") {
		forms = append(forms, strings.Split(label, "-")...)
	}
	var out []string
	for _, f := range forms {
		if ValidLabel(f) && strings.Trim(f, "0123456789") != "" && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// Permute deterministically generates unique label variants up to max, trying digit changes
// before word joins. Dotted joins form two separately validated labels. The original label is
// excluded.
func Permute(label string, words []string, max int) []string {
	var out []string
	seen := map[string]bool{label: true}
	add := func(s string) bool {
		if seen[s] {
			return true
		}
		for part := range strings.SplitSeq(s, ".") {
			if !ValidLabel(part) {
				return true
			}
		}
		seen[s] = true
		out = append(out, s)
		return len(out) < max
	}
	if max <= 0 {
		return nil
	}
	for _, d := range digitVariants(label) {
		if !add(d) {
			return out
		}
	}
	for _, w := range words {
		for _, v := range []string{label + "-" + w, w + "-" + label, label + "." + w, w + "." + label, label + w, w + label} {
			if !add(v) {
				return out
			}
		}
	}
	return out
}

func digitVariants(label string) []string {
	i := len(label)
	for i > 0 && label[i-1] >= '0' && label[i-1] <= '9' {
		i--
	}
	base, digits := label[:i], label[i:]
	if digits == "" {
		return []string{label + "1", label + "2"}
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n > math.MaxInt-2 { // n+2 would wrap to a negative number and a hyphen
		return nil
	}
	pad := func(v int) string { return fmt.Sprintf("%s%0*d", base, len(digits), v) }
	out := []string{pad(n + 1), pad(n + 2)}
	if n > 0 {
		out = append(out, pad(n-1))
	}
	return out
}

// Generic reports whether name is generic for the IPv4 address a: it holds the address's four
// decimal octets, forwards or backwards, each one to three digits with leading zeros allowed,
// joined by "." or "-", and touching no other digit at either end. It is false for any other
// address.
func Generic(name string, a netip.Addr) bool {
	if a = a.Unmap(); !a.Is4() {
		return false
	}
	o := a.As4()
	fwd := [4]int{int(o[0]), int(o[1]), int(o[2]), int(o[3])}
	rev := [4]int{fwd[3], fwd[2], fwd[1], fwd[0]}
	// runs holds each maximal run of digits: its value (-1 when longer than three digits) and
	// where it starts and ends.
	type run struct{ val, start, end int }
	var runs []run
	for i := 0; i < len(name); {
		if !isDigit(name[i]) {
			i++
			continue
		}
		j, val := i, 0
		for ; j < len(name) && isDigit(name[j]); j++ {
			val = val*10 + int(name[j]-'0')
		}
		if j-i > 3 {
			val = -1
		}
		runs = append(runs, run{val, i, j})
		i = j
	}
	for i := 0; i+4 <= len(runs); i++ {
		var got [4]int
		joined := true
		for k := range 4 {
			got[k] = runs[i+k].val
			if k < 3 {
				end := runs[i+k].end
				joined = joined && runs[i+k+1].start == end+1 && (name[end] == '.' || name[end] == '-')
			}
		}
		if joined && (got == fwd || got == rev) {
			return true
		}
	}
	return false
}

func isDigit(b byte) bool { return '0' <= b && b <= '9' }

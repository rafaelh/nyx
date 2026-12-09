package findings

import (
	"fmt"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/knowledge/level"
)

// Categories of findings.
const (
	Takeover            = "takeover"
	Storage             = "storage"
	StorageUnattributed = "storage-unattributed"
	SensitivePaths      = "sensitive-paths"
	Email               = "email"
	Ports               = "ports"
	Certificates        = "certificates"
	WebPosture          = "web-posture"
	OriginExposure      = "origin-exposure"
	EOLSoftware         = "eol-software"
	AbusiveNetwork      = "abusive-network"
)

// Severities.
const (
	High   = level.High
	Medium = level.Medium
	Low    = level.Low
)

// Row is one finding type with its documented default severity.
type Row struct {
	Category, Type, Severity, Meaning string
}

// table defines fixed finding severities, shared with help and documentation. Unattributed
// storage stays low and is omitted from the high/medium summary list.
var table = []Row{
	{Takeover, "dns-nxdomain", High, "a CNAME dangles (NXDOMAIN) into a provider whose names anyone can claim"},
	{Takeover, "http-fingerprint", High, "a provider-hosted name serves the page an unclaimed resource serves"},
	{Takeover, "storage-missing", High, "a bucket or account the in-scope CNAME or a page asset names does not exist"},
	{Takeover, "storage-missing-link", Low, "a missing bucket that is only the target of a plain link"},
	{Takeover, "dangling-alias", Medium, "an alias (CNAME) of an in-scope name leaves the input roots and leads to no address: a stale record, not known to be claimable"},
	{Storage, "listable", High, "an attributed bucket whose contents anyone can list"},
	{Storage, "public", Medium, "an attributed bucket with an object anyone can fetch, not listable"},
	{Storage, "exists", Low, "an attributed bucket that exists and is private"},
	{StorageUnattributed, "listable", Low, "a guessed bucket nothing in scope references, listable"},
	{StorageUnattributed, "public", Low, "a guessed bucket nothing in scope references, with a public object"},
	{SensitivePaths, "<path>", Medium, "a sensitive path answered with its expected signature; the entry's severity, default medium"},
	{Email, "spf-all-plus", High, "SPF ends in +all (or a bare all): anyone may send as the domain"},
	{Email, "spf-missing", Medium, "no SPF record"},
	{Email, "spf-all-neutral", Medium, "SPF ends in ?all"},
	{Email, "spf-invalid", Medium, "several SPF records, or an include that cannot be resolved"},
	{Email, "spf-lookups", Low, "SPF needs more than 10 DNS lookups"},
	{Email, "dmarc-missing", Medium, "no DMARC record"},
	{Email, "dmarc-none", Low, "DMARC policy is none"},
	{Email, "no-mx-spf", Low, "no MX (or a null MX) and no v=spf1 -all record"},
	{Email, "mta-sts-missing", Low, "a root with a mail host does not publish exactly one MTA-STS policy record (_mta-sts)"},
	{Ports, "risky-port", Medium, "a port on the risky list (RDP, SMB, Telnet, databases, ...) is open; low while only Shodan reports it"},
	{Certificates, "expired", Medium, "the certificate has expired"},
	{Certificates, "expiring", Low, "the certificate expires within --cert-expiry-days"},
	{Certificates, "hostname-mismatch", Low, "the certificate does not name the probed host (not for an IP literal or a host on shared provider infrastructure)"},
	{Certificates, "legacy-tls", Low, "the service negotiated TLS 1.0 or 1.1 (an old version offered alongside a newer one is not seen)"},
	{Certificates, "self-signed", Low, "the certificate is self-signed"},
	{WebPosture, "missing-hsts", Low, "an HTTPS service's first response has no Strict-Transport-Security header"},
	{WebPosture, "insecure-cookie", Low, "a cookie set over HTTPS lacks Secure"},
	{WebPosture, "directory-listing", Low, "the service's page is an automatic directory listing (Index of /)"},
	{WebPosture, "version-disclosure", Low, "a Server or X-Powered-By header carries a version (Apache/2.4.41)"},
	{OriginExposure, "confirmed", Medium, "a hostname behind a CDN or WAF is also served directly by an address nyx may contact, which answers for it"},
	{OriginExposure, "possible", Low, "an address that may be the origin of a hostname behind a CDN or WAF, found from its history or a sibling and not confirmed"},
	{EOLSoftware, "eol", Medium, "a web technology or banner version is past the end of security support of its release cycle; low for a distribution build or a version only Shodan reports"},
	{EOLSoftware, "eol-approaching", Low, "the end of security support of the release cycle is within --eol-warn-days"},
	{AbusiveNetwork, "drop-network", High, "an address of the engagement is in a network on Spamhaus DROP or DROPv6 (hijacked or criminal-controlled; data built into nyx or downloaded by nyx setup --update-threat-data)"},
	{AbusiveNetwork, "drop-asn", Medium, "an address of the engagement is announced by an AS on Spamhaus ASN-DROP, and no DROP network holds it"},
	{AbusiveNetwork, "network", Medium, "an address of the engagement is in a network ipapi.is lists among the most abusive on the internet, and no Spamhaus list matches it (data built into nyx or downloaded by nyx setup --update-threat-data)"},
	{AbusiveNetwork, "asn", Low, "an address of the engagement is announced by an AS ipapi.is lists among the most abusive, and no listed network holds it and no Spamhaus list matches it"},
}

// SeverityTable is the documented default severity of every finding type.
func SeverityTable() []Row { return slices.Clone(table) }

var rank = map[string]int{Low: 1, Medium: 2, High: 3}

func maxSeverity(a, b string) string {
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// Severity returns a type's default, using the highest severity for semicolon-separated types.
// Sensitive paths default to medium unless their entry overrides it. Unknown types return "".
func Severity(category, typ string) string {
	if category == SensitivePaths {
		return Medium
	}
	sev := ""
	for t := range strings.SplitSeq(typ, ";") {
		found := false
		for _, r := range table {
			if r.Category == category && r.Type == t {
				sev, found = maxSeverity(sev, r.Severity), true
			}
		}
		if !found {
			return ""
		}
	}
	return sev
}

// HelpTable formats finding severities for CLI help.
func HelpTable() string {
	var b strings.Builder
	for _, r := range table {
		fmt.Fprintf(&b, "  %-21s %-21s %-7s %s\n", r.Category, r.Type, r.Severity, r.Meaning)
	}
	return b.String()
}

// StepDown downgrades unconfirmed third-party findings by one level, leaving low unchanged.
func StepDown(sev string) string {
	switch sev {
	case High:
		return Medium
	case Medium:
		return Low
	}
	return sev
}

// Higher reports whether severity a is above b.
func Higher(a, b string) bool { return rank[a] > rank[b] }

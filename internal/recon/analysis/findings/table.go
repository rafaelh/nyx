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
	DNS                 = "dns"
	Ports               = "ports"
	Certificates        = "certificates"
	WebPosture          = "web-posture"
	OriginExposure      = "origin-exposure"
	EOLSoftware         = "eol-software"
	AbusiveNetwork      = "abusive-network"
	ThreatFox           = "threatfox"
	Exposure            = "exposure"
	Wildcard            = "wildcard"
	SamePage            = "same-page"
	SharedCertificate   = "shared-certificate"
	CodeSecret          = "code-secret"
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
	{Takeover, "dns-nxdomain", High, "A CNAME points to a missing name (NXDOMAIN) at a provider that allows public claims"},
	{Takeover, "http-fingerprint", High, "The provider returned its standard page for an unclaimed resource"},
	{Takeover, "storage-missing", High, "An in-scope CNAME or embedded page asset references a missing bucket or account"},
	{Takeover, "storage-missing-link", Low, "Only a plain link references the missing bucket"},
	{Takeover, "dangling-alias", Medium, "An in-scope CNAME points outside the root domains and resolves to no address. Whether anyone can claim it is unknown"},
	{Takeover, "dangling-address", Low, "An in-scope A or AAAA record holds a cloud provider's address for a customer machine, where nothing answered HTTP or HTTPS and no port is known to be open. A released address can be lent to another customer"},
	{Storage, "listable", High, "Anyone can list a bucket referenced by an in-scope asset"},
	{Storage, "public", Medium, "An object in a referenced bucket is publicly readable. Public listing is unconfirmed"},
	{Storage, "exists", Low, "A referenced bucket exists. nyx has no evidence of public access"},
	{StorageUnattributed, "listable", Low, "Anyone can list the guessed bucket. No in-scope asset references it"},
	{StorageUnattributed, "public", Low, "The guessed bucket contains a publicly readable object. No in-scope asset references it"},
	{SensitivePaths, "<path>", Medium, "The response matched the signature for this path. The path entry sets the severity (default medium)"},
	{Email, "spf-all-plus", High, "The SPF policy ends in +all or bare all, which authorises every sender"},
	{Email, "spf-missing", Medium, "The domain has no SPF record"},
	{Email, "spf-all-neutral", Medium, "The SPF policy ends in ?all (neutral)"},
	{Email, "spf-invalid", Medium, "The domain has multiple SPF records or an include that fails to resolve"},
	{Email, "spf-lookups", Low, "Evaluating the SPF policy requires more than 10 DNS lookups"},
	{Email, "spf-lookups-at-limit", Low, "Evaluating the SPF policy requires 9 or 10 DNS lookups. It works, but one more include by any sender breaks it"},
	{Email, "spf-cidr-host-bits", Low, "An ip4 or ip6 mechanism in the root's SPF record has host bits set for its prefix, such as ip4:192.0.2.227/27. It is usually a typo, and it authorises the whole block"},
	{Email, "dmarc-missing", Medium, "The domain has no DMARC record"},
	{Email, "dmarc-none", Low, "The DMARC policy is none (monitor only)"},
	{Email, "no-mx-spf", Low, "The domain has no mail exchanger (absent or null MX) and lacks a v=spf1 -all record"},
	{Email, "mta-sts-missing", Low, "A domain with a mail exchanger has zero or multiple MTA-STS policy records at _mta-sts"},
	{DNS, "caa-missing", Low, "No CAA record at the input root or a parent domain limits which certificate authorities may issue for it, so any of them may"},
	{DNS, "dnssec-unsigned", Low, "The zone that holds the input root is not signed with DNSSEC: its parent zone has no DS record for it, so resolvers cannot detect forged answers"},
	{Ports, "risky-port", Medium, "A port on the risky-port list is open. Severity is low if only Shodan reports it"},
	{Certificates, "expired", Medium, "The certificate has expired"},
	{Certificates, "expiring", Low, "The certificate expires within --cert-expiry-days"},
	{Certificates, "hostname-mismatch", Low, "The certificate does not cover the hostname. This check applies only to named hosts outside shared provider infrastructure"},
	{Certificates, "legacy-tls", Low, "The service negotiated TLS 1.0 or 1.1. This check observes only the negotiated version"},
	{Certificates, "self-signed", Low, "The certificate is self-signed"},
	{WebPosture, "missing-hsts", Low, "The first HTTPS response lacks the Strict-Transport-Security header"},
	{WebPosture, "insecure-session", Medium, "A likely session cookie, by its name or a random value set on a login page, lacks Secure or HttpOnly over HTTPS, so script or a plain HTTP request can read it. The detail also names a missing SameSite"},
	{WebPosture, "insecure-cookie", Low, "A cookie set over HTTPS lacks the Secure flag. It does not look like a session cookie; load-balancer and CDN cookies are reported here"},
	{WebPosture, "directory-listing", Low, "The page shows an automatic directory listing (Index of /)"},
	{WebPosture, "version-disclosure", Low, "The Server or X-Powered-By header discloses a version, such as Apache/2.4.41"},
	{WebPosture, "origin-down", Low, "Every web service of a hostname, redirects aside, answered with the CDN's error for an unreachable origin: Cloudflare 520 to 526, or CloudFront's error page with 502 or 504. The site behind the CDN is down or gone"},
	{WebPosture, "debug-page", Medium, "A response was a framework's debug error page: Django with DEBUG = True, Laravel, Symfony, Rails, Werkzeug or ASP.NET. Such a page shows source code, settings and the request to any visitor, and the Werkzeug page can run code. nyx reads the pages its other checks receive and sends no request of its own"},
	{WebPosture, "cors-credentials", Medium, "The service repeats an Origin nyx made up, or null, in Access-Control-Allow-Origin and also sends Access-Control-Allow-Credentials: true, so any website a signed-in user visits can read the service's responses with that user's cookies"},
	{Wildcard, "live-app", Low, "A name that exists only through a wildcard DNS record answered HTTP 2xx, so any made-up name under the zone serves a live site on the domain: a ready look-alike for phishing"},
	{Wildcard, "default-vhost", Medium, "A name that exists only through a wildcard DNS record serves the same page as a named in-scope host. The server's default virtual host is a real site, so any made-up name under the zone serves that site, such as its sign-in page, on the domain"},
	{SamePage, "unrelated-names", Low, "Three or more in-scope hostnames whose names share no word serve the same page, by title and favicon. Names for different tenants or systems that show one site's page suggest requests routed to the wrong site, such as one customer's page under other customers' names"},
	{SharedCertificate, "wildcard", Low, "Services of two or more server products, by the product in their Server header, present a wildcard certificate with one name, such as a load balancer and a VPN appliance. Each holds a private key for the name, so a compromise of any one exposes every host it covers. Severity is medium for three or more products"},
	{CodeSecret, "secret", Medium, "A public GitHub file that mentions an in-scope root holds what looks like a secret next to it: an assignment to a password, secret or token name, an AWS access key ID or a private-key header. Placeholders, templates and code references are left out. The value is shown as found, as the file is public and the value needs rotating"},
	{OriginExposure, "confirmed", Medium, "An address nyx may contact directly serves the hostname behind the CDN or WAF"},
	{OriginExposure, "possible", Low, "DNS history or a related hostname suggests a possible origin address for the hostname behind the CDN or WAF"},
	{EOLSoftware, "eol", Medium, "Security support has ended for the observed version. Severity is high when the NVD lists CVEs for the version. It is one level lower for versions reported only by Shodan, and low for distribution builds, which may carry the fixes"},
	{EOLSoftware, "eol-approaching", Low, "Security support ends within --eol-warn-days. Severity is medium when the NVD lists CVEs for the version, unless it is a distribution build or reported only by Shodan"},
	{AbusiveNetwork, "drop-network", High, "The address belongs to a network on Spamhaus DROP or DROPv6"},
	{AbusiveNetwork, "drop-asn", Medium, "Spamhaus ASN-DROP lists the announcing AS. No DROP network matches the address"},
	{AbusiveNetwork, "network", Medium, "ipapi.is lists the address's network as abusive. Neither Spamhaus list matches"},
	{AbusiveNetwork, "asn", Low, "ipapi.is lists the announcing AS as abusive. No listed network or Spamhaus entry matches"},
	{Exposure, "public-database", High, "An in-scope name is an alias of a managed database endpoint, such as Amazon RDS, that resolves to a public address. The provider gives one a public address only when the database accepts connections from the internet"},
	{Exposure, "non-production", Low, "An in-scope hostname with a non-production word in its name, such as qa, uat, test, dev, beta, staging or pentest, answered HTTP 200 from the internet. Test systems often run development settings, test accounts or older builds"},
	{Exposure, "firebase-readable", High, "A page or script of the hostname names a Firebase Realtime Database that answers an anonymous read, so anyone can read its data. nyx asks for the top-level keys only and keeps none of the answer"},
	{ThreatFox, "ioc", High, "ThreatFox lists the address or hostname as an indicator of compromise, such as a botnet C2 server or a payload-delivery site. nyx applies no confidence or age filter"},
}

// SeverityTable is the documented default severity of every finding type.
func SeverityTable() []Row { return slices.Clone(table) }

// Categories are the finding categories, each once, in the order of the severity table.
func Categories() []string {
	var out []string
	for _, r := range table {
		if !slices.Contains(out, r.Category) {
			out = append(out, r.Category)
		}
	}
	return out
}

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
	fmt.Fprintf(&b, "  %-21s %-21s %-8s %s\n", "CATEGORY", "TYPE", "SEVERITY", "MEANING")
	for _, r := range table {
		fmt.Fprintf(&b, "  %-21s %-21s %-8s %s\n", r.Category, r.Type, r.Severity, r.Meaning)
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

// stepUp raises a finding by one level, leaving high unchanged.
func stepUp(sev string) string {
	switch sev {
	case Low:
		return Medium
	case Medium:
		return High
	}
	return sev
}

// Higher reports whether severity a is above b.
func Higher(a, b string) bool { return rank[a] > rank[b] }

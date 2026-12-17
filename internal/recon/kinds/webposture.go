package kinds

// WebPosture holds HSTS, cookie, directory-listing and version-disclosure evidence for
// web-posture findings, and the security headers they rest on. The probe writes it with the
// same-key web_service record. A separate kind keeps posture fields out of WebServiceAttrs.
var WebPosture = define[WebPostureAttrs](Kind{Name: "web_posture", HostAttr: "host"})

// WebPostureAttrs records host and response evidence. HSTS applies only to HTTPS. Cookie fields
// contain sorted, semicolon-separated names, never values; Secure is checked only over HTTPS.
// LoginTokenCookies names cookies with a random-looking value, set in a redirect chain whose
// last same-origin page has a password field. VersionDisclosure joins versioned Server and
// X-Powered-By values with semicolons. Responses keeps the security headers of each response in
// the redirect chain, first to last, so a finding can be checked without asking again; older
// records omit it.
type WebPostureAttrs struct {
	Host              string            `json:"host"`
	HSTS              *bool             `json:"hsts,omitempty"`
	CookiesNoSecure   string            `json:"cookies_no_secure,omitempty"`
	CookiesNoHTTPOnly string            `json:"cookies_no_httponly,omitempty"`
	CookiesNoSameSite string            `json:"cookies_no_samesite,omitempty"`
	LoginTokenCookies string            `json:"login_token_cookies,omitempty"`
	DirectoryListing  bool              `json:"directory_listing"`
	VersionDisclosure string            `json:"version_disclosure,omitempty"`
	Responses         []ResponseHeaders `json:"responses,omitempty"`
}

// ResponseHeaders is one response of a web service's redirect chain: the URL asked for, its
// status, and the security headers it sent, each as a "Name: value" line in the order
// SecurityHeaders lists the names. A Set-Cookie line keeps the cookie's name and attributes, never
// its value.
type ResponseHeaders struct {
	URL     string   `json:"url"`
	Status  int      `json:"status"`
	Headers []string `json:"headers,omitempty"`
}

// SecurityHeaders are the response headers web posture keeps: those its findings read, and those
// a reviewer checks them against.
var SecurityHeaders = []string{
	"Location", "Server", "X-Powered-By", "Strict-Transport-Security", "Content-Security-Policy",
	"X-Frame-Options", "Set-Cookie",
}

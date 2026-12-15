package kinds

// WebPosture holds HSTS, cookie, directory-listing and version-disclosure evidence for
// web-posture findings. The probe writes it with the same-key web_service record. A separate
// kind keeps posture fields out of WebServiceAttrs.
var WebPosture = define[WebPostureAttrs](Kind{Name: "web_posture", HostAttr: "host"})

// WebPostureAttrs records host and response evidence. HSTS applies only to HTTPS. Cookie fields
// contain sorted, semicolon-separated names, never values; Secure is checked only over HTTPS.
// LoginTokenCookies names cookies with a random-looking value, set in a redirect chain whose
// last same-origin page has a password field. VersionDisclosure joins versioned Server and
// X-Powered-By values with semicolons.
type WebPostureAttrs struct {
	Host              string `json:"host"`
	HSTS              *bool  `json:"hsts,omitempty"`
	CookiesNoSecure   string `json:"cookies_no_secure,omitempty"`
	CookiesNoHTTPOnly string `json:"cookies_no_httponly,omitempty"`
	CookiesNoSameSite string `json:"cookies_no_samesite,omitempty"`
	LoginTokenCookies string `json:"login_token_cookies,omitempty"`
	DirectoryListing  bool   `json:"directory_listing"`
	VersionDisclosure string `json:"version_disclosure,omitempty"`
}

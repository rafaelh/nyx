package kinds

import (
	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/recon/store"
)

// CORSCheckAttrs: the origins a web service's root page accepted from another site with
// credentials allowed. The cors procedure writes one only for a service that accepted an origin.
type CORSCheckAttrs struct {
	Host     string         `json:"host"`
	Accepted []CORSAccepted `json:"accepted"`
}

// CORSAccepted is one sent Origin a response repeated in Access-Control-Allow-Origin while also
// sending Access-Control-Allow-Credentials: true, with the response's status and both header
// values as it sent them.
type CORSAccepted struct {
	Origin           string `json:"origin"`
	Status           int    `json:"status"`
	AllowOrigin      string `json:"allow_origin"`
	AllowCredentials string `json:"allow_credentials"`
}

// DebugPageAttrs: one response that was a framework's debug error page. Service is the origin
// of the response's own URL, which a redirect can make another service than the one asked.
// The body is never kept.
type DebugPageAttrs struct {
	Service   string `json:"service"`
	Host      string `json:"host"`
	Framework string `json:"framework"`
	URL       string `json:"url"`
	Status    int    `json:"status"`
}

// DebugPageObs is the debug_page observation for a response from rawURL that showed framework's
// debug error page. ok is false when framework is "", which is no debug page, or rawURL is not a
// web URL.
func DebugPageObs(rawURL string, status int, framework string) (obs store.Obs, ok bool) {
	u, ok := weburl.NormaliseURL(rawURL)
	if !ok || framework == "" {
		return store.Obs{}, false
	}
	return DebugPage.Obs(DebugPageAttrs{
		Service: weburl.OriginOfURL(u), Host: weburl.HostOfURL(u), Framework: framework, URL: u, Status: status,
	}), true
}

// FirebaseRefAttrs: a page or script that names a Firebase Realtime Database by its host.
type FirebaseRefAttrs struct {
	Database string `json:"database"` // the database's host, lower case
	Page     string `json:"page"`
	PageHost string `json:"page_host"`
}

// FirebaseDatabaseAttrs: what a Firebase Realtime Database answered an anonymous read of its
// top-level keys. Empty is set only for a readable database that holds no data. The answer's
// body is never kept.
type FirebaseDatabaseAttrs struct {
	Status   int  `json:"status"`
	Readable bool `json:"readable"`
	Empty    bool `json:"empty"`
}

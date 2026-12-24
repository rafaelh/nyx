package risk

import (
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
)

// A response accepts an origin only with exactly one Access-Control-Allow-Origin value, equal to
// the origin sent, and exactly one Access-Control-Allow-Credentials value, equal to "true".
func TestOriginAccepted(t *testing.T) {
	t.Parallel()
	const site, null = egress.CORSOriginSite, egress.CORSOriginNull
	for name, c := range map[string]struct {
		sent               string
		allow, credentials []string // the values of the two headers; nil for none
		want               bool
	}{
		"the made-up site repeated, with credentials": {site, []string{site}, []string{"true"}, true},
		"null repeated, with credentials":             {null, []string{null}, []string{"true"}, true},

		"neither header":                      {site, nil, nil, false},
		"credentials without an origin":       {site, nil, []string{"true"}, false},
		"any origin":                          {site, []string{"*"}, nil, false},
		"any origin, with credentials":        {site, []string{"*"}, []string{"true"}, false},
		"the origin without credentials":      {site, []string{site}, nil, false},
		"null without credentials":            {null, []string{null}, nil, false},
		"credentials false":                   {site, []string{site}, []string{"false"}, false},
		"credentials in another case":         {site, []string{site}, []string{"True"}, false},
		"the origin twice":                    {site, []string{site, site}, []string{"true"}, false},
		"the origin and another":              {site, []string{site, "https://www.example.com"}, []string{"true"}, false},
		"another origin and then the one":     {site, []string{"https://www.example.com", site}, []string{"true"}, false},
		"credentials twice":                   {site, []string{site}, []string{"true", "true"}, false},
		"a different origin":                  {site, []string{"https://www.example.com"}, []string{"true"}, false},
		"null for the made-up site":           {site, []string{null}, []string{"true"}, false},
		"the made-up site for null":           {null, []string{site}, []string{"true"}, false},
		"a list of origins in one value":      {site, []string{site + ", https://www.example.com"}, []string{"true"}, false},
		"an origin that starts with the sent": {site, []string{site + ".evil.example"}, []string{"true"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := egress.Response{Status: 200, Header: map[string][]string{"Content-Type": {"text/html"}}}
			if c.allow != nil {
				r.Header["Access-Control-Allow-Origin"] = c.allow
			}
			if c.credentials != nil {
				r.Header["Access-Control-Allow-Credentials"] = c.credentials
			}
			if got := originAccepted(r, c.sent); got != c.want {
				t.Errorf("sent %q, answered with Access-Control-Allow-Origin %q and Access-Control-Allow-Credentials %q: accepted = %v, want %v",
					c.sent, c.allow, c.credentials, got, c.want)
			}
		})
	}
}

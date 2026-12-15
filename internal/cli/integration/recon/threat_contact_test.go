package recon_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest/threatfeed"
	"github.com/rafaelh/nyx/internal/setup/keycheck"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// Counting source fakes verify threat providers are contacted only for explicit updates, never
// ordinary lookup/matching.

// The fakes see a request sent to either host, so a count of zero means nothing was sent.
func TestThreatHosts_TheCanariesSeeARequest(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	c := threatfeed.NewCanaries(t, &h.Egress)
	tp := egress.New(h.Egress).Clients(false, []string{threatdata.SpamhausHost, threatdata.IpapiHost}).ThirdParty
	for _, u := range []string{"https://" + threatdata.SpamhausHost + "/drop/drop_v4.json", "https://" + threatdata.IpapiHost + "/most-abusive-asn.html"} {
		if _, err := tp.Do(context.Background(), egress.ThirdPartyRequest{Method: http.MethodGet, URL: u}); err != nil {
			t.Fatalf("%s: %v", u, err)
		}
	}
	if c.Spamhaus.Load() != 1 || c.Ipapi.Load() != 1 {
		t.Errorf("the fakes saw %d and %d requests, want one each", c.Spamhaus.Load(), c.Ipapi.Load())
	}
}

// No key test sends either host anything: each sends its one request to its own source.
func TestThreatHosts_KeyTestsSendThemNothing(t *testing.T) { // mutation target
	t.Parallel()
	h := clitest.New(t)
	ok := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte(`{}`)) }))
	t.Cleanup(ok.Close)
	h.Egress.SourceBaseURLs = map[string]string{}
	for _, host := range []string{"api.securitytrails.com", "api.shodan.io", "www.virustotal.com", "user.whoisxmlapi.com",
		"api.platform.censys.io", "dns.projectdiscovery.io", "api.github.com", "api.certspotter.com", "services.nvd.nist.gov",
		"threatfox-api.abuse.ch"} {
		h.Egress.SourceBaseURLs[host] = ok.URL
	}
	c := threatfeed.NewCanaries(t, &h.Egress)
	for _, name := range keycheck.Sources() {
		keycheck.Run(context.Background(), h.Egress, name, config.Secret("key-SECRET-"+name))
	}
	c.Untouched(t, "the key tests")
}

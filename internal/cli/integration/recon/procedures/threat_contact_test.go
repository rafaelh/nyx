package procedures_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/egress/egresstest/threatfeed"
)

// An authorised keyed recon run still sends nothing to threat-data source hosts.
func TestThreatHosts_ReconSendsThemNothing(t *testing.T) { // mutation target
	t.Parallel()
	x := newWebWith(t, riskProcedures...)
	for _, k := range []string{"shodan", "censys", "chaos", "securitytrails", "virustotal", "whoisxml", "github", "certspotter"} {
		x.h.SetKey(k, "key-SECRET-"+k)
	}
	x.names("app.example.com")
	x.host("app.example.com", "203.0.113.7")
	x.owner("203.0.113.7", 64500, "ACME-NET")
	x.dns.PTR("198.51.100.5", "p5.example.com")
	c := threatfeed.NewCanaries(t, &x.h.Egress)
	if code := x.run("--cidr", "198.51.100.0/24"); code != 0 && code != 7 {
		t.Fatalf("exit %d: %s", code, x.h.Stderr.String())
	}
	c.Untouched(t, "recon")
	if code := x.passive("--cidr", "198.51.100.0/24"); code != 0 && code != 7 {
		t.Fatalf("--passive: exit %d: %s", code, x.h.Stderr.String())
	}
	c.Untouched(t, "recon --passive")
}

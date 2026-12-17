package procedures_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// One wildcard certificate that a load balancer and a VPN appliance both present is a low finding
// in risk-shared-certificate.csv, on the wildcard's name, listing both products and every host
// that presents it.
func TestSharedCertificateFindings_FromTheProbe(t *testing.T) {
	t.Parallel()
	x := newWeb(t)
	x.names("app.example.com", "api.example.com", "vpn.example.com")
	x.host("app.example.com", "203.0.113.5")
	x.host("api.example.com", "203.0.113.5")
	x.host("vpn.example.com", "203.0.113.6")
	cert := selfSigned(t, leafSpec{cn: "*.example.com", dns: []string{"*.example.com"}})
	x.secure("203.0.113.5", 443, cert, posturePage("<title>App</title>", map[string]string{"Server": "awselb/2.0"}))
	x.secure("203.0.113.6", 443, cert, posturePage("<title>VPN</title>", map[string]string{"Server": "FortiGate"}))
	x.mustRun("--crawl-pages", "0")

	rows := current(x.table(clitest.Engagement, "risk-shared-certificate.csv"))
	if len(rows) != 1 {
		t.Fatalf("risk-shared-certificate.csv has %d current rows, want 1\n%s", len(rows),
			x.file(clitest.Engagement, "risk-shared-certificate.csv"))
	}
	r := rows[0]
	got := r["severity"] + " " + r["type"] + " " + r["wildcard"] + " [" + r["servers"] + "] [" + r["hostnames"] + "]"
	if want := "low wildcard *.example.com [awselb;fortigate] [api.example.com;app.example.com;vpn.example.com]"; got != want {
		t.Errorf("row = %q, want %q", got, want)
	}
	if r["urls"] != "https://api.example.com;https://app.example.com;https://vpn.example.com" ||
		!strings.Contains(r["detail"], "fortigate at vpn.example.com") {
		t.Errorf("row = %v", r)
	}
}

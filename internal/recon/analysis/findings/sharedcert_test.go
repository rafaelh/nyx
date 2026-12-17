package findings_test

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/recon/analysis/findings"
)

// certService seeds a named host whose HTTPS service presents a certificate with subject behind a
// Server header of server, which may be empty.
func (f *fixture) certService(host, subject, server string) {
	f.host(host, "203.0.113.5")
	f.service("https://"+host, host, 200, "tls_subject", subject, "server", server)
}

// sharedCerts are the shared-certificate findings among fs.
func sharedCerts(fs []findings.Finding) []findings.Finding {
	var out []findings.Finding
	for _, x := range fs {
		if x.Category == findings.SharedCertificate {
			out = append(out, x)
		}
	}
	return out
}

// A wildcard certificate that a load balancer and a VPN appliance both present is one low finding
// on the wildcard's name. It lists the products and every service that presents it, including
// those with no Server header, which count towards no product.
func TestSharedCertificate(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.certService("app.example.com", "CN=*.example.com,O=Example Ltd,C=AU", "awselb/2.0")
	f.certService("api.example.com", "CN=*.Example.com", "awselb/2.0")
	f.certService("vpn.example.com", "CN=*.example.com,O=Example Ltd,C=AU", "FortiGate")
	f.certService("portal.example.com", "CN=*.example.com", "")
	f.certService("www.example.com", "CN=www.example.com", "nginx")
	got := sharedCerts(f.derive(t))
	wantSet(t, got, "shared-certificate/wildcard=low")
	if len(got) != 1 {
		return
	}
	x := got[0]
	if x.Key() != "shared-certificate|wildcard|*.example.com" || x.Target != "*.example.com" || x.Attrs["wildcard"] != "*.example.com" {
		t.Errorf("key %q, target %q, attrs %v", x.Key(), x.Target, x.Attrs)
	}
	if s, _ := x.Attrs["servers"].([]string); !slices.Equal(s, []string{"awselb", "fortigate"}) {
		t.Errorf("servers = %v", x.Attrs["servers"])
	}
	wantHosts := []string{"api.example.com", "app.example.com", "portal.example.com", "vpn.example.com"}
	if h, _ := x.Attrs["hostnames"].([]string); !slices.Equal(h, wantHosts) {
		t.Errorf("hostnames = %v", x.Attrs["hostnames"])
	}
	if len(x.Evidence) != 4 {
		t.Errorf("evidence = %v", x.Evidence)
	}
	if want := "The wildcard certificate *.example.com is presented by 2 server products: " +
		"awselb at api.example.com, app.example.com; fortigate at vpn.example.com. " +
		"Each system that presents it holds a private key for *.example.com, so a compromise of any one, such as an " +
		"internet-facing appliance, lets an attacker impersonate all 4 hostnames seen with it and every other name it " +
		"covers. Check whether each system needs the wildcard, or give it a certificate of its own"; x.Detail != want {
		t.Errorf("detail = %q\nwant      %q", x.Detail, want)
	}
	if text := x.FoundText(); text != "wildcard certificate *.example.com presented by 2 server products" {
		t.Errorf("found text = %q", text)
	}
}

// Three or more server products raise the finding to medium.
func TestSharedCertificate_ManyProducts(t *testing.T) {
	t.Parallel()
	f := newFixture()
	f.certService("app.example.com", "CN=*.example.com", "awselb/2.0")
	f.certService("vpn.example.com", "CN=*.example.com", "FortiGate")
	f.certService("mail.example.com", "CN=*.example.com", "Microsoft-IIS/10.0")
	wantSet(t, sharedCerts(f.derive(t)), "shared-certificate/wildcard=medium")
}

// Only a wildcard name that two server products present qualifies.
func TestSharedCertificate_Not(t *testing.T) {
	t.Parallel()
	for name, mod := range map[string]func(*fixture){
		"one product, different versions": func(f *fixture) {
			f.certService("a.example.com", "CN=*.example.com", "Apache/2.4.41 (Ubuntu)")
			f.certService("b.example.com", "CN=*.example.com", "Apache/2.4.58")
		},
		"a second service with no Server header": func(f *fixture) {
			f.certService("a.example.com", "CN=*.example.com", "nginx")
			f.certService("b.example.com", "CN=*.example.com", "")
		},
		"a name that is not a wildcard": func(f *fixture) {
			f.certService("a.example.com", "CN=a.example.com", "nginx")
			f.certService("b.example.com", "CN=a.example.com", "awselb/2.0")
		},
		"different wildcards": func(f *fixture) {
			f.certService("a.example.com", "CN=*.example.com", "nginx")
			f.certService("b.dev.example.com", "CN=*.dev.example.com", "awselb/2.0")
		},
		"a wildcard word in another attribute": func(f *fixture) {
			f.certService("a.example.com", "CN=a.example.com,O=*.example.com", "nginx")
			f.certService("b.example.com", "CN=b.example.com,O=*.example.com", "awselb/2.0")
		},
		"the second service is gone": func(f *fixture) {
			f.certService("a.example.com", "CN=*.example.com", "nginx")
			f.certService("b.example.com", "CN=*.example.com", "awselb/2.0")
			f.recs["web_service"][1].Current = false
		},
		"a name only through a wildcard": func(f *fixture) {
			f.certService("a.w.example.com", "CN=*.w.example.com", "nginx")
			f.wildcard("w.example.com", "203.0.113.20")
			f.host("dev.w.example.com", "203.0.113.20")
			f.service("https://dev.w.example.com", "dev.w.example.com", 200, "tls_subject", "CN=*.w.example.com", "server", "awselb/2.0")
		},
	} {
		f := newFixture()
		mod(f)
		if got := sharedCerts(f.derive(t)); len(got) != 0 {
			t.Errorf("%s: unexpected %v", name, got)
		}
	}
}

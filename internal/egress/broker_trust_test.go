package egress_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// caTrustServer serves "secure" over TLS with a certificate ca issues for names and 127.0.0.1,
// and returns its port.
func caTrustServer(t *testing.T, ca *egresstest.CA, names ...string) int {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("secure"))
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.Leaf(t, names, net.IPv4(127, 0, 0, 1))}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return portOf(t, strings.TrimPrefix(srv.URL, "https://"))
}

// caTrustSources is the sources settings with only sources.ca_file set, holding ca.
func caTrustSources(t *testing.T, ca *egresstest.CA) config.Sources {
	t.Helper()
	return config.Sources{CAFile: ca.WriteFile(t), CAs: []*x509.Certificate{ca.Cert}}
}

// With only sources.ca_file set, an unmapped third-party request trusts a server the CA signed;
// without it, the same request fails on the certificate.
func TestSourceCAFileTrustsAnUnmappedSource(t *testing.T) {
	t.Parallel()
	ca := egresstest.NewCA(t)
	port := caTrustServer(t, ca)
	get := func(s config.Sources) (egress.ThirdPartyResponse, error) {
		opts := egress.Options{
			SourceBaseURLs: map[string]string{"src.example.net": "https://127.0.0.1:" + strconv.Itoa(port)},
			RatePerSource:  1000, HTTPTimeout: 5 * time.Second,
		}.WithSources(s)
		return egress.New(opts).Clients(false, []string{"src.example.net"}).ThirdParty.Do(context.Background(),
			egress.ThirdPartyRequest{Method: http.MethodGet, URL: "https://src.example.net/"})
	}

	res, err := get(caTrustSources(t, ca))
	if err != nil {
		t.Errorf("with the CA in sources.ca_file: %v", err)
	} else if res.Status != http.StatusOK || string(res.Body) != "secure" {
		t.Errorf("with the CA in sources.ca_file: status %d body %q", res.Status, res.Body)
	}

	if _, err := get(config.Sources{}); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("without sources.ca_file: error %v, want a certificate failure", err)
	}
}

// A target certificate the CA signed gets the same trust verdict with sources.ca_file as
// without it, from a target HTTP client and from nyx ip --active's probe; the probe's handshake
// is the same too.
func TestSourceCAFileLeavesTargetTrustAlone(t *testing.T) {
	t.Parallel()
	ca := egresstest.NewCA(t)
	port := caTrustServer(t, ca, "www.example.com")
	lo := addr("127.0.0.1")
	ctx := context.Background()

	var handshakes []egress.TLSCert
	for name, s := range map[string]config.Sources{"without the CA": {}, "with the CA": caTrustSources(t, ca)} {
		opts := egress.Options{
			RatePerHost: 1000, ConnectTimeout: 2 * time.Second, HTTPTimeout: 5 * time.Second,
			PublicRanges: testPublic,
		}.WithSources(s)

		eg := egress.New(opts)
		eg.SetPolicy(&egress.Policy{
			Scope: fixture.Scope(t, "example.com").Resolutions(map[string][]netip.Addr{"www.example.com": {lo}}).Build(),
			Ports: []int{port},
		})
		r, err := eg.Clients(true, nil).HTTP.Get(ctx, egress.Root("www.example.com", "https", port))
		resp, ok := r.(egress.Response)
		if err != nil || !ok {
			t.Fatalf("%s: target GET: %#v %v", name, r, err)
		}
		if got := resp.CertTrust(); got != egress.TrustUntrustedChain {
			t.Errorf("%s: target response CertTrust %q, want %q", name, got, egress.TrustUntrustedChain)
		}

		probe := egress.NewProbe(opts, egress.ProbePolicy(lo, []string{"www.example.com"}, []int{port}))
		r, err = probe.HTTP.Get(ctx, egress.RootAt("www.example.com", "https", port, lo))
		resp, ok = r.(egress.Response)
		if err != nil || !ok {
			t.Fatalf("%s: probe GET: %#v %v", name, r, err)
		}
		if got := resp.CertTrust(); got != egress.TrustUntrustedChain {
			t.Errorf("%s: probe response CertTrust %q, want %q", name, got, egress.TrustUntrustedChain)
		}

		hs, err := probe.TLS.Handshake(ctx, lo, port, "www.example.com")
		c, ok := hs.(egress.TLSCert)
		if err != nil || !ok {
			t.Fatalf("%s: probe handshake: %#v %v", name, hs, err)
		}
		if !strings.Contains(c.Issuer, ca.Cert.Subject.CommonName) {
			t.Errorf("%s: handshake issuer %q, want the CA", name, c.Issuer)
		}
		handshakes = append(handshakes, c)
	}
	if !reflect.DeepEqual(handshakes[0], handshakes[1]) {
		t.Errorf("the probe's handshake differs with sources.ca_file: %#v and %#v", handshakes[0], handshakes[1])
	}
}

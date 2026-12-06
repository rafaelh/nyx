package egress

import (
	"crypto/x509"
	"net/http"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// sources.ca_file is trusted in addition to the system roots: the pool third-party requests
// verify against is the system pool plus the CA, so a server the system trusts still works.
func TestSourceCAFileAddsToTheSystemRoots(t *testing.T) {
	t.Parallel()
	sys, err := x509.SystemCertPool()
	if err != nil || sys.Equal(x509.NewCertPool()) {
		t.Skipf("this machine has no system roots to keep (%v)", err)
	}
	ca := egresstest.NewCA(t)
	want := sys.Clone()
	want.AddCert(ca.Cert)

	o := Options{}.WithSources(config.Sources{CAFile: ca.WriteFile(t), CAs: []*x509.Certificate{ca.Cert}})
	if o.SourceRoots == nil || !o.SourceRoots.Equal(want) {
		t.Errorf("SourceRoots is not the system roots plus the CA (nil: %v)", o.SourceRoots == nil)
	}
	tr, _ := New(o).thirdParty.Transport.(*http.Transport)
	if tr == nil || tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil || !tr.TLSClientConfig.RootCAs.Equal(want) {
		t.Error("the third-party transport does not verify against the system roots plus the CA")
	}
}

// Without a CA, third-party requests trust the system roots alone, as today, even when brokers
// are set.
func TestNoSourceCAFileKeepsTheSystemRoots(t *testing.T) {
	t.Parallel()
	o := Options{}.WithSources(config.Sources{BaseURLs: map[string]string{"api.shodan.io": "https://broker.example:8443"}})
	if o.SourceRoots != nil {
		t.Error("SourceRoots is set without a CA")
	}
	tr, _ := New(o).thirdParty.Transport.(*http.Transport)
	if tr == nil {
		t.Fatal("the third-party client has no *http.Transport")
	}
	if tr.TLSClientConfig != nil && tr.TLSClientConfig.RootCAs != nil {
		t.Error("the third-party transport has its own roots without a CA")
	}
}

// Target connections never take the sources CA: the TLS configuration target HTTP requests and
// handshakes use has no roots of its own, whatever the sources settings.
func TestTargetTLSConfigHasNoRoots(t *testing.T) {
	t.Parallel()
	if c := targetTLSConfig("www.example.com"); c.RootCAs != nil {
		t.Error("the target TLS configuration has its own roots")
	}
}

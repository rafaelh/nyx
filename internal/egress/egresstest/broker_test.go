package egresstest_test

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// The fake broker serves a certificate its CA signed for localhost, and records the request's
// Host header, server name, query and body.
func TestBrokerRecordsRequests(t *testing.T) {
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	pool := x509.NewCertPool()
	pool.AddCert(b.CA.Cert)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err := c.Post(b.BaseURL("localhost")+"/a/b?k=v", "text/plain", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	got := b.Requests()
	if len(got) != 1 {
		t.Fatalf("got %d requests", len(got))
	}
	r := got[0]
	if r.Method != http.MethodPost || r.Path != "/a/b" || r.RawQuery != "k=v" || string(r.Body) != "body" ||
		r.Host != "localhost:"+b.Port || r.ServerName != "localhost" {
		t.Errorf("recorded %+v", r)
	}
	if b.CAFile == "" || !strings.HasPrefix(b.URL, "https://127.0.0.1:") {
		t.Errorf("CAFile %q URL %q", b.CAFile, b.URL)
	}
}

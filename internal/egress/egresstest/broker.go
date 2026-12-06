package egresstest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// CA is a private certificate authority for tests: a broker's internal CA, or one that signs a
// target's certificate.
type CA struct {
	Cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// NewCA generates a CA valid from a day before now to a year after it.
func NewCA(t *testing.T) *CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "nyx test CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &CA{Cert: cert, key: key}
}

// PEM is the CA's certificate as one PEM CERTIFICATE block.
func (c *CA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Cert.Raw})
}

// WriteFile writes the CA's certificate to a new file in a temporary directory and returns its
// path, for sources.ca_file.
func (c *CA) WriteFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, c.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Leaf issues a server certificate for names (DNS names) and ips, signed by the CA.
func (c *CA) Leaf(t *testing.T, names []string, ips ...net.IP) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	cn := "nyx test server"
	if len(names) > 0 {
		cn = names[0]
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     names,
		IPAddresses:  ips,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.Cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// BrokerRequest is one request a fake broker received.
type BrokerRequest struct {
	Method, Path, RawQuery string
	// Host is the request's Host header; ServerName is the TLS server name (SNI), "" over http.
	Host, ServerName string
	Header           http.Header
	Body             []byte
}

// BrokerOptions shape a fake broker.
type BrokerOptions struct {
	// CA signs the broker's certificate; nil generates one, which Broker.CA then holds.
	CA *CA
	// Names are the DNS names the certificate names. The certificate always names 127.0.0.1 and
	// ::1 too. Default: localhost.
	Names []string
	// Plain serves http rather than https.
	Plain bool
	// Handler answers each request after it is recorded; nil answers 200 with "{}".
	Handler http.HandlerFunc
}

// Broker is a fake reverse-proxy broker on loopback that records every request it receives.
type Broker struct {
	// URL is the base URL of the broker by address: https://127.0.0.1:<port> (http when Plain).
	URL string
	// Port is the port it listens on, on 127.0.0.1.
	Port string
	// CA signed its certificate; CAFile holds that CA's certificate. Both are nil and "" when
	// Plain.
	CA     *CA
	CAFile string

	mu   sync.Mutex
	reqs []BrokerRequest
}

// NewBroker starts a fake broker that is closed at the end of the test.
func NewBroker(t *testing.T, o BrokerOptions) *Broker {
	t.Helper()
	b := &Broker{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rec := BrokerRequest{Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Host: r.Host,
			Header: r.Header.Clone(), Body: body}
		if r.TLS != nil {
			rec.ServerName = r.TLS.ServerName
		}
		b.mu.Lock()
		b.reqs = append(b.reqs, rec)
		b.mu.Unlock()
		if o.Handler != nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			o.Handler(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	if o.Plain {
		srv.Start()
	} else {
		ca := o.CA
		if ca == nil {
			ca = NewCA(t)
		}
		names := o.Names
		if len(names) == 0 {
			names = []string{"localhost"}
		}
		leaf := ca.Leaf(t, names, net.IPv4(127, 0, 0, 1), net.IPv6loopback)
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
		srv.StartTLS()
		b.CA, b.CAFile = ca, ca.WriteFile(t)
	}
	t.Cleanup(srv.Close)
	b.URL = srv.URL
	_, b.Port, _ = net.SplitHostPort(srv.Listener.Addr().String())
	return b
}

// BaseURL is the broker's base URL with host in place of its address, such as
// https://localhost:<port>, for sources.base_urls.
func (b *Broker) BaseURL(host string) string {
	scheme := "https"
	if b.CA == nil {
		scheme = "http"
	}
	return scheme + "://" + net.JoinHostPort(host, b.Port)
}

// Requests is every request received so far, in order.
func (b *Broker) Requests() []BrokerRequest {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.reqs)
}

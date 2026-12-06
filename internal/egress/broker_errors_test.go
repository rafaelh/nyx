package egress_test

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// brokerErrSource is the source hostname the error tests map to a broker.
const brokerErrSource = "src.example.net"

// The hints a certificate failure on a remapped request ends with.
const (
	brokerErrPrivateCAHint = "; if the broker's certificate is from a private CA, add the CA to sources.ca_file"
	brokerErrCheckCertHint = "; check the broker's certificate and sources.ca_file"
)

// brokerErrCanary is a loopback listener standing in for the source itself: the test fails when
// it ends if anything connected to it, since a remapped request must go only to the broker.
func brokerErrCanary(t *testing.T) string {
	t.Helper()
	hits := new(atomic.Int32)
	a := egresstest.CountTCP(t, hits)
	t.Cleanup(func() {
		if n := hits.Load(); n != 0 {
			t.Errorf("the source was contacted directly %d times; a remapped request goes only to its broker", n)
		}
	})
	return a
}

// brokerErrEgress maps brokerErrSource to base through the sources settings, trusting cas. The
// test routing hook sends the source itself to a canary, so a request that isn't remapped fails
// the test rather than leaving the machine.
func brokerErrEgress(t *testing.T, base string, cas []*x509.Certificate, opts egress.Options) *egress.Egress {
	t.Helper()
	opts.SourceBaseURLs = map[string]string{brokerErrSource: "http://" + brokerErrCanary(t)}
	opts.RatePerSource = cmp.Or(opts.RatePerSource, 1000)
	opts.HTTPTimeout = cmp.Or(opts.HTTPTimeout, 5*time.Second)
	opts = opts.WithSources(config.Sources{BaseURLs: map[string]string{brokerErrSource: base}, CAs: cas})
	return egress.New(opts)
}

// brokerErrGet sends one GET for brokerErrSource through eg.
func brokerErrGet(ctx context.Context, eg *egress.Egress, r egress.ThirdPartyRequest) error {
	r.Method = cmp.Or(r.Method, http.MethodGet)
	r.URL = cmp.Or(r.URL, "https://"+brokerErrSource+"/v1/q?x=1")
	_, err := eg.Clients(false, []string{brokerErrSource}).ThirdParty.Do(ctx, r)
	return err
}

// brokerErrNames fails unless err names the source and the broker in the remapped form.
func brokerErrNames(t *testing.T, err error, brokerHostPort string) string {
	t.Helper()
	if err == nil {
		t.Fatal("the request succeeded; want an error")
	}
	msg := err.Error()
	if want := "host " + brokerErrSource + " via broker " + brokerHostPort + ": "; !strings.HasPrefix(msg, want) {
		t.Errorf("error %q, want it to start %q", msg, want)
	}
	return msg
}

// brokerErrNoHint fails if msg carries a certificate hint.
func brokerErrNoHint(t *testing.T, msg string) {
	t.Helper()
	if strings.Contains(msg, "sources.ca_file") {
		t.Errorf("error %q points to sources.ca_file; only a certificate failure does", msg)
	}
}

// A broker that refuses the connection: the error names the source and the broker.
func TestRemappedConnectionRefusedNamesSourceAndBroker(t *testing.T) {
	t.Parallel()
	closed := closedAddr(t)
	eg := brokerErrEgress(t, "https://"+closed, nil, egress.Options{})
	err := brokerErrGet(context.Background(), eg, egress.ThirdPartyRequest{})
	msg := brokerErrNames(t, err, closed)
	brokerErrNoHint(t, msg)
	if !strings.Contains(msg, "refused") {
		t.Errorf("error %q, want it to say the connection was refused", msg)
	}
}

// A broker that never answers: the error names both hosts and is still a timeout, as callers
// classify it.
func TestRemappedTimeoutNamesBrokerAndStaysATimeout(t *testing.T) {
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{Handler: func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}})
	eg := brokerErrEgress(t, b.URL, []*x509.Certificate{b.CA.Cert}, egress.Options{})
	err := brokerErrGet(context.Background(), eg, egress.ThirdPartyRequest{Timeout: 300 * time.Millisecond})
	msg := brokerErrNames(t, err, "127.0.0.1:"+b.Port)
	brokerErrNoHint(t, msg)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error %q does not wrap context.DeadlineExceeded", msg)
	}
	var to interface{ Timeout() bool }
	if !errors.As(err, &to) || !to.Timeout() {
		t.Errorf("error %q does not report Timeout()", msg)
	}
	if n := len(b.Requests()); n != 1 {
		t.Errorf("the broker received %d requests, want 1", n)
	}
}

// A remapped request refused by policy (its broker's address is in scope) names both hosts, and
// nothing reaches the broker.
func TestRemappedPolicyRefusalNamesSourceAndBroker(t *testing.T) {
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	eg := brokerErrEgress(t, b.URL, []*x509.Certificate{b.CA.Cert}, egress.Options{})
	eg.SetPolicy(&egress.Policy{Scope: fixture.Scope(t, "example.com").Netblocks("127.0.0.0/8").Build()})
	err := brokerErrGet(context.Background(), eg, egress.ThirdPartyRequest{})
	msg := brokerErrNames(t, err, "127.0.0.1:"+b.Port)
	brokerErrNoHint(t, msg)
	if !strings.HasSuffix(msg, "; third-party clients never contact it") {
		t.Errorf("error %q, want a policy refusal", msg)
	}
	if n := len(b.Requests()); n != 0 {
		t.Errorf("the broker received %d requests; a refused request sends nothing", n)
	}
}

// A broker whose certificate is from a CA nyx doesn't trust: the error names both hosts and
// suggests adding the CA to sources.ca_file.
func TestRemappedUnknownAuthorityPointsToCAFile(t *testing.T) {
	t.Parallel()
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	eg := brokerErrEgress(t, b.URL, nil, egress.Options{})
	err := brokerErrGet(context.Background(), eg, egress.ThirdPartyRequest{})
	msg := brokerErrNames(t, err, "127.0.0.1:"+b.Port)
	if !strings.HasSuffix(msg, brokerErrPrivateCAHint) {
		t.Errorf("error %q, want it to end %q", msg, brokerErrPrivateCAHint)
	}
	if !strings.Contains(msg, "certificate") {
		t.Errorf("error %q does not say it is a certificate failure", msg)
	}
	if n := len(b.Requests()); n != 0 {
		t.Errorf("the broker received %d requests over an untrusted connection", n)
	}
}

// A broker whose certificate chains to a trusted CA but doesn't name the broker's host: the
// error names both hosts and points to the certificate and sources.ca_file, without calling it
// a CA problem.
func TestRemappedHostnameMismatchPointsToCAFile(t *testing.T) {
	t.Parallel()
	ca := egresstest.NewCA(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{}"))
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	// The certificate names only broker.example, not the 127.0.0.1 the base URL gives.
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.Leaf(t, []string{"broker.example"})}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	hostport := strings.TrimPrefix(srv.URL, "https://")

	eg := brokerErrEgress(t, srv.URL, []*x509.Certificate{ca.Cert}, egress.Options{})
	err := brokerErrGet(context.Background(), eg, egress.ThirdPartyRequest{})
	msg := brokerErrNames(t, err, hostport)
	if !strings.HasSuffix(msg, brokerErrCheckCertHint) {
		t.Errorf("error %q, want it to end %q", msg, brokerErrCheckCertHint)
	}
	if strings.Contains(msg, "private CA") {
		t.Errorf("error %q calls a hostname mismatch a CA problem", msg)
	}
}

// A relay that fails a remapped request's connection: the error names both hosts and is still a
// relay error.
func TestRemappedRelayFailureStaysARelayError(t *testing.T) {
	t.Parallel()
	relay := egresstest.NewSOCKS5(t)
	relay.Decide(func(egresstest.Connect) (egresstest.Action, bool) {
		return egresstest.Action{Rep: egresstest.RepRefused}, true
	})
	sess := egress.NewRelay(config.Relay{Addr: relay.AddrPort()}, nil)
	b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
	eg := brokerErrEgress(t, b.URL, []*x509.Certificate{b.CA.Cert}, egress.Options{Relay: sess, ConnectTimeout: 2 * time.Second})
	err := brokerErrGet(context.Background(), eg, egress.ThirdPartyRequest{})
	msg := brokerErrNames(t, err, "127.0.0.1:"+b.Port)
	brokerErrNoHint(t, msg)
	if !egress.IsRelayError(err) {
		t.Errorf("error %q is not a relay error through the wrapper", msg)
	}
	if !errors.Is(err, egress.ErrRelayFailed) {
		t.Errorf("error %q does not wrap ErrRelayFailed", msg)
	}
	if n := len(b.Requests()); n != 0 {
		t.Errorf("the broker received %d requests", n)
	}
}

// An unmapped request's errors are as today, whether or not other sources are brokered and a
// CA is set: no broker named and no hint. Today's text is what net/http gives for the same URL
// with the same roots.
func TestUnmappedRequestErrorsAreUnchanged(t *testing.T) {
	t.Parallel()
	otherCA := egresstest.NewCA(t)
	withCA, err := x509.SystemCertPool()
	if err != nil {
		withCA = x509.NewCertPool()
	}
	withCA.AddCert(otherCA.Cert)
	for name, tc := range map[string]struct {
		sources config.Sources
		roots   *x509.CertPool // what the reference client trusts; nil is the system roots
	}{
		"no sources settings": {},
		"another source brokered and a CA set": {
			sources: config.Sources{
				BaseURLs: map[string]string{"other.example.net": "https://" + closedAddr(t)},
				CAs:      []*x509.Certificate{otherCA.Cert},
			},
			roots: withCA,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tlsSrv := egresstest.NewBroker(t, egresstest.BrokerOptions{}) // a source whose CA nobody trusts
			for what, c := range map[string]struct {
				base  func() string
				tries int
			}{
				// A closed port can be taken by a parallel test's listener before the request is
				// sent, so the case is tried again on a fresh port.
				"connection refused": {func() string { return "https://" + closedAddr(t) }, 3},
				"unknown authority":  {func() string { return tlsSrv.URL }, 1},
			} {
				var err error
				var want string
				for range c.tries {
					base := c.base()
					opts := egress.Options{
						SourceBaseURLs: map[string]string{brokerErrSource: base},
						RatePerSource:  1000, HTTPTimeout: 5 * time.Second,
					}.WithSources(tc.sources)
					eg := egress.New(opts)
					_, err = eg.Clients(false, []string{brokerErrSource}).ThirdParty.Do(context.Background(),
						egress.ThirdPartyRequest{Method: http.MethodGet, URL: "https://" + brokerErrSource + "/v1/q?x=1"})
					want = brokerErrReference(t, base+"/v1/q?x=1", tc.roots)
					if err != nil && err.Error() == want {
						break
					}
				}
				if err == nil || err.Error() != want {
					t.Errorf("%s: error %v, want today's %q", what, err, want)
				}
			}
		})
	}
}

// brokerErrReference is the error net/http gives for a GET of u trusting roots (nil for the
// system roots).
func brokerErrReference(t *testing.T, u string, roots *x509.CertPool) string {
	t.Helper()
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots}}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(u)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("the reference GET of %s succeeded", u)
	}
	return err.Error()
}

// brokerErrPlaceholder is a distinctive placeholder key, as a broker that swaps in the real key
// would want.
const brokerErrPlaceholder = "nyx-placeholder-shodan-q8v3k"

// brokerErrShodan sends a shodan request, which takes its key in the query parameter key, for
// api.shodan.io mapped to base.
func brokerErrShodan(ctx context.Context, t *testing.T, base string, cas []*x509.Certificate) error {
	t.Helper()
	opts := egress.Options{
		SourceBaseURLs: map[string]string{"api.shodan.io": "http://" + brokerErrCanary(t)},
		RatePerSource:  1000, HTTPTimeout: 5 * time.Second,
		Keys: map[string]config.Secret{"shodan": brokerErrPlaceholder},
	}.WithSources(config.Sources{BaseURLs: map[string]string{"api.shodan.io": base}, CAs: cas})
	_, err := egress.New(opts).Clients(false, []string{"api.shodan.io"}).ThirdParty.Do(ctx, egress.ThirdPartyRequest{
		Method: http.MethodGet, URL: "https://api.shodan.io/shodan/host/192.0.2.1?minify=true", KeySource: "shodan",
	})
	return err
}

// brokerErrMasked fails unless msg names both hosts, quotes the broker URL with the key masked,
// and holds no placeholder.
func brokerErrMasked(t *testing.T, msg, brokerHostPort string) {
	t.Helper()
	if want := "host api.shodan.io via broker " + brokerHostPort + ": "; !strings.HasPrefix(msg, want) {
		t.Errorf("error %q, want it to start %q", msg, want)
	}
	if strings.Contains(msg, brokerErrPlaceholder) {
		t.Errorf("error %q shows the placeholder key", msg)
	}
	if !strings.Contains(msg, brokerHostPort+"/shodan/host/192.0.2.1?") || !strings.Contains(msg, "key=****") {
		t.Errorf("error %q, want it to quote the broker URL with the key masked", msg)
	}
}

// A placeholder key is sent to the broker where the real key would go, and masked in an error
// that quotes the broker URL, including when the request is interrupted.
func TestPlaceholderKeyReachesBrokerAndIsMaskedInErrors(t *testing.T) {
	t.Parallel()
	t.Run("sent", func(t *testing.T) {
		t.Parallel()
		b := egresstest.NewBroker(t, egresstest.BrokerOptions{})
		if err := brokerErrShodan(context.Background(), t, b.URL, []*x509.Certificate{b.CA.Cert}); err != nil {
			t.Fatal(err)
		}
		reqs := b.Requests()
		if len(reqs) != 1 {
			t.Fatalf("the broker received %d requests, want 1", len(reqs))
		}
		q, err := url.ParseQuery(reqs[0].RawQuery)
		if err != nil {
			t.Fatal(err)
		}
		if q.Get("key") != brokerErrPlaceholder || q.Get("minify") != "true" {
			t.Errorf("the broker received query %q, want the placeholder in key and minify kept", reqs[0].RawQuery)
		}
	})
	t.Run("connection refused", func(t *testing.T) {
		t.Parallel()
		closed := closedAddr(t)
		err := brokerErrShodan(context.Background(), t, "https://"+closed, nil)
		if err == nil {
			t.Fatal("the request to a closed broker succeeded")
		}
		brokerErrMasked(t, err.Error(), closed)
	})
	t.Run("interrupted", func(t *testing.T) {
		t.Parallel()
		received := make(chan struct{}, 1)
		b := egresstest.NewBroker(t, egresstest.BrokerOptions{Handler: func(_ http.ResponseWriter, r *http.Request) {
			received <- struct{}{}
			<-r.Context().Done()
		}})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-received:
			case <-time.After(3 * time.Second):
			}
			cancel()
		}()
		err := brokerErrShodan(ctx, t, b.URL, []*x509.Certificate{b.CA.Cert})
		if err == nil {
			t.Fatal("the interrupted request succeeded")
		}
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error %q does not wrap context.Canceled", err)
		}
		brokerErrMasked(t, err.Error(), net.JoinHostPort("127.0.0.1", b.Port))
	})
}

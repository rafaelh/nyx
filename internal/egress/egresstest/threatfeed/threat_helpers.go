package threatfeed

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// ---- the two hosts an update contacts ----

// threatCanaries are counting fakes on www.spamhaus.org and ipapi.is, which SourceBaseURLs points
// the harness's runs at. Nothing but an update may reach them.
type threatCanaries struct {
	Spamhaus, Ipapi atomic.Int32

	mu  sync.Mutex
	log []string // each request's host, method and URI
}

// NewCanaries starts the fakes and points the harness at them. Call it after anything that
// replaces h.eopts.SourceBaseURLs (newNVD does).
func NewCanaries(t *testing.T, opts *egress.Options) *threatCanaries {
	t.Helper()
	c := &threatCanaries{}
	serve := func(n *atomic.Int32, host string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			n.Add(1)
			c.mu.Lock()
			c.log = append(c.log, host+" "+r.Method+" "+r.URL.RequestURI())
			c.mu.Unlock()
			http.NotFound(rw, r)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	if opts.SourceBaseURLs == nil {
		opts.SourceBaseURLs = map[string]string{}
	}
	opts.SourceBaseURLs[threatdata.SpamhausHost] = serve(&c.Spamhaus, threatdata.SpamhausHost)
	opts.SourceBaseURLs[threatdata.IpapiHost] = serve(&c.Ipapi, threatdata.IpapiHost)
	return c
}

// Untouched fails the test if either fake was sent anything.
func (c *threatCanaries) Untouched(t *testing.T, what string) {
	t.Helper()
	if n, m := c.Spamhaus.Load(), c.Ipapi.Load(); n != 0 || m != 0 {
		c.mu.Lock()
		defer c.mu.Unlock()
		t.Errorf("%s sent %d requests to %s and %d to %s: %v", what, n, threatdata.SpamhausHost, m, threatdata.IpapiHost, c.log)
	}
}

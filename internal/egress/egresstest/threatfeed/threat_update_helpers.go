// Package threatfeed serves scripted threat-data source responses over loopback.
package threatfeed

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	tdt "github.com/rafaelh/nyx/internal/threatdata/threatdatatest"
)

// Update tests use fixed built-ins at d0, existing downloads at d1 and responses at d2,
// avoiding moving embedded dates.

// Day formats the UTC source date for ipapi fixtures.
func Day(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// Stamp formats second-precision UTC update timestamps.
func Stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// The paths of the five lists on their hosts.
const (
	PathV4       = "/drop/drop_v4.json"
	PathV6       = "/drop/drop_v6.json"
	PathASN      = "/drop/asndrop.json"
	PathNetworks = "/most-abusive-networks.html"
	PathASNs     = "/most-abusive-asn.html"
)

// SpamhausFiles are the three Spamhaus files.
type SpamhausFiles struct{ V4, V6, Asn []byte }

// SpamhausAt is the three lists dated date: 80, 20 and 20 entries, from the given first entry.
func SpamhausAt(date time.Time, from int) SpamhausFiles {
	return SpamhausFiles{tdt.GenDropFile(tdt.GenV4Row, date, from, 80), tdt.GenDropFile(tdt.GenV6Row, date, from, 20), tdt.GenDropFile(tdt.GenASNRow, date, from, 20)}
}

// Reply can hold a fake response behind a gate until release or request cancellation.
type Reply struct {
	Status int
	body   []byte
	gate   chan struct{}
}

func OK(body []byte) Reply { return Reply{Status: http.StatusOK, body: body} }

// Server is one source's host. It answers each path from its routes and records every request.
type Server struct {
	URL string

	mu     sync.Mutex
	routes map[string]Reply
	hits   []string // "GET /path", in order
}

func NewServer(t *testing.T) *Server {
	t.Helper()
	f := &Server{routes: map[string]Reply{}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	f.URL = srv.URL
	return f
}

func (f *Server) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.hits = append(f.hits, r.Method+" "+r.URL.Path)
	rp, found := f.routes[r.URL.Path]
	f.mu.Unlock()
	if !found {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if rp.gate != nil {
		select {
		case <-rp.gate:
		case <-r.Context().Done():
			return
		}
	}
	w.WriteHeader(rp.Status)
	_, _ = w.Write(rp.body)
}

func (f *Server) Set(path string, r Reply) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[path] = r
}

// Hold makes path's answer wait for the returned function, which the test's end also calls. A
// path with no answer set is held and then answered 404, as an unheld one is. A later Set of path
// replaces its answer and so drops the hold.
func (f *Server) Hold(t *testing.T, path string) (release func()) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	gate := make(chan struct{})
	rp, ok := f.routes[path]
	if !ok {
		rp.Status = http.StatusNotFound
	}
	rp.gate = gate
	f.routes[path] = rp
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release) // before the server closes, which waits for its handlers
	return release
}

func (f *Server) Requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.hits...)
}

// Count is the number of requests for path.
func (f *Server) Count(path string) int {
	n := 0
	for _, h := range f.Requests() {
		if h == "GET "+path {
			n++
		}
	}
	return n
}

// Asked waits up to five seconds for path to be asked for, and reports whether it was.
func (f *Server) Asked(path string) bool {
	return Poll(5*time.Second, func() bool { return f.Count(path) > 0 })
}

// Poll reports whether cond became true within d.
func Poll(d time.Duration, cond func() bool) bool {
	for deadline := time.Now().Add(d); ; time.Sleep(5 * time.Millisecond) {
		if cond() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

// ServeSpamhaus makes the Spamhaus fake answer the three files.
func (s *Server) ServeSpamhaus(f SpamhausFiles) {
	s.Set(PathV4, OK(f.V4))
	s.Set(PathV6, OK(f.V6))
	s.Set(PathASN, OK(f.Asn))
}

// ServeIpapi makes the ipapi.is fake answer both pages, dated date, from the given first entry.
func (s *Server) ServeIpapi(date time.Time, from int) {
	s.Set(PathNetworks, OK(tdt.NetworksPage(Day(date), 80, from, 80)))
	s.Set(PathASNs, OK(tdt.ASNsPage(Day(date), 20, from, 20)))
}

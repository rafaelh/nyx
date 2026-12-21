package selfupdate_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/selfupdate"
)

// The release world nyx setup and nyx view see: loopback fakes of the four release hosts, which
// answer as GitHub does (the API's latest release, a 302 from the download URL to a signed URL on
// release-assets.githubusercontent.com, and the asset there), a temporary "executable" in a
// directory of its own, and a running version of v1.0.0.

// The versions: the running nyx's, and the newer release's.
const (
	running = "v1.0.0"
	newTag  = "v1.1.0"
)

// oldBuild is what the executable holds before an update.
const oldBuild = "old nyx\n"

// newBuild is the newer release's build for this platform.
var newBuild = []byte("new nyx " + newTag + "\n" + strings.Repeat("\x7fELF build bytes\n", 64))

// asset is the name of the release asset that holds this platform's build.
var asset = "nyx-" + runtime.GOOS + "-" + runtime.GOARCH

// platform is this platform, as a reason names it.
var platform = runtime.GOOS + "/" + runtime.GOARCH

// installedLine is the line both screens show once tag is installed.
func installedLine(tag string) string { return "nyx " + tag + " is installed: restart nyx to use it" }

// cannotLine is the line both screens show when tag can't be installed, for reason.
func cannotLine(tag, reason string) string {
	return "nyx " + tag + " can't be installed (" + reason + "): https://github.com/rafaelh/nyx/releases/tag/" + tag
}

// release is what the fakes publish as the latest release.
type release struct {
	Tag string
	// Status is the API's answer to the lookup; 0 means 200.
	Status int
	// Builds are the release's binaries, by asset name.
	Builds map[string][]byte
	// Sums is SHA256SUMS's body; "" means one correct line for each build.
	Sums string
	// Hold names the asset whose download waits until its request ends.
	Hold string
}

// latest is the newer release, with this platform's build and a correct SHA256SUMS.
func latest() release { return release{Tag: newTag, Builds: map[string][]byte{asset: newBuild}} }

// sumLine is the SHA256SUMS line of data as name.
func sumLine(data []byte, name string) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]) + "  " + name + "\n"
}

// releaseHosts are the hosts a self-update may contact.
var releaseHosts = []string{selfupdate.APIHost, selfupdate.ReleaseHost, selfupdate.AssetsHost, selfupdate.ObjectsHost}

// The paths the fakes serve.
const (
	latestPath   = "/repos/rafaelh/nyx/releases/latest"
	downloadPath = "/rafaelh/nyx/releases/download/"
	signedPath   = "/github-production-release-asset/61254/"
)

// world is the fakes of the release hosts, and what they have been asked.
type world struct {
	t    *testing.T
	urls map[string]string // each host's fake, by host
	stop chan struct{}     // closed as the test ends, so a held download ends too

	mu      sync.Mutex
	rel     release
	reqs    []string // "host path" of each request, in order
	arrived chan struct{}
	ended   chan struct{} // closed when the held download's request has ended
}

func newWorld(t *testing.T, rel release) *world {
	t.Helper()
	w := &world{t: t, urls: map[string]string{}, stop: make(chan struct{}), rel: rel,
		arrived: make(chan struct{}), ended: make(chan struct{})}
	for _, host := range releaseHosts {
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { w.serve(host, rw, r) }))
		t.Cleanup(srv.Close)
		w.urls[host] = srv.URL
	}
	t.Cleanup(func() { close(w.stop) }) // runs before the servers close
	return w
}

// publish makes rel the latest release from now on.
func (w *world) publish(rel release) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.rel = rel
}

// on points h's release hosts at the fakes, unpaced.
func (w *world) on(h *clitest.Harness) {
	if h.Egress.SourceBaseURLs == nil {
		h.Egress.SourceBaseURLs = map[string]string{}
	}
	if h.Egress.SourceRates == nil {
		h.Egress.SourceRates = map[string]float64{}
	}
	maps.Copy(h.Egress.SourceBaseURLs, w.urls)
	for _, host := range releaseHosts {
		h.Egress.SourceRates[host] = 1000
	}
}

// requests is every request the fakes were sent, as "host path".
func (w *world) requests() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.reqs)
}

// count is how many requests were sent to host for path.
func (w *world) count(host, path string) int {
	n := 0
	for _, r := range w.requests() {
		if r == host+" "+path {
			n++
		}
	}
	return n
}

// lookups is how many times the latest release was looked up.
func (w *world) lookups() int { return w.count(selfupdate.APIHost, latestPath) }

// downloads is how many times the asset name was fetched from its signed URL.
func (w *world) downloads(name string) int { return w.count(selfupdate.AssetsHost, signedPath+name) }

// nothing fails the test when any fake was sent a request.
func (w *world) nothing(t *testing.T) {
	t.Helper()
	if reqs := w.requests(); len(reqs) != 0 {
		t.Errorf("the release hosts were sent %d requests: %q", len(reqs), reqs)
	}
}

// heldArrived reports whether the held download's request has arrived.
func (w *world) heldArrived() bool { return closed(w.arrived) }

// heldEnded reports whether the held download's request has ended.
func (w *world) heldEnded() bool { return closed(w.ended) }

func closed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func (w *world) serve(host string, rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.reqs = append(w.reqs, host+" "+r.URL.Path)
	rel := w.rel
	w.mu.Unlock()
	names := slices.Sorted(maps.Keys(rel.Builds))
	files := map[string][]byte{}
	maps.Copy(files, rel.Builds)
	files["SHA256SUMS"] = []byte(rel.sums(names))
	switch host {
	case selfupdate.APIHost:
		if r.Method != http.MethodGet || r.URL.Path != latestPath {
			http.NotFound(rw, r)
			return
		}
		if rel.Status != 0 && rel.Status != http.StatusOK {
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(rel.Status)
			_, _ = rw.Write([]byte(`{"message":"Server Error","status":"` + strconv.Itoa(rel.Status) + `"}`))
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write(rel.json(files))
	case selfupdate.ReleaseHost:
		name, ok := strings.CutPrefix(r.URL.Path, downloadPath+rel.Tag+"/")
		if _, found := files[name]; !ok || !found {
			http.NotFound(rw, r)
			return
		}
		rw.Header().Set("Location", "https://"+selfupdate.AssetsHost+signedPath+name+"?sp=r&sig=signed-and-expiring")
		rw.WriteHeader(http.StatusFound)
	case selfupdate.AssetsHost:
		name, _ := strings.CutPrefix(r.URL.Path, signedPath)
		data, ok := files[name]
		if !ok {
			http.NotFound(rw, r)
			return
		}
		if name == rel.Hold {
			w.hold(r)
			return
		}
		rw.Header().Set("Content-Type", "application/octet-stream")
		rw.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = rw.Write(data)
	default:
		http.NotFound(rw, r)
	}
}

// hold keeps the download's request waiting until it ends, and records that it did.
func (w *world) hold(r *http.Request) {
	w.mu.Lock()
	if !closed(w.arrived) {
		close(w.arrived)
	}
	w.mu.Unlock()
	select {
	case <-r.Context().Done():
		w.mu.Lock()
		if !closed(w.ended) {
			close(w.ended)
		}
		w.mu.Unlock()
	case <-w.stop:
	}
}

// sums is the release's SHA256SUMS: Sums, or a line for each of names.
func (rel release) sums(names []string) string {
	if rel.Sums != "" {
		return rel.Sums
	}
	var b strings.Builder
	for _, n := range names {
		b.WriteString(sumLine(rel.Builds[n], n))
	}
	return b.String()
}

// json is the API's answer for the release, listing files as its assets.
func (rel release) json(files map[string][]byte) []byte {
	type assetJSON struct {
		Name     string `json:"name"`
		Size     int    `json:"size"`
		Download string `json:"browser_download_url"`
		Digest   string `json:"digest"`
	}
	var assets []assetJSON
	for _, name := range slices.Sorted(maps.Keys(files)) {
		sum := sha256.Sum256(files[name])
		assets = append(assets, assetJSON{Name: name, Size: len(files[name]),
			Download: "https://" + selfupdate.ReleaseHost + downloadPath + rel.Tag + "/" + name,
			Digest:   "sha256:" + hex.EncodeToString(sum[:])})
	}
	b, err := json.Marshal(map[string]any{"tag_name": rel.Tag, "name": rel.Tag, "draft": false, "prerelease": false,
		"html_url": "https://" + selfupdate.ReleaseHost + "/rafaelh/nyx/releases/tag/" + rel.Tag, "assets": assets})
	if err != nil {
		panic(err)
	}
	return b
}

// executable is a temporary "executable" holding oldBuild, in a directory of its own, which h's
// runs are given as the running nyx.
func executable(t *testing.T, h *clitest.Harness) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nyx")
	if err := os.WriteFile(path, []byte(oldBuild), 0o755); err != nil { //nolint:gosec // an executable, as nyx's own is
		t.Fatal(err)
	}
	h.Executable = func() (string, error) { return path, nil }
	return path
}

// holds fails the test unless the file at path holds want, byte for byte.
func holds(t *testing.T, path string, want []byte, what string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the executable is not %s: it holds %d bytes, %.40q", what, len(got), got)
	}
}

// noTemporary fails the test when an update's temporary file is left beside the executable.
func noTemporary(t *testing.T, exe string) {
	t.Helper()
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), ".nyx-update-*.tmp")); len(left) != 0 {
		t.Errorf("temporary files are left beside the executable: %q", left)
	}
}

// fixture is a test's harness, release world and executable.
type fixture struct {
	h   *clitest.Harness
	w   *world
	exe string
}

// newFixture is a setup harness 300 cells wide, so that each line fits on the rule row, running
// v1.0.0 with the release hosts pointed at a world publishing rel, and results in its working
// directory for nyx setup's V.
func newFixture(t *testing.T, rel release) *fixture {
	t.Helper()
	h := clitest.SetupHarness(t)
	h.Width = 300
	h.Version = running
	w := newWorld(t, rel)
	w.on(h)
	exe := executable(t, h)
	clitest.WriteResults(t, h.CWD, map[string]string{"scope.csv": clitest.ScopeCSV(cwdHost)})
	return &fixture{h: h, w: w, exe: exe}
}

// The hosts in the scope of the results views open on: those in the working directory, and
// those in the directory a test of nyx view names.
const (
	cwdHost  = "cwd-results.example.com"
	viewHost = "named-results.example.com"
)

// resultsDir is a directory of results for nyx view to be given.
func resultsDir(t *testing.T) string {
	t.Helper()
	return clitest.ResultsDir(t, viewHost)
}

// defaultConfig writes body as the default config file of h's runs.
func defaultConfig(t *testing.T, h *clitest.Harness, body string) {
	t.Helper()
	p := h.ConfigPath()
	clitest.WriteFile(t, filepath.Dir(p), filepath.Base(p), body)
}

// session is one run of nyx setup or nyx view, whose screen hooks read as it is drawn.
type session struct {
	t      *testing.T
	h      *clitest.Harness
	screen clitest.Screen
	// failed is set once a hook has timed out, so that the hooks after it don't wait too and
	// the run ends within the harness's bound.
	failed atomic.Bool
}

func newSession(t *testing.T, h *clitest.Harness) *session {
	t.Helper()
	return &session{t: t, h: h}
}

// step waits for what the screen is to show, then presses key.
type step struct {
	wait func()
	key  string
}

// run runs nyx with args, taking each step in turn. Once it ends, h.Stdout holds everything the
// run wrote.
func (s *session) run(args []string, steps ...step) int {
	h := s.h
	h.T.Helper()
	chunks := make([]string, len(steps))
	before := map[int]func(){}
	for i, st := range steps {
		chunks[i] = st.key
		if st.wait != nil {
			before[i] = st.wait
		}
	}
	stdin, screen := h.Stdin, h.Screen
	defer func() { h.Stdin, h.Screen = stdin, screen }()
	h.Stdin, h.Screen = &clitest.Sequence{Chunks: chunks, Before: before}, &s.screen
	return h.ExecRootTimeout(args...)
}

// frame is the screen now, as a terminal shows it, one string per line.
func (s *session) frame() []string { return replay(s.screen.String(), s.h.Width, s.h.Height) }

// ruleRow is a frame's rule row, under the tabs, which carries the line about an update.
func ruleRow(frame []string) string { return frame[2] }

// tabRow is a frame's row of tabs.
func tabRow(frame []string) string { return frame[1] }

// until is a hook that waits for cond to hold of the frame, then for the drawing to settle. It
// runs on the program's input goroutine, so it reports a timeout with Errorf.
func (s *session) until(what string, cond func(frame []string) bool) func() {
	return func() {
		if s.failed.Load() {
			return
		}
		deadline := time.Now().Add(8 * time.Second)
		for !cond(s.frame()) {
			if time.Now().After(deadline) {
				s.failed.Store(true)
				s.t.Errorf("the screen never showed %s; it shows:\n%s", what, strings.Join(s.frame(), "\n"))
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		s.settle()
	}
}

// shows is a hook that waits for the frame to hold text.
func (s *session) shows(text string) func() {
	return s.until(fmt.Sprintf("%q", text), func(f []string) bool { return strings.Contains(strings.Join(f, "\n"), text) })
}

// ruleShows is a hook that waits for the frame to show ready and its rule row to hold line.
func (s *session) ruleShows(ready, line string) func() {
	return s.until(fmt.Sprintf("%q with %q on the rule row", ready, line), func(f []string) bool {
		return strings.Contains(strings.Join(f, "\n"), ready) && strings.Contains(ruleRow(f), line)
	})
}

// quiet is a hook that waits for the frame to show ready, then long enough for a check that was
// started to have been answered and drawn.
func (s *session) quiet(ready string) func() {
	return func() {
		s.shows(ready)()
		time.Sleep(600 * time.Millisecond)
		s.settle()
	}
}

// after is a hook that waits for ok, as the fakes see it, then for the drawing to settle.
func (s *session) after(what string, ok func() bool) func() {
	return func() {
		if s.failed.Load() {
			return
		}
		deadline := time.Now().Add(8 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				s.failed.Store(true)
				s.t.Errorf("%s never happened", what)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond)
		s.settle()
	}
}

// settle waits until nothing has been drawn for 100 ms, up to two seconds.
func (s *session) settle() {
	last, quiet := len(s.screen.String()), time.Now()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if n := len(s.screen.String()); n != last {
			last, quiet = n, time.Now()
		} else if time.Since(quiet) >= 100*time.Millisecond {
			return
		}
	}
}

// noBanner fails the test when the frame's rule row holds anything about a release.
func noBanner(t *testing.T, frame []string, why string) {
	t.Helper()
	rule := ruleRow(frame)
	for _, w := range []string{"nyx v", "install", "restart", "releases", "github.com"} {
		if strings.Contains(rule, w) {
			t.Errorf("%s: the rule row holds %q:\n%s", why, w, rule)
			return
		}
	}
	if !strings.HasPrefix(rule, "───") {
		t.Errorf("%s: the third row is not the plain rule:\n%s", why, strings.Join(frame, "\n"))
	}
	if text := strings.Join(frame, "\n"); strings.Contains(text, "nyx "+newTag) {
		t.Errorf("%s: the screen mentions %s:\n%s", why, newTag, text)
	}
}

// The text each screen shows once it is drawn with what it read.
const setupReady = "Threat data"

// Screen names, for tests run on both.
const (
	onSetup = "setup"
	onView  = "view"
)

// screens are the two screens that check for a release.
var screens = []string{onSetup, onView}

// open is the arguments that open screen, and the text it shows once drawn.
func open(t *testing.T, screen string) (args []string, ready string) {
	t.Helper()
	if screen == onSetup {
		return []string{"setup"}, setupReady
	}
	return []string{"view", resultsDir(t)}, viewHost
}

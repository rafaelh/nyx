package selfupdate_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/selfupdate"
)

// The default and largest body a third-party request reads, as egress gives them.
const (
	defaultBody = 10 << 20
	largestBody = 256 << 20
)

// reply is what the fake answers for one URL: a response, or a transport error.
type reply struct {
	status int
	header map[string][]string
	body   []byte
	err    error
}

// sent is one request the fake received.
type sent struct {
	URL       string
	Method    string
	KeySource string
	MaxBody   int64
	Timeout   time.Duration
}

// fakeHTTP is an egress.ThirdPartyHTTP that answers from a map of URLs, records every request,
// and cuts a body at the request's limit as egress does. It answers any URL: one it has no reply
// for gets a 404, as GitHub gives, so a request to a host nyx must not contact still succeeds
// at the transport and only the request log shows it was made.
type fakeHTTP struct {
	mu      sync.Mutex
	replies map[string]reply
	sent    []sent
}

func newFake() *fakeHTTP { return &fakeHTTP{replies: map[string]reply{}} }

func (f *fakeHTTP) set(url string, r reply) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.replies[url] = r
}

func (f *fakeHTTP) Do(ctx context.Context, r egress.ThirdPartyRequest) (egress.ThirdPartyResponse, error) {
	f.mu.Lock()
	f.sent = append(f.sent, sent{URL: r.URL, Method: r.Method, KeySource: r.KeySource, MaxBody: r.MaxBody, Timeout: r.Timeout})
	rep, ok := f.replies[r.URL]
	f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return egress.ThirdPartyResponse{}, err
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		return egress.ThirdPartyResponse{}, fmt.Errorf("method %q is not permitted for third-party requests", r.Method)
	}
	if !ok {
		rep = reply{status: http.StatusNotFound, body: []byte(`{"message":"Not Found","status":"404"}`)}
	}
	if rep.err != nil {
		return egress.ThirdPartyResponse{}, rep.err
	}
	limit := r.MaxBody
	if limit <= 0 {
		limit = defaultBody
	}
	limit = min(limit, largestBody)
	body, truncated := rep.body, false
	if int64(len(body)) > limit {
		body, truncated = body[:limit], true
	}
	return egress.ThirdPartyResponse{Status: rep.status, Header: rep.header, Body: bytes.Clone(body), Truncated: truncated}, nil
}

// requests are the requests the fake received, in order.
func (f *fakeHTTP) requests() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sent)
}

// urls are the URLs the fake was asked for, in order.
func (f *fakeHTTP) urls() []string {
	var out []string
	for _, r := range f.requests() {
		out = append(out, r.URL)
	}
	return out
}

// asked reports whether the fake was asked for a URL that starts with prefix.
func (f *fakeHTTP) asked(prefix string) bool {
	return slices.ContainsFunc(f.urls(), func(u string) bool { return strings.HasPrefix(u, prefix) })
}

// offList are the URLs the fake was asked for that are not https on a host in Hosts.
func (f *fakeHTTP) offList() []string {
	var out []string
	for _, raw := range f.urls() {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || !slices.Contains(selfupdate.Hosts(), u.Hostname()) {
			out = append(out, raw)
		}
	}
	return out
}

// The release the tests publish, and the platform they install for.
const (
	newTag  = "v1.1.0"
	running = "v1.0.0"
	asset   = "nyx-linux-amd64"
	sums    = "SHA256SUMS"
)

var (
	oldBuild   = []byte("#!old nyx v1.0.0 build\n" + strings.Repeat("o", 4096))
	newBuild   = []byte("#!new nyx v1.1.0 build\n" + strings.Repeat("n", 8192))
	otherBuild = []byte("#!new nyx v1.1.0 darwin arm64 build\n")
)

// downloadURL is a release asset's browser_download_url, as GitHub gives it.
func downloadURL(name string) string {
	return "https://github.com/" + selfupdate.Repo + "/releases/download/" + newTag + "/" + name
}

// signedURL is the signed release-assets URL a download URL redirects to.
func signedURL(name string) string {
	return "https://" + selfupdate.AssetsHost + "/github-production-release-asset/1000000/" + name +
		"?sp=r&sv=2018-11-09&sr=b&spr=https&se=2026-12-20T01%3A00%3A00Z&sig=c2lnbmVk"
}

// sumLine is the SHA256SUMS line for name holding data.
func sumLine(name string, data []byte) string {
	return fmt.Sprintf("%x  %s\n", sha256.Sum256(data), name)
}

// redirect is a reply that sends the client to location.
func redirect(status int, location string) reply {
	return reply{status: status, header: map[string][]string{"Location": {location}}}
}

// ok is a 200 reply with body.
func ok(body []byte) reply { return reply{status: http.StatusOK, body: body} }

type releaseAsset struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest,omitempty"`
}

type release struct {
	Tag        string         `json:"tag_name"`
	HTMLURL    string         `json:"html_url"`
	Draft      bool           `json:"draft"`
	Prerelease bool           `json:"prerelease"`
	Assets     []releaseAsset `json:"assets"`
}

// world is a published release, the fake hosts that serve it, and the "executable" it replaces.
type world struct {
	t    *testing.T
	http *fakeHTTP
	dir  string // the executable's directory, symlinks resolved
	exe  string // the path Options.Executable gives
	file string // the file a self-update replaces
	rel  release
	// lookup, when set, is the API's answer in place of rel.
	lookup *reply
	// version is the running nyx's version.
	version string
}

// newWorld publishes v1.1.0 with a linux/amd64 and a darwin/arm64 build and their SHA256SUMS,
// each served from its download URL by a 302 to a signed release-assets URL, and places the
// v1.0.0 "executable" in a new directory with mode 0o755.
func newWorld(t *testing.T) *world {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, http: newFake(), dir: dir, exe: filepath.Join(dir, "nyx"), version: running}
	w.file = w.exe
	if err := os.WriteFile(w.file, oldBuild, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(w.file, 0o755); err != nil {
		t.Fatal(err)
	}
	w.rel = release{Tag: newTag, HTMLURL: "https://github.com/" + selfupdate.Repo + "/releases/tag/" + newTag}
	w.serve("nyx-darwin-arm64", otherBuild)
	w.serve(asset, newBuild)
	w.serve(sums, []byte(sumLine("nyx-darwin-arm64", otherBuild)+sumLine(asset, newBuild)))
	return w
}

// serve publishes an asset name holding data, sized len(data), at its download URL, which
// redirects to its signed URL.
func (w *world) serve(name string, data []byte) {
	w.serveSized(name, data, int64(len(data)))
}

// serveSized publishes an asset whose release entry gives size, served as data.
func (w *world) serveSized(name string, data []byte, size int64) {
	w.http.set(downloadURL(name), redirect(http.StatusFound, signedURL(name)))
	w.http.set(signedURL(name), ok(data))
	a := releaseAsset{Name: name, Size: size, URL: downloadURL(name),
		Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(data))}
	if i := slices.IndexFunc(w.rel.Assets, func(a releaseAsset) bool { return a.Name == name }); i >= 0 {
		w.rel.Assets[i] = a
		return
	}
	w.rel.Assets = append(w.rel.Assets, a)
}

// drop removes an asset from the release.
func (w *world) drop(name string) {
	w.rel.Assets = slices.DeleteFunc(w.rel.Assets, func(a releaseAsset) bool { return a.Name == name })
}

// options are the Options a run uses: the fake, the running version, the executable, and
// linux/amd64 whatever the host is.
func (w *world) options() selfupdate.Options {
	return selfupdate.Options{
		HTTP:       w.http,
		Version:    w.version,
		Executable: func() (string, error) { return w.exe, nil },
		GOOS:       "linux",
		GOARCH:     "amd64",
		NoFsync:    true,
	}
}

// run publishes the release at the API and runs a self-update.
func (w *world) run() selfupdate.Result {
	w.t.Helper()
	if w.lookup != nil {
		w.http.set(selfupdate.LatestURL, *w.lookup)
	} else {
		data, err := json.Marshal(w.rel)
		if err != nil {
			w.t.Fatal(err)
		}
		w.http.set(selfupdate.LatestURL, reply{status: http.StatusOK,
			header: map[string][]string{"Content-Type": {"application/json; charset=utf-8"}}, body: data})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return selfupdate.Run(ctx, w.options())
}

// holds fails unless the replaced file holds want.
func (w *world) holds(what string, want []byte) {
	w.t.Helper()
	got, err := os.ReadFile(w.file)
	if err != nil {
		w.t.Fatalf("%s: reading the executable: %v", what, err)
	}
	if !bytes.Equal(got, want) {
		w.t.Errorf("%s: the executable holds %d bytes starting %q; want %d bytes starting %q",
			what, len(got), head(got), len(want), head(want))
	}
}

// noTemp fails if a .nyx-update-*.tmp file is left in the executable's directory.
func (w *world) noTemp(what string) {
	w.t.Helper()
	left, err := filepath.Glob(filepath.Join(w.dir, ".nyx-update-*.tmp"))
	if err != nil {
		w.t.Fatal(err)
	}
	if len(left) > 0 {
		w.t.Errorf("%s: temporary files left beside the executable: %v", what, left)
	}
}

// failed fails unless res is the Failed result for v1.1.0 with reason, and the executable is
// byte-for-byte the old build with no temporary file beside it.
func (w *world) failed(what string, res selfupdate.Result, reason string) {
	w.t.Helper()
	want := selfupdate.Result{Outcome: selfupdate.Failed, Version: newTag, Reason: reason}
	if res != want {
		w.t.Errorf("%s: Run = %+v, want %+v", what, res, want)
	}
	w.holds(what, oldBuild)
	w.noTemp(what)
}

// installed fails unless res is the Installed result for v1.1.0 and the executable holds the
// new build with no temporary file beside it.
func (w *world) installed(what string, res selfupdate.Result) {
	w.t.Helper()
	want := selfupdate.Result{Outcome: selfupdate.Installed, Version: newTag}
	if res != want {
		w.t.Errorf("%s: Run = %+v, want %+v", what, res, want)
	}
	w.holds(what, newBuild)
	w.noTemp(what)
}

// head is the start of b, for messages.
func head(b []byte) []byte { return b[:min(len(b), 24)] }

var errRefused = errors.New("dial tcp 140.82.112.6:443: connect: connection refused")

// Package selfupdate replaces nyx's own executable with the build of the latest published release
// for this platform, checked against the release's SHA256SUMS. It looks up the release, follows
// the download's redirects to the release hosts only, and installs the build with an atomic
// rename, so any nyx started at any moment runs the old version or the complete new one.
package selfupdate

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rafaelh/nyx/internal/atomicfile"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// The hosts a release lookup and its downloads reach: the API, the release download URLs, and
// the hosts those redirect to.
const (
	APIHost     = "api.github.com"
	ReleaseHost = "github.com"
	AssetsHost  = "release-assets.githubusercontent.com"
	ObjectsHost = "objects.githubusercontent.com"
)

// LatestURL is the API URL of repo's latest release that is neither a draft nor a prerelease.
func LatestURL(repo string) string {
	return "https://" + APIHost + "/repos/" + repo + "/releases/latest"
}

// The fault.Point names the install reaches once half the new build is written to its temporary
// file, and once it is all synced and the rename is next. They are for crash tests.
const (
	FaultMidWrite     = "selfupdate-mid-write"
	FaultBeforeRename = "selfupdate-before-rename"
)

// MaxRedirects is the most redirects a download follows.
const MaxRedirects = 3

// sumsName is the asset that lists each build's SHA256.
const sumsName = "SHA256SUMS"

// tempPattern names the temporary files beside the executable: the write probe and the new build
// before its rename.
const tempPattern = ".nyx-update-*.tmp"

// downloadWait is how long the build's download may take.
const downloadWait = 10 * time.Minute

// The reasons a newer release can't be installed that name nothing.
const (
	downloadFailed = "the download failed"
	checksumBad    = "its checksum doesn't match SHA256SUMS"
	installFailed  = "the install failed"
)

var hosts = []string{APIHost, ReleaseHost, AssetsHost, ObjectsHost}

// Hosts are the hosts a self-update may contact, for the third-party client it is given.
func Hosts() []string { return slices.Clone(hosts) }

// Strict reports whether v is exactly vMAJOR.MINOR.PATCH, each part decimal digits: the version
// Go stamps on a build of a clean tagged checkout or of go install ...@vX.Y.Z.
func Strict(v string) bool {
	_, ok := parts(v)
	return ok
}

// parts are the numbers of a strict version.
func parts(v string) ([3]uint64, bool) {
	var out [3]uint64
	rest, ok := strings.CutPrefix(v, "v")
	if !ok {
		return out, false
	}
	fields := strings.Split(rest, ".")
	if len(fields) != len(out) {
		return out, false
	}
	for i, f := range fields {
		n, err := strconv.ParseUint(f, 10, 64) // digits only: no sign, space or underscore
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// Newer reports whether version a is newer than version b, comparing each part as a number.
// It is false unless both are Strict.
func Newer(a, b string) bool {
	pa, okA := parts(a)
	pb, okB := parts(b)
	return okA && okB && slices.Compare(pa[:], pb[:]) > 0
}

// ReleaseURL is the GitHub page of repo's release tagged tag, for updating by hand.
func ReleaseURL(repo, tag string) string {
	return "https://" + ReleaseHost + "/" + repo + "/releases/tag/" + tag
}

// Options are what Run needs.
type Options struct {
	// HTTP is a third-party client for Hosts.
	HTTP egress.ThirdPartyHTTP
	// Repo is the GitHub repository whose releases are installed, as OWNER/NAME.
	Repo string
	// Version is the running nyx's version.
	Version string
	// Executable is the path of the running nyx, as os.Executable gives it. A symlink's target
	// is replaced.
	Executable func() (string, error)
	// GOOS and GOARCH name the build to install; "" means the running platform's.
	GOOS, GOARCH string
	// NoFsync skips syncing the new file and its directory, for tests.
	NoFsync bool
}

// Outcome is what a self-update came to.
type Outcome int

const (
	// Nothing means there is nothing to show: no newer release, or the lookup failed.
	Nothing Outcome = iota
	// Installed means the newer release's build is in place of the executable.
	Installed
	// Failed means a newer release exists but could not be installed.
	Failed
)

// Result is a self-update's outcome.
type Result struct {
	Outcome Outcome
	// Repo is the repository the newer release is in, when there is one.
	Repo string
	// Version is the newer release's tag, when there is one.
	Version string
	// Reason says why it could not be installed, for Failed: one of a fixed set of phrases
	// that never quote an error.
	Reason string
}

// Message is the line the screens show for r, "" for Nothing.
func (r Result) Message() string {
	switch r.Outcome {
	case Installed:
		return "nyx " + r.Version + " is installed: restart nyx to use it"
	case Failed:
		return fmt.Sprintf("nyx %s can't be installed (%s): %s", r.Version, r.Reason, ReleaseURL(r.Repo, r.Version))
	case Nothing:
	}
	return ""
}

// release is the part of the API's latest release that a self-update reads.
type release struct {
	Tag        string  `json:"tag_name"`
	Draft      bool    `json:"draft"`
	Prerelease bool    `json:"prerelease"`
	Assets     []asset `json:"assets"`
}

type asset struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	URL  string `json:"browser_download_url"`
}

// Run looks up the latest release and, when it is newer than o.Version, installs its build for
// the platform in place of the executable. A failed lookup, or a cancelled ctx, gives Nothing.
func Run(ctx context.Context, o Options) Result {
	rel, ok := latest(ctx, o.HTTP, o.Repo)
	if !ok || !Newer(rel.Tag, o.Version) {
		return Result{}
	}
	reason := install(ctx, o, rel)
	if ctx.Err() != nil {
		return Result{} // quitting: there is no screen left to tell
	}
	if reason != "" {
		return Result{Outcome: Failed, Repo: o.Repo, Version: rel.Tag, Reason: reason}
	}
	return Result{Outcome: Installed, Repo: o.Repo, Version: rel.Tag}
}

// latest is repo's latest release, when the lookup answers with one that counts.
func latest(ctx context.Context, hc egress.ThirdPartyHTTP, repo string) (release, bool) {
	res, err := hc.Do(ctx, egress.ThirdPartyRequest{Method: "GET", URL: LatestURL(repo), Accept: "application/vnd.github+json"})
	if err != nil || res.Status != 200 || res.Truncated {
		return release{}, false
	}
	var rel release
	if err := json.Unmarshal(res.Body, &rel); err != nil || rel.Draft || rel.Prerelease || !Strict(rel.Tag) {
		return release{}, false
	}
	return rel, true
}

// install puts rel's build for the platform in place of the executable, returning why it could
// not, or "".
func install(ctx context.Context, o Options, rel release) string {
	goos, goarch := cmp.Or(o.GOOS, runtime.GOOS), cmp.Or(o.GOARCH, runtime.GOARCH)
	name := "nyx-" + goos + "-" + goarch
	build, ok := find(rel.Assets, name)
	if !ok {
		return "no build for " + goos + "/" + goarch
	}
	path, err := executable(o.Executable)
	if err != nil {
		return installFailed
	}
	dir := filepath.Dir(path)
	if !writable(dir) {
		return "no write access to " + sanitize.Line(dir)
	}
	sums, ok := find(rel.Assets, sumsName)
	noLine := sumsName + " has no line for " + name
	if !ok {
		return noLine
	}
	if !fromRelease(o.Repo, build) || !fromRelease(o.Repo, sums) {
		return downloadFailed
	}
	list, ok := download(ctx, o.HTTP, egress.ThirdPartyRequest{Method: "GET", URL: sums.URL})
	if !ok {
		return downloadFailed
	}
	want, ok := sumFor(list, name)
	if !ok {
		return noLine
	}
	if holds(path, build.Size, want) {
		return "" // another nyx has installed it already
	}
	if build.Size <= 0 {
		return downloadFailed // a size of 0 would read up to egress's default cap and never match
	}
	dctx, cancel := context.WithTimeout(ctx, downloadWait) // the whole download, every redirect included
	data, ok := download(dctx, o.HTTP, egress.ThirdPartyRequest{Method: "GET", URL: build.URL,
		MaxBody: build.Size, Timeout: downloadWait})
	cancel()
	if !ok || int64(len(data)) != build.Size {
		return downloadFailed
	}
	if sha256.Sum256(data) != want {
		return checksumBad
	}
	if ctx.Err() != nil {
		return installFailed
	}
	err = atomicfile.Write(path, data, atomicfile.Options{Perm: 0o755, KeepPerm: true, Pattern: tempPattern,
		NoFsync: o.NoFsync, FaultMidWrite: FaultMidWrite, FaultBeforeRename: FaultBeforeRename})
	if err != nil {
		return installFailed
	}
	return ""
}

// find is the asset named name.
func find(assets []asset, name string) (asset, bool) {
	i := slices.IndexFunc(assets, func(a asset) bool { return a.Name == name })
	if i < 0 {
		return asset{}, false
	}
	return assets[i], true
}

// fromRelease reports whether a is downloaded from one of repo's vX.Y.Z releases. The lookup's
// answer names the URL, and a broker for APIHost can rewrite that answer: SHA256SUMS from another
// repository's release would vouch for that release's build. GitHub spells the repository in the
// URL as its owner does, and matches names in any case, so repo may be in another.
func fromRelease(repo string, a asset) bool {
	prefix := "https://" + ReleaseHost + "/" + repo + "/releases/download/"
	if len(a.URL) < len(prefix) || !strings.EqualFold(a.URL[:len(prefix)], prefix) {
		return false
	}
	tag, ok := strings.CutSuffix(a.URL[len(prefix):], "/"+a.Name)
	return ok && Strict(tag)
}

// executable is the file to replace: the running executable, symlinks resolved.
func executable(exe func() (string, error)) (string, error) {
	if exe == nil {
		return "", errors.New("no executable")
	}
	path, err := exe()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(path)
}

// holds reports whether the file at path is size bytes long with the SHA256 sum. It hashes the
// file only when its size matches, and streams it rather than reading it whole.
func holds(path string, size int64, sum [sha256.Size]byte) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() != size {
		return false
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return [sha256.Size]byte(h.Sum(nil)) == sum
}

// writable reports whether a file can be created in dir, by creating and removing one. It sees a
// read-only file system as an access check would not. It does not see a sticky directory that
// lets nyx create files but not replace an executable another user owns: there the rename fails.
func writable(dir string) bool {
	f, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		return false
	}
	_ = f.Close()
	return os.Remove(f.Name()) == nil
}

// sumFor is the SHA256 that list, a SHA256SUMS file, gives name.
func sumFor(list []byte, name string) ([sha256.Size]byte, bool) {
	var out [sha256.Size]byte
	for line := range strings.Lines(string(list)) {
		hexSum, file, ok := strings.Cut(strings.TrimRight(line, "\r\n"), "  ")
		if !ok || file != name || len(hexSum) != 2*sha256.Size || strings.ToLower(hexSum) != hexSum {
			continue
		}
		if _, err := hex.Decode(out[:], []byte(hexSum)); err == nil {
			return out, true
		}
	}
	return out, false
}

// download sends req, following up to MaxRedirects redirects to Hosts over https, and returns
// the whole body, or false for any answer that does not give it.
func download(ctx context.Context, hc egress.ThirdPartyHTTP, req egress.ThirdPartyRequest) ([]byte, bool) {
	for hop := 0; ; hop++ {
		u, ok := listed(req.URL)
		if !ok {
			return nil, false
		}
		res, err := hc.Do(ctx, req)
		if err != nil {
			return nil, false
		}
		switch res.Status {
		case 200:
			return res.Body, !res.Truncated
		case 301, 302, 303, 307, 308:
		default:
			return nil, false
		}
		loc := res.HeaderValue("Location")
		if hop == MaxRedirects || loc == "" {
			return nil, false
		}
		next, err := u.Parse(loc) // a relative Location resolves against the URL that gave it
		if err != nil {
			return nil, false
		}
		req.URL = next.String()
	}
}

// listed parses raw, reporting whether it is an https URL, without userinfo or a port, on one of
// Hosts. egress's client for Hosts refuses any other host too; this check keeps the allowlist
// with the redirects it guards, whatever ThirdPartyHTTP Run is given.
func listed(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	ok := err == nil && u.Scheme == "https" && u.User == nil && u.Port() == "" && slices.Contains(hosts, dnsname.Normalise(u.Hostname()))
	return u, ok
}

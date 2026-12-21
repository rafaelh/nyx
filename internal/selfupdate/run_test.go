package selfupdate_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/selfupdate"
)

// --- The lookup ---

// A newer release's build replaces the executable. The lookup and the downloads send no key,
// SHA256SUMS is fetched before the build with the default body limit, and the build is fetched
// with its asset size as the body limit and a 10-minute timeout.
func TestRunInstallsANewerRelease(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	res := w.run()
	w.installed("a newer release", res)

	reqs := w.http.requests()
	if len(reqs) == 0 || reqs[0].URL != selfupdate.LatestURL {
		t.Fatalf("requests %v; want the first to be the lookup, %s", w.http.urls(), selfupdate.LatestURL)
	}
	if off := w.http.offList(); len(off) > 0 {
		t.Errorf("requests %v; want none to %v", w.http.urls(), off)
	}
	for _, r := range reqs {
		if r.KeySource != "" {
			t.Errorf("the request for %s asked for the %q key; want no credentials sent", r.URL, r.KeySource)
		}
		if r.Method != http.MethodGet {
			t.Errorf("the request for %s used method %q, want GET", r.URL, r.Method)
		}
	}
	sumsAt := slices.IndexFunc(reqs, func(r sent) bool { return r.URL == signedURL(sums) })
	buildAt := slices.IndexFunc(reqs, func(r sent) bool { return r.URL == signedURL(asset) })
	if sumsAt < 0 || buildAt < 0 {
		t.Fatalf("requests %v; want SHA256SUMS and the build each fetched from their signed URLs", w.http.urls())
	}
	if sumsAt > buildAt {
		t.Errorf("requests %v; want SHA256SUMS fetched before the build", w.http.urls())
	}
	if s := reqs[sumsAt]; s.MaxBody != 0 && s.MaxBody != defaultBody {
		t.Errorf("SHA256SUMS was fetched with MaxBody %d; want the default limit", s.MaxBody)
	}
	b := reqs[buildAt]
	if b.MaxBody != int64(len(newBuild)) {
		t.Errorf("the build was fetched with MaxBody %d; want its asset size, %d", b.MaxBody, len(newBuild))
	}
	if b.Timeout != 10*time.Minute {
		t.Errorf("the build was fetched with Timeout %v; want 10m", b.Timeout)
	}
}

// A newer release installs across a major version, and versions compare as numbers.
func TestRunInstallsAcrossMajorsAndByNumber(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ running, tag string }{
		{"v1.9.9", "v2.0.0"},
		{"v1.9.0", "v1.10.0"},
	} {
		t.Run(tc.tag, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.version, w.rel.Tag = tc.running, tc.tag
			res := w.run()
			want := selfupdate.Result{Outcome: selfupdate.Installed, Version: tc.tag}
			if res != want {
				t.Errorf("%s running, %s published: Run = %+v, want %+v", tc.running, tc.tag, res, want)
			}
			w.holds(tc.tag, newBuild)
		})
	}
}

// nothing fails unless res is Nothing, the lookup was the only request, and the executable is
// unchanged.
func (w *world) nothing(what string, res selfupdate.Result) {
	w.t.Helper()
	if res.Outcome != selfupdate.Nothing || res.Message() != "" {
		w.t.Errorf("%s: Run = %+v (message %q), want Nothing to show", what, res, res.Message())
	}
	if got := w.http.urls(); !slices.Equal(got, []string{selfupdate.LatestURL}) {
		w.t.Errorf("%s: requests %v; want only the lookup, %s", what, got, selfupdate.LatestURL)
	}
	w.holds(what, oldBuild)
	w.noTemp(what)
}

// A release that is not newer, not strictly vX.Y.Z, a draft or a prerelease does nothing and
// downloads nothing.
func TestRunDoesNothingForAReleaseThatDoesNotCount(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*release)
	}{
		{"the same version", func(r *release) { r.Tag = "v1.0.0" }},
		{"an older version", func(r *release) { r.Tag = "v0.9.9" }},
		{"a prerelease tag", func(r *release) { r.Tag = "v1.2.0-rc1" }},
		{"a tag without v", func(r *release) { r.Tag = "1.2.0" }},
		{"a draft", func(r *release) { r.Draft = true }},
		{"a prerelease", func(r *release) { r.Prerelease = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			tc.edit(&w.rel)
			w.nothing(tc.name, w.run())
		})
	}
}

// A failed lookup shows nothing and downloads nothing: an error status even with a release in
// its body, a transport error, or a body that is not JSON.
func TestRunDoesNothingWhenTheLookupFails(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		answer func(release []byte) reply
	}{
		{"a spent rate limit (403)", func(rel []byte) reply {
			return reply{status: http.StatusForbidden, header: map[string][]string{"X-Ratelimit-Remaining": {"0"}}, body: rel}
		}},
		{"a spent rate limit (429)", func(rel []byte) reply {
			return reply{status: http.StatusTooManyRequests, header: map[string][]string{"X-Ratelimit-Remaining": {"0"}}, body: rel}
		}},
		{"a server error (500)", func(rel []byte) reply { return reply{status: http.StatusInternalServerError, body: rel} }},
		{"no release (404)", func([]byte) reply {
			return reply{status: http.StatusNotFound, body: []byte(`{"message":"Not Found","documentation_url":"https://docs.github.com/rest","status":"404"}`)}
		}},
		{"a transport error", func([]byte) reply { return reply{err: errRefused} }},
		{"a body that is not JSON", func(rel []byte) reply { return ok(rel[:len(rel)/2]) }},
		{"an HTML page", func([]byte) reply { return ok([]byte("<!DOCTYPE html><html><body>Unicorn!</body></html>")) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			rel, err := json.Marshal(w.rel)
			if err != nil {
				t.Fatal(err)
			}
			a := tc.answer(rel)
			w.lookup = &a
			w.nothing(tc.name, w.run())
		})
	}
}

// --- Failures leave the executable unchanged ---

// A release with no build for the platform fails with that reason before any download.
func TestRunNoBuildForThePlatform(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.drop(asset)
	res := w.run()
	w.failed("no linux/amd64 build", res, "no build for linux/amd64")
	const msg = "nyx v1.1.0 can't be installed (no build for linux/amd64): https://github.com/rafaelh/nyx/releases/tag/v1.1.0"
	if got := res.Message(); got != msg {
		t.Errorf("message %q, want %q", got, msg)
	}
	if got := w.http.urls(); !slices.Equal(got, []string{selfupdate.LatestURL}) {
		t.Errorf("requests %v; want only the lookup", got)
	}
}

// A release without SHA256SUMS, or whose SHA256SUMS has no line for the build, fails with that
// reason; a SHA256SUMS that can't be downloaded fails the download. None fetches the build.
func TestRunSHA256SUMSProblems(t *testing.T) {
	t.Parallel()
	const noLine = "SHA256SUMS has no line for nyx-linux-amd64"
	for _, tc := range []struct {
		name, reason string
		edit         func(*world)
	}{
		{"no SHA256SUMS", noLine, func(w *world) { w.drop(sums) }},
		{"no line for the build", noLine, func(w *world) {
			w.serve(sums, []byte(sumLine("nyx-darwin-arm64", otherBuild)))
		}},
		{"a line for another name that starts with the build's", noLine, func(w *world) {
			w.serve(sums, []byte(sumLine("nyx-darwin-arm64", otherBuild)+sumLine(asset+".sig", newBuild)))
		}},
		{"SHA256SUMS answers 500", "the download failed", func(w *world) {
			w.http.set(signedURL(sums), reply{status: http.StatusInternalServerError, body: []byte(sumLine(asset, newBuild))})
		}},
		{"SHA256SUMS fails in transport", "the download failed", func(w *world) {
			w.http.set(signedURL(sums), reply{err: errRefused})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			tc.edit(w)
			w.failed(tc.name, w.run(), tc.reason)
			if w.http.asked(downloadURL(asset)) || w.http.asked(signedURL(asset)) {
				t.Errorf("%s: requests %v; want the build never fetched", tc.name, w.http.urls())
			}
		})
	}
}

// A build whose hash isn't the one SHA256SUMS gives fails with the checksum reason.
// mutation target: the checksum comparison.
func TestRunChecksumMismatch(t *testing.T) {
	t.Parallel()
	tampered := bytes.Clone(newBuild)
	tampered[len(tampered)-1] ^= 1
	good := []byte(sumLine(asset, newBuild))
	lastDigit := bytes.Clone(good)
	if lastDigit[63] == '0' {
		lastDigit[63] = '1'
	} else {
		lastDigit[63] = '0'
	}
	for _, tc := range []struct {
		name  string
		build []byte
		sums  []byte
	}{
		{"a build changed in its last byte", tampered, good},
		{"a SHA256SUMS line one hex digit off", newBuild, lastDigit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.serve(asset, tc.build)
			w.serve(sums, tc.sums)
			w.failed(tc.name, w.run(), "its checksum doesn't match SHA256SUMS")
		})
	}
}

// A build download that is cut off, shorter than its asset size, refused or not answered fails
// the download, even when what arrived matches SHA256SUMS.
func TestRunFailedBuildDownload(t *testing.T) {
	t.Parallel()
	short := newBuild[:len(newBuild)-100]
	for _, tc := range []struct {
		name string
		edit func(*world)
	}{
		{"a body longer than its size, so truncated", func(w *world) {
			// The first size bytes are the build SHA256SUMS names: only the truncation is wrong.
			w.serveSized(asset, append(bytes.Clone(newBuild), "trailing"...), int64(len(newBuild)))
		}},
		{"a body shorter than its size", func(w *world) {
			w.serveSized(asset, short, int64(len(newBuild)))
			w.serve(sums, []byte(sumLine("nyx-darwin-arm64", otherBuild)+sumLine(asset, short)))
		}},
		{"a 404", func(w *world) {
			w.http.set(signedURL(asset), reply{status: http.StatusNotFound, body: newBuild})
		}},
		{"a transport error", func(w *world) { w.http.set(signedURL(asset), reply{err: errRefused}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			tc.edit(w)
			w.failed(tc.name, w.run(), "the download failed")
		})
	}
}

// --- Redirects ---

// A download redirected to a host that isn't listed, or not over https, fails, and nyx never
// asks that host, even though it would serve the right bytes.
// mutation target: the redirect host allowlist.
func TestRunRedirectsOnlyToListedHTTPSHosts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, from, to string
		serves         []byte
	}{
		{"the build to an unlisted host", downloadURL(asset), "https://evil.example.net/nyx-linux-amd64", newBuild},
		{"the build's second hop to an unlisted host", signedURL(asset), "https://evil.example.net/nyx-linux-amd64", newBuild},
		{"the build to a look-alike host", downloadURL(asset),
			"https://" + selfupdate.AssetsHost + ".evil.example.net/nyx-linux-amd64", newBuild},
		{"the build to a subdomain of a listed host", downloadURL(asset), "https://evil.github.com/nyx-linux-amd64", newBuild},
		{"the build through userinfo to an unlisted host", downloadURL(asset),
			"https://github.com@evil.example.net/nyx-linux-amd64", newBuild},
		{"the build to a listed host over http", downloadURL(asset),
			"http://" + selfupdate.AssetsHost + "/github-production-release-asset/1000000/nyx-linux-amd64", newBuild},
		{"SHA256SUMS to an unlisted host", downloadURL(sums), "https://evil.example.net/SHA256SUMS",
			[]byte(sumLine(asset, newBuild))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.http.set(tc.from, redirect(http.StatusFound, tc.to))
			w.http.set(tc.to, ok(tc.serves))
			w.failed(tc.name, w.run(), "the download failed")
			if off := w.http.offList(); len(off) > 0 {
				t.Errorf("%s: requests %v; want %v never asked", tc.name, w.http.urls(), off)
			}
		})
	}
}

// A lookup answer that lists the build or SHA256SUMS anywhere but one of nyx's releases, as a
// broker for the API could, fails before either is downloaded, even on a listed host where the
// two would match.
func TestRunDownloadsOnlyFromTheRelease(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, asset, url string }{
		{"the build from another repository", asset, "https://github.com/someone/else/releases/download/v1.1.0/" + asset},
		{"SHA256SUMS from another repository", sums, "https://github.com/someone/else/releases/download/v1.1.0/" + sums},
		{"the build from a path that isn't a release", asset, "https://github.com/" + selfupdate.Repo + "/raw/main/" + asset},
		{"the build straight from the assets host", asset, signedURL(asset)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			i := slices.IndexFunc(w.rel.Assets, func(a releaseAsset) bool { return a.Name == tc.asset })
			w.rel.Assets[i].URL = tc.url
			w.http.set(tc.url, redirect(http.StatusFound, signedURL(tc.asset)))
			w.failed(tc.name, w.run(), "the download failed")
			if w.http.asked("https://" + selfupdate.ReleaseHost + "/") {
				t.Errorf("%s: requests %v; want no download", tc.name, w.http.urls())
			}
		})
	}
}

// hop is a release-assets URL a test chains redirects through.
func hop(i int) string {
	return "https://" + selfupdate.AssetsHost + "/hop/" + string(rune('0'+i)) + "/nyx-linux-amd64?sig=h"
}

// A download follows 3 redirects, and fails at a 4th without asking for it.
func TestRunFollowsAtMostThreeRedirects(t *testing.T) {
	t.Parallel()
	if selfupdate.MaxRedirects != 3 {
		t.Fatalf("MaxRedirects = %d, want 3", selfupdate.MaxRedirects)
	}
	t.Run("3 redirects", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.http.set(downloadURL(asset), redirect(http.StatusFound, hop(1)))
		w.http.set(hop(1), redirect(http.StatusFound, hop(2)))
		w.http.set(hop(2), redirect(http.StatusFound, hop(3)))
		w.http.set(hop(3), ok(newBuild))
		w.installed("3 redirects", w.run())
	})
	t.Run("4 redirects", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.http.set(downloadURL(asset), redirect(http.StatusFound, hop(1)))
		w.http.set(hop(1), redirect(http.StatusFound, hop(2)))
		w.http.set(hop(2), redirect(http.StatusFound, hop(3)))
		w.http.set(hop(3), redirect(http.StatusFound, hop(4)))
		w.http.set(hop(4), ok(newBuild))
		w.failed("4 redirects", w.run(), "the download failed")
		if w.http.asked(hop(4)) {
			t.Errorf("requests %v; want the 4th redirect's target never asked", w.http.urls())
		}
	})
}

// Each redirect status is followed.
func TestRunFollowsEachRedirectStatus(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.http.set(downloadURL(asset), redirect(status, signedURL(asset)))
			w.installed(http.StatusText(status), w.run())
		})
	}
}

// A relative Location resolves against the URL just requested: the build is served only there.
func TestRunResolvesARelativeLocation(t *testing.T) {
	t.Parallel()
	const assets = "https://" + selfupdate.AssetsHost
	for _, tc := range []struct {
		name string
		// chain maps each URL to the Location it answers with; resolved serves the build.
		chain    [][2]string
		resolved string
	}{
		{"a relative path",
			[][2]string{{downloadURL(asset), assets + "/a/b/start?sig=1"}, {assets + "/a/b/start?sig=1", "../final/nyx-linux-amd64?sig=2"}},
			assets + "/a/final/nyx-linux-amd64?sig=2"},
		{"an absolute path",
			[][2]string{{downloadURL(asset), signedURL(asset)}, {signedURL(asset), "/moved/nyx-linux-amd64?sig=3"}},
			assets + "/moved/nyx-linux-amd64?sig=3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			for _, c := range tc.chain {
				w.http.set(c[0], redirect(http.StatusFound, c[1]))
			}
			w.http.set(tc.resolved, ok(newBuild))
			w.installed(tc.name, w.run())
			if !w.http.asked(tc.resolved) {
				t.Errorf("%s: requests %v; want %s asked", tc.name, w.http.urls(), tc.resolved)
			}
		})
	}
}

// --- The executable ---

// symlinked moves the executable into a bin directory and leaves a symlink to it where it was,
// so Options.Executable gives the link and the file replaced is its target.
func (w *world) symlinked() {
	w.t.Helper()
	bin := filepath.Join(w.dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		w.t.Fatal(err)
	}
	target := filepath.Join(bin, "nyx")
	if err := os.Rename(w.file, target); err != nil {
		w.t.Fatal(err)
	}
	if err := os.Symlink(target, w.exe); err != nil {
		w.t.Fatal(err)
	}
	w.file, w.dir = target, bin
}

// An executable whose directory nyx can't write to fails with that directory before any
// download. The directory is the symlink's target's, not the link's.
func TestRunNoWriteAccess(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root can write to any directory")
	}
	w := newWorld(t)
	w.symlinked()
	if err := os.Chmod(w.dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(w.dir, 0o755) })
	w.failed("an unwritable directory", w.run(), "no write access to "+w.dir)
	if got := w.http.urls(); !slices.Equal(got, []string{selfupdate.LatestURL}) {
		t.Errorf("requests %v; want only the lookup, no download", got)
	}
}

// A symlinked executable has its target replaced, and the link stays a link to it.
func TestRunReplacesASymlinksTarget(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.symlinked()
	w.installed("a symlinked executable", w.run())
	if fi, err := os.Lstat(w.exe); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link after the update: %v, %v; want it still a symlink", fi, err)
	}
	if got, err := os.Readlink(w.exe); err != nil || got != w.file {
		t.Errorf("the link points to %q, %v; want %q", got, err, w.file)
	}
}

// The new file keeps the old one's permission bits, and no temporary file is left.
func TestRunKeepsThePermissionBits(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if err := os.Chmod(w.file, 0o750); err != nil {
		t.Fatal(err)
	}
	w.installed("a 0750 executable", w.run())
	fi, err := os.Stat(w.file)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o750 {
		t.Errorf("the new executable's mode is %v, want -rwxr-x---", got)
	}
}

// The update renames a new file into place rather than writing over the old one: the path is
// a new file, and a hard link to the old one keeps the old build.
// mutation target: the atomic replace.
func TestRunReplacesTheFileAtomically(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	before, err := os.Stat(w.file)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(w.dir, "nyx-old")
	if err := os.Link(w.file, link); err != nil {
		t.Fatal(err)
	}
	w.installed("an executable with a hard link", w.run())
	after, err := os.Stat(w.file)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Errorf("the executable is the same file after the update; want a new file renamed into place")
	}
	if got, err := os.ReadFile(link); err != nil || !bytes.Equal(got, oldBuild) {
		t.Errorf("the hard link to the old executable holds %d bytes starting %q, %v; want the old build",
			len(got), head(got), err)
	}
}

// An executable that already holds the release's build downloads SHA256SUMS only and reports
// the update installed.
func TestRunBuildAlreadyInPlace(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if err := os.WriteFile(w.file, newBuild, 0o755); err != nil {
		t.Fatal(err)
	}
	w.installed("the build already in place", w.run())
	if !w.http.asked(signedURL(sums)) {
		t.Errorf("requests %v; want SHA256SUMS fetched", w.http.urls())
	}
	if w.http.asked(downloadURL(asset)) || w.http.asked(signedURL(asset)) {
		t.Errorf("requests %v; want the build never fetched", w.http.urls())
	}
}

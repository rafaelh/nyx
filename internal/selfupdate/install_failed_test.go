package selfupdate_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/selfupdate"
)

// When the running executable can't be found, a newer release can't be installed, and nothing is
// downloaded.
func TestRunNoExecutable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		exe  func(dir string) (string, error) // the executable's path, given its directory
	}{
		{"os.Executable fails", func(string) (string, error) { return "", errors.New("no /proc") }},
		{"the path no longer exists", func(dir string) (string, error) { return filepath.Join(dir, "gone"), nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			o := w.options()
			o.Executable = func() (string, error) { return tc.exe(w.dir) }
			w.failed(tc.name, runWith(t, w, o), "the install failed")
			if got := w.http.urls(); len(got) != 1 || got[0] != selfupdate.LatestURL {
				t.Errorf("requests %v; want only the lookup", got)
			}
		})
	}
}

// A build that downloads and checks out but can't be renamed into place fails the install, and
// leaves no temporary file.
func TestRunInstallFails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	// A directory holding a file can't be replaced by a rename.
	if err := os.Remove(w.file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(w.file, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.file, "keep"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res := w.run()
	want := selfupdate.Result{Outcome: selfupdate.Failed, Version: newTag, Reason: "the install failed"}
	if res != want {
		t.Errorf("Run = %+v, want %+v", res, want)
	}
	if fi, err := os.Stat(filepath.Join(w.file, "keep")); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the directory in the executable's place was changed: %v, %v", fi, err)
	}
	w.noTemp("a failed rename")
}

// runWith publishes w's release, as w.run does, and runs a self-update with o.
func runWith(t *testing.T, w *world, o selfupdate.Options) selfupdate.Result {
	t.Helper()
	data, err := json.Marshal(w.rel)
	if err != nil {
		t.Fatal(err)
	}
	w.http.set(selfupdate.LatestURL, ok(data))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	return selfupdate.Run(ctx, o)
}

// A redirect to a listed host written in capitals is followed: host names are case-insensitive.
func TestRunRedirectToAListedHostInCapitals(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	upper := "https://Release-Assets.GitHubUserContent.com/github-production-release-asset/1000000/" + asset + "?sig=u"
	w.http.set(downloadURL(asset), redirect(http.StatusFound, upper))
	w.http.set(upper, ok(newBuild))
	w.installed("a redirect to a listed host in capitals", w.run())
}

// A build whose release entry gives no size fails the download without fetching it.
func TestRunBuildWithoutASize(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.serveSized(asset, newBuild, 0)
	w.failed("a build without a size", w.run(), "the download failed")
	if w.http.asked(downloadURL(asset)) || w.http.asked(signedURL(asset)) {
		t.Errorf("requests %v; want the build never fetched", w.http.urls())
	}
}

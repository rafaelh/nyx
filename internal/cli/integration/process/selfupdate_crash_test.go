package process_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/rafaelh/nyx/internal/cli"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/selfupdate"
)

// A self-update killed while it writes the new build, or just before it renames it into place,
// leaves the executable the complete old build; one that completes leaves it the complete new
// build. The child installs from one loopback fake that answers for every release host.

// The builds the child replaces and installs. The new one is large enough that half of it is
// written well before all of it.
var (
	suOldBuild = []byte("old nyx v1.0.0\n")
	suNewBuild = bytes.Repeat([]byte("new nyx v1.1.0 build bytes\n"), 1<<15)
)

// suAsset is the release asset of this platform's build.
var suAsset = "nyx-" + runtime.GOOS + "-" + runtime.GOARCH

// selfupdateChildMain runs one self-update of the executable $NYX_TEST_SELFUPDATE_EXE as nyx
// v1.0.0, with every release host pointed at $NYX_TEST_SELFUPDATE_URL. It exits 0 once the
// update is installed, and 3 when it comes to anything else.
func selfupdateChildMain() int {
	exe := os.Getenv("NYX_TEST_SELFUPDATE_EXE")  //nolint:forbidigo // the parent's settings for this child process
	base := os.Getenv("NYX_TEST_SELFUPDATE_URL") //nolint:forbidigo // as above
	opts := cli.DefaultDeps().Egress
	opts.SourceBaseURLs, opts.SourceRates = map[string]string{}, map[string]float64{}
	for _, host := range selfupdate.Hosts() {
		opts.SourceBaseURLs[host], opts.SourceRates[host] = base, 1000
	}
	e := egress.New(opts)
	defer e.Close()
	r := selfupdate.Run(context.Background(), selfupdate.Options{
		HTTP:       e.Clients(false, selfupdate.Hosts()).ThirdParty,
		Version:    "v1.0.0",
		Executable: func() (string, error) { return exe, nil },
		NoFsync:    true,
	})
	if r.Outcome != selfupdate.Installed {
		return 3
	}
	return 0
}

// suRelease serves release v1.1.0 with this platform's build as every release host would: the
// lookup, the download URL's redirect to a signed URL, and the asset there.
func suRelease(t *testing.T) string {
	t.Helper()
	files := map[string][]byte{suAsset: suNewBuild}
	sum := sha256.Sum256(suNewBuild)
	files["SHA256SUMS"] = []byte(hex.EncodeToString(sum[:]) + "  " + suAsset + "\n")
	var assets []map[string]any
	for _, name := range []string{suAsset, "SHA256SUMS"} {
		s := sha256.Sum256(files[name])
		assets = append(assets, map[string]any{"name": name, "size": len(files[name]),
			"browser_download_url": "https://" + selfupdate.ReleaseHost + "/rafaelh/nyx/releases/download/v1.1.0/" + name,
			"digest":               "sha256:" + hex.EncodeToString(s[:])})
	}
	latest, err := json.Marshal(map[string]any{"tag_name": "v1.1.0", "draft": false, "prerelease": false,
		"html_url": "https://github.com/rafaelh/nyx/releases/tag/v1.1.0", "assets": assets})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/rafaelh/nyx/releases/latest" {
			rw.Header().Set("Content-Type", "application/json")
			_, _ = rw.Write(latest)
			return
		}
		if name, ok := strings.CutPrefix(r.URL.Path, "/rafaelh/nyx/releases/download/v1.1.0/"); ok && files[name] != nil {
			rw.Header().Set("Location", "https://"+selfupdate.AssetsHost+"/signed/"+name+"?sig=expiring")
			rw.WriteHeader(http.StatusFound)
			return
		}
		if name, ok := strings.CutPrefix(r.URL.Path, "/signed/"); ok && files[name] != nil {
			rw.Header().Set("Content-Length", strconv.Itoa(len(files[name])))
			_, _ = rw.Write(files[name])
			return
		}
		http.NotFound(rw, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// suExecutable is a temporary "executable" holding suOldBuild in a directory of its own.
func suExecutable(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nyx")
	if err := os.WriteFile(path, suOldBuild, 0o755); err != nil { //nolint:gosec // an executable, as nyx's own is
		t.Fatal(err)
	}
	return path
}

// suStart launches a self-update of exe from the fake at base, with fault, when not "", as its
// fault point.
func suStart(t *testing.T, exe, base, fault, faultFile string) *threatProc {
	t.Helper()
	ch := &threatProc{child: &child{t: t, stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}}
	ch.cmd = exec.Command(os.Args[0], "-test.run=NoSuchTestEver")
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "NYX_") }) //nolint:forbidigo // the child process's own environment
	env = append(env, "NYX_TEST_SELFUPDATE_CHILD=1", "NYX_TEST_SELFUPDATE_EXE="+exe, "NYX_TEST_SELFUPDATE_URL="+base)
	if fault != "" {
		env = append(env, "NYX_FAULT="+fault, "NYX_FAULT_FILE="+faultFile)
	}
	ch.cmd.Env = env
	ch.cmd.Stdout, ch.cmd.Stderr = ch.stdout, ch.stderr
	if err := ch.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = ch.cmd.Wait(); close(exited) }()
	ch.exited = exited
	t.Cleanup(func() { _ = ch.cmd.Process.Kill(); <-exited })
	return ch
}

// suHolds fails the test unless exe holds want, byte for byte.
func suHolds(t *testing.T, exe string, want []byte, what string) {
	t.Helper()
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the executable is not %s: it holds %d bytes, want %d", what, len(got), len(want))
	}
}

// A kill -9 at either fault point of the install leaves the complete old build in place, with the
// new one only in a temporary file beside it; the next update, run to the end, installs the
// complete new build.
func testSelfUpdateCrashPoints(t *testing.T) {
	for _, point := range []string{selfupdate.FaultMidWrite, selfupdate.FaultBeforeRename} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			base, exe := suRelease(t), suExecutable(t)
			ff := filepath.Join(t.TempDir(), "fault")
			ch := suStart(t, exe, base, point, ff)
			waitFaultOrExit(t, ch, ff)
			_ = ch.cmd.Process.Signal(syscall.SIGKILL)
			waitExit(t, ch)
			suHolds(t, exe, suOldBuild, "the complete old build after the kill")
			if left, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), ".nyx-update-*.tmp")); len(left) == 0 {
				t.Error("no temporary file was left: the fault point is not between the new build's write and its rename")
			}
			next := suStart(t, exe, base, "", "")
			if code := waitExit(t, next); code != 0 {
				t.Fatalf("the next update exited %d\nstderr %s", code, next.stderr)
			}
			suHolds(t, exe, suNewBuild, "the complete new build after an update that completed")
		})
	}
}

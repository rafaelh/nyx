package setup_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/cli/clitest/threatfixture"
	"github.com/rafaelh/nyx/internal/egress/egresstest/threatfeed"
	"github.com/rafaelh/nyx/internal/threatdata"
	"github.com/rafaelh/nyx/internal/threatdata/spamhaus"
	tdt "github.com/rafaelh/nyx/internal/threatdata/threatdatatest"
)

// tdCreditLine is the line the update's output ends with, for the credit the fixtures carry.
const tdCreditLine = "Spamhaus DROP data " + tdt.Copyright + "; terms: " + tdt.Terms

// tdSourceOf is the source of each list.
var tdSourceOf = map[string]string{
	spamhaus.ListV4: threatdata.Spamhaus, spamhaus.ListV6: threatdata.Spamhaus, spamhaus.ListASN: threatdata.Spamhaus,
	threatdata.ListNetworks: threatdata.Ipapi, threatdata.ListASNs: threatdata.Ipapi,
}

// tdClosedURL is the base URL of a loopback port nothing listens on: a request to it gets no
// response.
func tdClosedURL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return "http://" + addr
}

// threatWorld is a harness whose update reaches a fake for each source's host, with the built-in
// copies dated d0.
type threatWorld struct {
	t          *testing.T
	h          *clitest.Harness
	sh, ip     *threatfeed.Server
	d0, d1, d2 time.Time // the built-in copy's date, a downloaded copy's, and a download's
}

func newThreatWorld(t *testing.T) *threatWorld {
	t.Helper()
	return newThreatWorldOn(t, clitest.New(t))
}

// newThreatWorldOn returns newer shifted lists, each adding/removing five entries, on an
// existing harness.
func newThreatWorldOn(t *testing.T, h *clitest.Harness) *threatWorld {
	t.Helper()
	w := &threatWorld{t: t, h: h, sh: threatfeed.NewServer(t), ip: threatfeed.NewServer(t)}
	w.d0 = h.Now.AddDate(0, 0, -20)
	w.d1 = w.d0.AddDate(0, 0, 1)
	w.d2 = w.d0.AddDate(0, 0, 2)
	b, err := threatfixture.BuiltIn(w.d0)
	if err != nil {
		t.Fatal(err)
	}
	h.ThreatBuiltIn = b
	tdRoute(h, w.sh.URL, w.ip.URL)
	w.sh.ServeSpamhaus(threatfeed.SpamhausAt(w.d2, 5))
	w.ip.ServeIpapi(w.d2, 5)
	return w
}

// tdRoute points h's requests to the two hosts at the given base URLs, with no wait between
// requests.
func tdRoute(h *clitest.Harness, spamhausURL, ipapiURL string) {
	h.Egress.SourceBaseURLs = map[string]string{threatdata.SpamhausHost: spamhausURL, threatdata.IpapiHost: ipapiURL}
	h.Egress.SourceRates = map[string]float64{threatdata.SpamhausHost: 1000, threatdata.IpapiHost: 1000}
}

// current makes both fakes answer the built-in copy itself, so that every list is already current.
func (w *threatWorld) current() {
	w.sh.ServeSpamhaus(threatfeed.SpamhausAt(w.d0, 0))
	w.ip.ServeIpapi(w.d0, 0)
}

// dir is the threat-data directory of h's environment, under XDG_CONFIG_HOME.
func (w *threatWorld) dir() string {
	return filepath.Join(w.h.Env["XDG_CONFIG_HOME"], "nyx", "threat-data")
}

func (w *threatWorld) path(name string) string { return filepath.Join(w.dir(), name) }

// fake is the fake of a source.
func (w *threatWorld) fake(source string) *threatfeed.Server {
	if source == threatdata.Spamhaus {
		return w.sh
	}
	return w.ip
}

// writeState writes a source's state file; a nil time is null.
func (w *threatWorld) writeState(source string, lastResponse, lastChecked *time.Time) {
	w.t.Helper()
	b, err := json.Marshal(threatfixture.State{LastResponse: lastResponse, LastChecked: lastChecked})
	if err != nil {
		w.t.Fatal(err)
	}
	threatfixture.Write(w.t, w.dir(), threatfixture.StateFile(source), b)
}

// skipped makes a source's last response ten minutes before the clock, so an update skips it.
func (w *threatWorld) skipped(source string) {
	at := w.h.Now.Add(-10 * time.Minute)
	w.writeState(source, &at, &at)
}

// fail makes a source's first list answer status.
func (w *threatWorld) fail(source string, status int) {
	w.fake(source).Set(threatfixture.FirstPath(source), threatfeed.Reply{Status: status})
}

// unreachable makes a source's requests get no response.
func (w *threatWorld) unreachable(source string) {
	urls := maps.Clone(w.h.Egress.SourceBaseURLs)
	host := threatdata.SpamhausHost
	if source == threatdata.Ipapi {
		host = threatdata.IpapiHost
	}
	urls[host] = tdClosedURL(w.t)
	w.h.Egress.SourceBaseURLs = urls
}

// placeDownloaded writes a downloaded copy of both sources dated d1, from entry 2, and returns
// their bytes, Spamhaus's first.
func (w *threatWorld) placeDownloaded() (sh, ip []byte) {
	w.t.Helper()
	sh, ip = threatfixture.Bundle(threatfeed.SpamhausAt(w.d1, 2)), threatfixture.IpapiFile(threatfixture.IpapiAt(w.d1, 2))
	threatfixture.Write(w.t, w.dir(), threatfixture.SpamhausData, sh)
	threatfixture.Write(w.t, w.dir(), threatfixture.IpapiData, ip)
	return sh, ip
}

// tdSnap is a file's bytes and mode, to show it was left alone.
type tdSnap struct {
	b    []byte
	mode fs.FileMode
}

func tdSnapshot(t *testing.T, path string) tdSnap {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return tdSnap{b, fi.Mode()}
}

func tdUnchanged(t *testing.T, path string, before tdSnap) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Errorf("%s afterwards: %v", filepath.Base(path), err)
		return
	}
	if !bytes.Equal(b, before.b) {
		t.Errorf("%s changed:\n%.300s\nwas:\n%.300s", filepath.Base(path), b, before.b)
	}
	if fi, err := os.Stat(path); err == nil && fi.Mode() != before.mode {
		t.Errorf("%s's mode changed to %v from %v", filepath.Base(path), fi.Mode(), before.mode)
	}
}

// tdExists reports whether path exists.
func tdExists(path string) bool { _, err := os.Stat(path); return err == nil }

// update runs nyx setup --update-threat-data with args, failing the test if it does not end.
func (w *threatWorld) update(args ...string) int {
	w.t.Helper()
	return w.h.ExecRootTimeout(append([]string{"setup", "--update-threat-data"}, args...)...)
}

// requests is every request both fakes saw, each as "<host> GET <path>".
func (w *threatWorld) requests() []string {
	var out []string
	for _, r := range w.sh.Requests() {
		out = append(out, threatdata.SpamhausHost+" "+r)
	}
	for _, r := range w.ip.Requests() {
		out = append(out, threatdata.IpapiHost+" "+r)
	}
	return out
}

// threatEnvelope is the update's --json envelope.
type threatEnvelope struct {
	Data struct {
		Sources []threatSourceOut `json:"sources"`
		Lists   []threatListOut   `json:"lists"`
	} `json:"data"`
	Meta struct {
		Errors   []threatErrorOut `json:"errors"`
		Warnings []string         `json:"warnings"`
		Hint     *string          `json:"hint"`
	} `json:"meta"`
}

type threatSourceOut struct {
	Source        string          `json:"source"`
	Outcome       string          `json:"outcome"`
	LastContacted *string         `json:"last_contacted"`
	NextUpdate    *string         `json:"next_update"`
	Copyright     *string         `json:"copyright"`
	Terms         *string         `json:"terms"`
	Error         *threatErrorOut `json:"error"`
}

type threatListOut struct {
	List       string `json:"list"`
	Source     string `json:"source"`
	OldUpdated string `json:"old_updated"`
	NewUpdated string `json:"new_updated"`
	OldEntries int    `json:"old_entries"`
	Entries    int    `json:"entries"`
	Added      int    `json:"added"`
	Removed    int    `json:"removed"`
}

type threatErrorOut struct {
	Error     string  `json:"error"`
	Code      string  `json:"code"`
	Hint      *string `json:"hint"`
	Input     any     `json:"input"`
	Transient bool    `json:"transient"`
}

// threatEnvelope parses stdout as the update's envelope: one JSON object on one line.
func readThreatEnvelope(h *clitest.Harness) threatEnvelope {
	h.T.Helper()
	out := h.Stdout.String()
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		h.T.Fatalf("stdout is not one line of JSON:\n%s\nstderr %s", out, h.Stderr.String())
	}
	var env threatEnvelope
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		h.T.Fatalf("stdout is not the envelope: %v\n%s", err, out)
	}
	return env
}

// source is the envelope's object for a source, failing the test when there is none.
func (e threatEnvelope) source(t *testing.T, name string) threatSourceOut {
	t.Helper()
	for _, s := range e.Data.Sources {
		if s.Source == name {
			return s
		}
	}
	t.Fatalf("the envelope has no source %q: %+v", name, e.Data.Sources)
	return threatSourceOut{}
}

// list is the envelope's object for a list, failing the test when there is none.
func (e threatEnvelope) list(t *testing.T, name string) threatListOut {
	t.Helper()
	for _, l := range e.Data.Lists {
		if l.List == name {
			return l
		}
	}
	t.Fatalf("the envelope has no list %q: %+v", name, e.Data.Lists)
	return threatListOut{}
}

// outcomes is each source's outcome, as "spamhaus=updated ipapi.is=current".
func (e threatEnvelope) outcomes() string {
	parts := []string{}
	for _, s := range e.Data.Sources {
		parts = append(parts, s.Source+"="+s.Outcome)
	}
	return strings.Join(parts, " ")
}

// tdStr is *s, or "<null>".
func tdStr(s *string) string {
	if s == nil {
		return "<null>"
	}
	return *s
}

// threatLines are the lines of the update's human output on stdout that are not blank.
func threatLines(h *clitest.Harness) []string {
	var out []string
	for l := range strings.SplitSeq(h.Stdout.String(), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// threatLine is the output line of a list: the one whose first two words are its source and name.
func threatLine(h *clitest.Harness, list string) string {
	h.T.Helper()
	for _, l := range threatLines(h) {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == tdSourceOf[list] && f[1] == list {
			return l
		}
	}
	h.T.Errorf("no line for %s %s in the output:\n%s", tdSourceOf[list], list, h.Stdout.String())
	return ""
}

// threatFailure verifies full/partial update errors and human per-source detail lines.
func threatFailure(h *clitest.Harness, jsonMode bool) clitest.Failure {
	h.T.Helper()
	if jsonMode {
		return h.TheError(true)
	}
	var lines []string
	for l := range strings.SplitSeq(strings.TrimRight(h.Stderr.String(), "\n"), "\n") {
		if !clitest.LogLayout.MatchString(l) {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		h.T.Fatalf("stderr holds no error")
	}
	m := clitest.HumanErrorLine.FindStringSubmatch(lines[0])
	if m == nil {
		h.T.Fatalf("stderr's first line %q is not \"error: <message> (<CODE>)\":\n%s", lines[0], h.Stderr.String())
	}
	f := clitest.Failure{Message: m[1], Code: m[2]}
	for _, l := range lines[1:] {
		switch {
		case strings.HasPrefix(l, "hint: ") && f.Hint == "" && f.Targets == nil:
			f.Hint = strings.TrimPrefix(l, "hint: ")
		case l == "retry: may succeed after a wait" && f.Targets == nil:
			f.Transient = true
		case clitest.HumanErrorLine.MatchString(l):
			f.Targets = append(f.Targets, strings.TrimPrefix(l, "error: "))
		default:
			h.T.Errorf("stderr holds a line that is not part of the error: %q", l)
		}
	}
	return f
}

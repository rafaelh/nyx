package lookup_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/lookup/cve"
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/testkit"
	"github.com/rafaelh/nyx/internal/testkit/fixture"
)

// reply is one scripted answer of the fake NVD.
type reply struct {
	status int
	header map[string]string
	body   string
}

// nvdFake serves fixtures/scripts and tracks IDs, keys and concurrent requests.
type nvdFake struct {
	t   *testing.T
	srv *httptest.Server

	mu          sync.Mutex
	entries     map[string]string        // CVE ID -> the NVD's entry JSON
	scripts     map[string][]reply       // CVE ID -> one reply per attempt
	delays      map[string]time.Duration // CVE ID -> how long to wait before answering
	hold        bool                     // never answer; arrived is told of each request
	held        map[string]bool          // the IDs never answered, as hold does for all
	arrived     chan string
	seen, keys  []string
	attempts    map[string]int
	inFlight    int
	maxInFlight int
}

// newNVD starts a fake NVD and points the harness's NVD host at it.
func newNVD(t *testing.T, h *clitest.Harness) *nvdFake {
	t.Helper()
	f := &nvdFake{t: t, entries: map[string]string{}, scripts: map[string][]reply{}, delays: map[string]time.Duration{},
		attempts: map[string]int{}, arrived: make(chan string, 100)}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	h.Egress.SourceBaseURLs = map[string]string{cve.Host: f.srv.URL}
	return f
}

// fixture serves the cve tool's fixture for its own ID, and returns that ID.
func (f *nvdFake) fixture(name string) string {
	f.t.Helper()
	b, e := loadFixture(f.t, name)
	f.mu.Lock()
	f.entries[e.ID] = string(b)
	f.mu.Unlock()
	return e.ID
}

// entry serves a minimal entry for id.
func (f *nvdFake) entry(id string) {
	f.mu.Lock()
	f.entries[id] = fmt.Sprintf(`{"id":%q,"vulnStatus":"Analyzed","published":"2024-01-01T00:00:00.000","lastModified":"2024-01-02T00:00:00.000",`+
		`"descriptions":[{"lang":"en","value":"About %s."}],"references":[]}`, id, id)
	f.mu.Unlock()
}

func (f *nvdFake) script(id string, replies ...reply) {
	f.mu.Lock()
	f.scripts[id] = replies
	f.mu.Unlock()
}

func (f *nvdFake) serve(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("cveId")
	f.mu.Lock()
	f.seen = append(f.seen, id)
	f.keys = append(f.keys, r.Header.Get("apiKey"))
	attempt := f.attempts[id]
	f.attempts[id]++
	f.inFlight++
	f.maxInFlight = max(f.maxInFlight, f.inFlight)
	delay, hold, script, entry := f.delays[id], f.hold || f.held[id], f.scripts[id], f.entries[id]
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.inFlight--
		f.mu.Unlock()
	}()
	if r.URL.Path != "/rest/json/cves/2.0" || r.Header.Get("Accept") != "application/json" {
		f.t.Errorf("request %s with Accept %q", r.URL, r.Header.Get("Accept"))
	}
	if hold {
		f.arrived <- id
		<-r.Context().Done()
		return
	}
	select {
	case <-time.After(delay):
	case <-r.Context().Done():
		return
	}
	if len(script) > 0 {
		rp := script[min(attempt, len(script)-1)]
		for k, v := range rp.header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(rp.status)
		_, _ = io.WriteString(w, rp.body)
		return
	}
	if entry == "" {
		_, _ = io.WriteString(w, `{"resultsPerPage":0,"startIndex":0,"totalResults":0,"format":"NVD_CVE","version":"2.0","vulnerabilities":[]}`)
		return
	}
	_, _ = io.WriteString(w, `{"resultsPerPage":1,"startIndex":0,"totalResults":1,"format":"NVD_CVE","version":"2.0","vulnerabilities":[{"cve":`+entry+`}]}`)
}

// inFlightNow is how many requests the fake is answering.
func (f *nvdFake) inFlightNow() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inFlight
}

func (f *nvdFake) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.seen)
}

func (f *nvdFake) apiKeys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.keys)
}

// loadFixture returns fixture source data and its decoded CVE entry.
func loadFixture(t *testing.T, name string) ([]byte, cve.Entry) {
	t.Helper()
	b, err := os.ReadFile(fixture.RepoPath(t, "internal/lookup/cve/testdata/"+name))
	if err != nil {
		t.Fatal(err)
	}
	var e cve.Entry
	if err := json.Unmarshal(b, &e); err != nil {
		t.Fatal(err)
	}
	return b, e
}

// unitJSON encodes fixtures using the record unit tests' expected representation.
func unitJSON(t *testing.T, fixture string) string {
	t.Helper()
	_, e := loadFixture(t, fixture)
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(cve.FromNVD(&e)); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(out.String(), "\n")
}

// defaultFieldNames are the keys of a record when --fields is not given: every field but the two lists.
func defaultFieldNames() []string {
	return slices.DeleteFunc(cve.FieldNames(), func(n string) bool { return n == "affected_products" || n == "references" })
}

// withCounts adds ordered count fields before empty list fields in expected JSON.
func withCounts(record string) string {
	return strings.NewReplacer(`"affected_products":[]`, `"affected_products_count":{"total":0},"affected_products":[]`,
		`"references":[]`, `"references_count":{"total":0},"references":[]`).Replace(record)
}

// withoutLists replaces omitted list contents with their counts in expected JSON.
func withoutLists(record string) string {
	return strings.NewReplacer(`"affected_products":[]`, `"affected_products_count":{"total":0}`,
		`"references":[]`, `"references_count":{"total":0}`).Replace(record)
}

// unitText renders fixture records with plain CVE formatting; empty fields here selects
// defaults.
func unitText(t *testing.T, spec string, fixtures ...string) string {
	t.Helper()
	var recs []cve.Record
	for _, name := range fixtures {
		_, e := loadFixture(t, name)
		recs = append(recs, cve.FromNVD(&e))
	}
	f := cve.DefaultFields()
	if spec != "" {
		var unknown []string
		if f, unknown = cve.Select(spec); unknown != nil {
			t.Fatal(unknown)
		}
	}
	projected := make([]cve.Projected, len(recs))
	for i, r := range recs {
		projected[i] = cve.View{Fields: f}.Project(r)
	}
	var out bytes.Buffer
	if err := cve.Render(&out, projected, layout.Stream{}, nil, time.UTC); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// metaError is one meta.errors entry of nyx cve or nyx ip: the five keys of the error format.
type metaError struct {
	Error     string  `json:"error"`
	Code      string  `json:"code"`
	Hint      *string `json:"hint"`
	Input     any     `json:"input"`
	Transient bool    `json:"transient"`
}

// lookupMeta is the meta of the --json envelope of nyx cve or nyx ip.
type lookupMeta struct {
	Count    int         `json:"count"`
	Errors   []metaError `json:"errors"`
	Warnings []string    `json:"warnings"`
	Hint     *string     `json:"hint"`
	Relay    *string     `json:"relay"`
}

// lookupEnvelope is the --json result of nyx cve or nyx ip, which share writeEnvelope.
type lookupEnvelope struct {
	Data []json.RawMessage `json:"data"`
	Meta lookupMeta        `json:"meta"`
}

// lookupEnvelope parses stdout as the one-line envelope of nyx cve or nyx ip, with exactly
// its keys, in order, data, meta.errors and meta.warnings never null, and meta.count the
// number of records. It returns the line too.
func readLookupEnvelope(h *clitest.Harness) (lookupEnvelope, string) {
	h.T.Helper()
	out := h.Stdout.String()
	if !strings.HasSuffix(out, "\n") || strings.Count(out, "\n") != 1 {
		h.T.Fatalf("stdout is not one line: %q", out)
	}
	line := strings.TrimSuffix(out, "\n")
	var env lookupEnvelope
	dec := json.NewDecoder(strings.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		h.T.Fatalf("stdout is not the envelope: %v\n%s", err, line)
	}
	var top struct {
		Meta json.RawMessage `json:"meta"`
	}
	_ = json.Unmarshal([]byte(line), &top) // it decoded above
	if got := clitest.KeysOf(h.T, json.RawMessage(line)); !slices.Equal(got, []string{"data", "meta"}) {
		h.T.Fatalf("envelope keys = %v", got)
	}
	if got := clitest.KeysOf(h.T, top.Meta); !slices.Equal(got, []string{"count", "errors", "warnings", "hint", "relay"}) {
		h.T.Fatalf("meta keys = %v", got)
	}
	if env.Data == nil || env.Meta.Errors == nil || env.Meta.Warnings == nil || env.Meta.Count != len(env.Data) {
		h.T.Errorf("data, meta.errors or meta.warnings is null, or count is not the number of records: %s", line)
	}
	return env, line
}

// cveEnvelope parses stdout as the one compact envelope of nyx cve, with
// exactly its keys, in order, and errors and warnings never null.
func cveEnvelope(h *clitest.Harness) lookupEnvelope {
	h.T.Helper()
	env, line := readLookupEnvelope(h)
	var again bytes.Buffer
	enc := json.NewEncoder(&again)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(env); err != nil || strings.TrimSuffix(again.String(), "\n") != line {
		h.T.Errorf("the envelope is not compact with its keys in order:\n got %s\nwant %s", line, again.String())
	}
	return env
}

// ids are the "id" of each record in data.
func (e lookupEnvelope) ids() []string {
	var out []string
	for _, raw := range e.Data {
		var r struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(raw, &r)
		out = append(out, r.ID)
	}
	return out
}

// cveRun runs nyx cve with args, adding --json in JSON mode.
func cveRun(h *clitest.Harness, jsonMode bool, args ...string) int {
	h.T.Helper()
	full := append([]string{"cve"}, args...)
	if jsonMode {
		full = append(full, "--json")
	}
	return h.Run(full...)
}

// A found ID's record is the record the unit tests pin, and a rejected CVE is
// a record, not a not-found.
func TestCVE_RecordIsTheUnitRecord(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	log4j, rejected := nvd.fixture("primary-over-secondary.json"), nvd.fixture("rejected.json")
	if code := cveRun(h, true, log4j, rejected); code != 0 || h.Stderr.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
	}
	env := cveEnvelope(h)
	if len(env.Data) != 2 || string(env.Data[0]) != withoutLists(unitJSON(t, "primary-over-secondary.json")) || string(env.Data[1]) != withoutLists(unitJSON(t, "rejected.json")) {
		t.Errorf("data %s", env.Data)
	}
	// Every field is the unit record, with a count in front of each list.
	if code := cveRun(h, true, log4j, rejected, "--fields", "all"); code != 0 {
		t.Fatalf("--fields all: exit %d", code)
	}
	if env := cveEnvelope(h); len(env.Data) != 2 || string(env.Data[0]) != withCounts(unitJSON(t, "primary-over-secondary.json")) || string(env.Data[1]) != withCounts(unitJSON(t, "rejected.json")) {
		t.Errorf("--fields all: data %s", env.Data)
	}
	if !strings.Contains(string(env.Data[1]), `"status":"Rejected"`) || len(env.Meta.Errors) != 0 {
		t.Errorf("the rejected CVE: %s, errors %v", env.Data[1], env.Meta.Errors)
	}
	// Without --json the records are the cve tool's layout.
	if code := cveRun(h, false, log4j, rejected); code != 0 || h.Stderr.Len() != 0 {
		t.Fatalf("human: exit %d, stderr %q", code, h.Stderr.String())
	}
	if want := unitText(t, "", "primary-over-secondary.json", "rejected.json"); h.Stdout.String() != want {
		t.Errorf("human\n got %q\nwant %q", h.Stdout.String(), want)
	}
}

// Records come back in argument order whatever order the NVD answers in, and
// no more than four requests are ever in flight.
func TestCVE_ArgumentOrderAndConcurrency(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	h.SetKey("nvd", "k") // 50 per window, so the window never binds
	nvd := newNVD(t, h)
	var args []string
	for i := range 10 {
		id := fmt.Sprintf("CVE-2024-%d", 1000+i)
		nvd.entry(id)
		nvd.delays[id] = 30 * time.Millisecond
		args = append(args, id)
	}
	nvd.delays[args[0]] = 300 * time.Millisecond // the first is answered last
	if code := cveRun(h, true, args...); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if got := cveEnvelope(h).ids(); !slices.Equal(got, args) {
		t.Errorf("data in order %v, want %v", got, args)
	}
	if nvd.maxInFlight > 4 || nvd.maxInFlight < 2 {
		t.Errorf("%d requests in flight at most, want 2 to 4", nvd.maxInFlight)
	}
}

// Case and surrounding whitespace are normalised, and an ID given twice is
// looked up and returned once.
func TestCVE_NormalisedAndDeduped(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	id := nvd.fixture("primary-over-secondary.json")
	if code := cveRun(h, true, "cve-2021-44228", " CVE-2021-44228 ", id); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if got := cveEnvelope(h).ids(); !slices.Equal(got, []string{id}) || !slices.Equal(nvd.requests(), []string{id}) {
		t.Errorf("data %v, requests %v; want the ID once", got, nvd.requests())
	}
}

// A lone - reads the IDs from stdin, one per line, ignoring blank lines.
func TestCVE_Stdin(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	a, b := nvd.fixture("primary-over-secondary.json"), nvd.fixture("rejected.json")
	h.Stdin = strings.NewReader("\n" + a + "\n\n   \ncve-2021-0001\r\n")
	if code := cveRun(h, true, "-"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if got := cveEnvelope(h).ids(); !slices.Equal(got, []string{a, b}) {
		t.Errorf("data %v", got)
	}
}

// A stdin line of exactly 64 KiB is read whatever its line ending; one byte more is too long.
func TestCVE_StdinLineLimit(t *testing.T) {
	t.Parallel()
	const limit = 64 << 10
	for _, c := range []struct {
		name string
		pad  int // spaces after the ID, which NormaliseID trims
		end  string
		ok   bool
	}{
		{"exactly the limit, LF", 0, "\n", true},
		{"exactly the limit, CRLF", 0, "\r\n", true},
		{"exactly the limit, at EOF", 0, "", true},
		{"one byte over, LF", 1, "\n", false},
		{"one byte over, CRLF", 1, "\r\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t)
			nvd := newNVD(t, h)
			id := nvd.fixture("primary-over-secondary.json")
			h.Stdin = strings.NewReader(id + strings.Repeat(" ", limit-len(id)+c.pad) + c.end)
			code := cveRun(h, true, "-")
			if c.ok {
				if code != 0 {
					t.Fatalf("exit %d: %s", code, h.Stderr.String())
				}
				if got := cveEnvelope(h).ids(); !slices.Equal(got, []string{id}) {
					t.Errorf("data %v, want %s", got, id)
				}
				return
			}
			if f := h.Failed(code, 2, true); f.Code != "INVALID_INPUT" || f.Message != "a line on stdin is longer than 64 KiB" {
				t.Errorf("error %+v, want the line to be too long", f)
			}
			if len(nvd.requests()) != 0 {
				t.Errorf("the NVD was asked %v", nvd.requests())
			}
		})
	}
}

// readSpy fails the test when it is read.
type readSpy struct{ t *testing.T }

func (r readSpy) Read([]byte) (int, error) {
	r.t.Error("stdin was read")
	return 0, io.EOF
}

// - alongside other arguments is a usage error, found before stdin is read.
func TestCVE_DashWithOtherArguments(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"-", "CVE-2021-44228"}, {"CVE-2021-44228", "-"}, {"-", "-"}} {
		for _, jsonMode := range clitest.Modes {
			h := clitest.New(t)
			nvd := newNVD(t, h)
			h.Stdin = readSpy{t}
			f := h.Failed(cveRun(h, jsonMode, args...), 2, jsonMode)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "-") {
				t.Errorf("%v: %+v", args, f)
			}
			if len(nvd.requests()) != 0 {
				t.Errorf("%v: the NVD was asked %v", args, nvd.requests())
			}
		}
	}
}

// Missing IDs return a usage error and help hint without printing help itself.
func TestCVE_NoIDs(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		args  []string
		stdin string
	}{{nil, ""}, {[]string{"-"}, ""}, {[]string{"-"}, "\n  \n\n"}} {
		for _, jsonMode := range clitest.Modes {
			h := clitest.New(t)
			nvd := newNVD(t, h)
			h.Stdin = strings.NewReader(c.stdin)
			f := h.Failed(cveRun(h, jsonMode, c.args...), 2, jsonMode)
			if f.Code != "INVALID_INPUT" || f.Hint != "nyx --help" {
				t.Errorf("%v with stdin %q: %+v", c.args, c.stdin, f)
			}
			if all := h.Stdout.String() + h.Stderr.String(); strings.Contains(all, "Examples:") || strings.Contains(all, "Exit codes:") {
				t.Errorf("%v printed the help:\n%s", c.args, all)
			}
			if len(nvd.requests()) != 0 {
				t.Errorf("the NVD was asked %v", nvd.requests())
			}
		}
	}
}

// Invalid IDs stay local while valid IDs are fetched and returned.
func TestCVE_MalformedAmongValid(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	a, b := nvd.fixture("primary-over-secondary.json"), nvd.fixture("rejected.json")
	f := h.PartialOf(cveRun(h, true, a, " cve-2021-123 ", b), true, []string{" cve-2021-123 "}, true)
	env := cveEnvelope(h)
	if got := env.ids(); !slices.Equal(got, []string{a, b}) {
		t.Errorf("data %v", got)
	}
	want := metaError{Error: "not a CVE ID", Code: "INVALID_INPUT", Input: " cve-2021-123 "}
	if len(env.Meta.Errors) != 1 || env.Meta.Errors[0].Hint == nil || *env.Meta.Errors[0].Hint != "expected CVE-YYYY-NNNN, e.g. CVE-2021-44228" {
		t.Fatalf("meta.errors %+v", env.Meta.Errors)
	}
	got := env.Meta.Errors[0]
	got.Hint = nil
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("entry %+v, want %+v", got, want)
	}
	if slices.ContainsFunc(nvd.requests(), func(s string) bool { return strings.Contains(s, "123") && len(s) < 14 }) || len(nvd.requests()) != 2 {
		t.Errorf("the NVD saw %v", nvd.requests())
	}
	if f.Message != "2 of 3 IDs returned, 1 failed" || f.Transient {
		t.Errorf("error %+v", f)
	}
}

// Open stdin cannot block past the lookup deadline.
func TestCVE_StdinNeverClosed(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		t.Run(fmt.Sprint("json=", jsonMode), func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t)
			newNVD(t, h)
			r, w := io.Pipe()
			t.Cleanup(func() { w.Close() })
			h.Stdin = r
			start := time.Now()
			f := h.Failed(cveRun(h, jsonMode, "-", "--timeout", "300ms"), 1, jsonMode)
			if f.Code != "TIMEOUT" || !strings.Contains(f.Message, "stdin") || f.Hint != "close stdin, or pass the IDs as arguments" {
				t.Errorf("%+v", f)
			}
			if el := time.Since(start); el > 2*time.Second {
				t.Errorf("the call took %v", el)
			}
		})
	}
}

// Every problem the flags show is reported in one error: an unknown field and
// no IDs at all.
func TestCVE_ProblemsTogether(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	newNVD(t, h)
	f := h.Failed(cveRun(h, true, "--fields", "bogus"), 2, true)
	if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, `"bogus"`) || !strings.Contains(f.Message, "no CVE IDs") ||
		!strings.Contains(f.Hint, "valid fields: id, status") || !strings.Contains(f.Hint, "nyx --help") {
		t.Errorf("%+v", f)
	}
	if got := f.InputOf("fields"); !slices.Equal(got, []string{"bogus"}) {
		t.Errorf("input %v", f.Input)
	}
}

// Collect invalid list filters with all other problems before reading stdin or contacting NVD.
func TestCVE_LimitAndMatchProblemsTogether(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		h := clitest.New(t)
		nvd := newNVD(t, h)
		h.Stdin = readSpy{t}
		f := h.Failed(cveRun(h, jsonMode, "-", "--fields", "bogus", "--limit", "0", "--match", "  ", "--timeout", "soon"), 2, jsonMode)
		if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, `"bogus"`) || !strings.Contains(f.Message, "--limit") || !strings.Contains(f.Message, "--match") || !strings.Contains(f.Message, "timeout") {
			t.Errorf("json=%v: %+v", jsonMode, f)
		}
		if jsonMode {
			for name, want := range map[string][]string{"fields": {"bogus"}, "limit": {"0"}, "match": {"  "}, "timeout": {"soon"}} {
				if got := f.InputOf(name); !slices.Equal(got, want) {
					t.Errorf("input %q = %v, want %v", name, got, want)
				}
			}
		}
		if len(nvd.requests()) != 0 {
			t.Errorf("the NVD was asked %v", nvd.requests())
		}
	}
	// The same, with a --limit that repeats and a --match with nothing in it to show.
	h := clitest.New(t)
	nvd := newNVD(t, h)
	h.Stdin = readSpy{t}
	f := h.Failed(cveRun(h, true, "-", "--limit", "1", "--limit", "2", "--match", "a", "--match", "b", "--fields", "cvss_score"), 2, true)
	if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "--limit was given more than once") || !strings.Contains(f.Message, "--match was given more than once") ||
		len(f.InputOf("limit")) != 1 || len(f.InputOf("match")) != 1 || len(nvd.requests()) != 0 {
		t.Errorf("repeated flags: %+v, requests %v", f, nvd.requests())
	}
}

// cveGone is an ID the fake NVD does not hold.
const cveGone = "CVE-2099-0001"

// One run per outcome of the batch table, in both modes.
func TestCVE_Outcomes(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		t.Run(fmt.Sprint("json=", jsonMode), func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t)
			nvd := newNVD(t, h)
			log4j, rejected := nvd.fixture("primary-over-secondary.json"), nvd.fixture("rejected.json")
			// Every ID succeeded: exit 0.
			if code := cveRun(h, jsonMode, log4j, rejected); code != 0 || h.Stderr.Len() != 0 || h.Stdout.Len() == 0 {
				t.Errorf("all found: exit %d, stderr %q", code, h.Stderr.String())
			}
			outcomeSome(t, h, jsonMode, log4j)
			outcomeNoneFound(t, h, jsonMode)
			outcomeMixed(t, h, nvd, jsonMode)
		})
	}
}

// Some succeeded: exit 7, the records and the failures, with one error: line per failure in human mode.
func outcomeSome(t *testing.T, h *clitest.Harness, jsonMode bool, log4j string) {
	t.Helper()
	f := h.PartialOf(cveRun(h, jsonMode, log4j, cveGone), jsonMode, []string{cveGone}, true)
	if f.Message != "1 of 2 IDs returned, 1 failed" || f.Hint != "check the IDs that failed: "+cveGone || f.Transient {
		t.Errorf("some: %+v", f)
	}
	if jsonMode {
		env := cveEnvelope(h)
		if !slices.Equal(env.ids(), []string{log4j}) || len(env.Meta.Errors) != 1 || env.Meta.Errors[0].Code != "NOT_FOUND" ||
			env.Meta.Errors[0].Input != cveGone || env.Meta.Errors[0].Error != "not in the NVD" {
			t.Errorf("some: envelope %+v", env)
		}
		return
	}
	if h.Stdout.String() != unitText(t, "", "primary-over-secondary.json") {
		t.Errorf("some: stdout %q", h.Stdout.String())
	}
	want := "error: 1 of 2 IDs returned, 1 failed (PARTIAL)\nhint: check the IDs that failed: " + cveGone + "\n" +
		"error: " + cveGone + ": not in the NVD (NOT_FOUND)\n"
	if h.Stderr.String() != want {
		t.Errorf("some: stderr\n got %q\nwant %q", h.Stderr.String(), want)
	}
	if !slices.Equal(f.Targets, []string{cveGone + ": not in the NVD (NOT_FOUND)"}) {
		t.Errorf("some: targets %q", f.Targets)
	}
}

// None succeeded, all not found: exit 3, one error listing the IDs.
func outcomeNoneFound(t *testing.T, h *clitest.Harness, jsonMode bool) {
	t.Helper()
	f := h.Failed(cveRun(h, jsonMode, cveGone, "CVE-2099-0002"), 3, jsonMode)
	if f.Code != "NOT_FOUND" || f.Message != "2 IDs: not in the NVD" || f.Hint != "check the ID; the NVD lists only published CVEs" || f.Transient {
		t.Errorf("none found: %+v", f)
	}
	if jsonMode && !slices.Equal(f.InputOf("id"), []string{cveGone, "CVE-2099-0002"}) {
		t.Errorf("none found: input %v", f.Input)
	}
	if f = h.Failed(cveRun(h, jsonMode, cveGone), 3, jsonMode); f.Message != cveGone+": not in the NVD" {
		t.Errorf("one not found: %+v", f)
	}
}

// None succeeded, with different codes: exit 7 and no records.
func outcomeMixed(t *testing.T, h *clitest.Harness, nvd *nvdFake, jsonMode bool) {
	t.Helper()
	nvd.script("CVE-2099-0003", reply{status: 500})
	f := h.PartialOf(cveRun(h, jsonMode, cveGone, "CVE-2099-0003"), jsonMode, []string{cveGone, "CVE-2099-0003"}, false)
	if f.Message != "none of 2 IDs returned" || !f.Transient || f.Hint != "run: nyx cve CVE-2099-0003"+map[bool]string{true: " --json"}[jsonMode] {
		t.Errorf("mixed: %+v", f)
	}
	if jsonMode {
		if env := cveEnvelope(h); len(env.Data) != 0 || len(env.Meta.Errors) != 2 {
			t.Errorf("mixed: envelope %+v", env)
		}
	} else if len(f.Targets) != 2 {
		t.Errorf("mixed: targets %q", f.Targets)
	}
}

// Every ID refused for the rate limit: exit 1, with the command to run after
// the wait.
func TestCVE_AllRateLimited(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		h := clitest.New(t)
		nvd := newNVD(t, h)
		nvd.script("CVE-2021-44228", reply{status: 429, header: map[string]string{"Retry-After": "120"}})
		f := h.Failed(cveRun(h, jsonMode, "cve-2021-44228", "--timeout", "2s"), 1, jsonMode)
		want := "after 120s, run: nyx cve CVE-2021-44228" + map[bool]string{true: " --json"}[jsonMode] + " --timeout 2s"
		if f.Code != "RATE_LIMITED" || !f.Transient || f.Hint != want || f.Message != "cve-2021-44228: "+strings.TrimPrefix(f.Message, "cve-2021-44228: ") {
			t.Errorf("%+v, want the hint %q", f, want)
		}
	}
}

// JSON always includes ordered envelope/error keys and preserves original input arguments.
func TestCVE_Envelope(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	log4j := nvd.fixture("primary-over-secondary.json")
	if code := cveRun(h, true, log4j); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	if out := h.Stdout.String(); !strings.HasPrefix(out, `{"data":[{"id":"CVE-2021-44228",`) ||
		!strings.HasSuffix(out, `}],"meta":{"count":1,"errors":[],"warnings":[],"hint":null,"relay":null}}`+"\n") {
		t.Errorf("stdout %s", out)
	}
	cveEnvelope(h)
	h.PartialOf(cveRun(h, true, log4j, " cve-2099-0001\t"), true, []string{" cve-2099-0001\t"}, true)
	env := cveEnvelope(h)
	if len(env.Meta.Errors) != 1 {
		t.Fatalf("errors %+v", env.Meta.Errors)
	}
	e := env.Meta.Errors[0]
	if e.Input != " cve-2099-0001\t" || e.Code != "NOT_FOUND" || e.Hint == nil || e.Transient {
		t.Errorf("entry %+v", e)
	}
	if !strings.Contains(h.Stdout.String(), `{"error":"not in the NVD","code":"NOT_FOUND","hint":"check the ID; the NVD lists only published CVEs","input":" cve-2099-0001\t","transient":false}`) {
		t.Errorf("the entry is not the five keys in order: %s", h.Stdout.String())
	}
}

// Human mode colours stdout from nyx's palette when it is a terminal.
func TestCVE_HumanColour(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	log4j := nvd.fixture("primary-over-secondary.json")
	h.StdoutTTY = true
	h.SetEnv("COLORTERM", "truecolor")
	h.SetEnv("COLUMNS", "70")
	if code := cveRun(h, false, log4j); code != 0 {
		t.Fatalf("exit %d", code)
	}
	d := palette.TrueColor
	at70 := func(depth palette.Depth) layout.Stream {
		return layout.Stream{Terminal: true, Depth: depth, Width: func() int { return 70 }}
	}
	bar := cve.Bar(at70(d), log4j, "CRITICAL", true)
	if !strings.HasPrefix(clitest.Unmargined(t, h.Stdout.String()), bar+"\n\n"+d.BoldText(palette.Semantic, "info", "Status & Dates")+"\n") {
		t.Errorf("stdout %q does not open with the severity's bar %q", h.Stdout.String(), bar)
	}
	if w := layout.Measure(bar); w != 70 {
		t.Errorf("the bar is %d cells wide, want the COLUMNS of 70", w)
	}
	// With NO_COLOR the layout stays and no escape byte is written: the bar is the ID and [CRITICAL].
	h.SetEnv("NO_COLOR", "1")
	code := cveRun(h, false, log4j)
	first, _, _ := strings.Cut(clitest.Unmargined(t, h.Stdout.String()), "\n")
	if code != 0 || strings.Contains(h.Stdout.String(), "\x1b") ||
		first != cve.Bar(at70(palette.None), log4j, "CRITICAL", true) || !strings.HasSuffix(first, "[CRITICAL]") {
		t.Errorf("NO_COLOR: exit %d, %q", code, h.Stdout.String())
	}
}

// --fields returns the named fields plus id, in both modes; the default is every field but the two lists.
func TestCVE_Fields(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	log4j := nvd.fixture("primary-over-secondary.json")
	for _, spec := range []string{"id,cvss_score", "cvss_score", " cvss_score , "} {
		if code := cveRun(h, true, log4j, "--fields", spec); code != 0 {
			t.Fatalf("--fields %q: exit %d: %s", spec, code, h.Stderr.String())
		}
		if got := h.Stdout.String(); got != `{"data":[{"id":"CVE-2021-44228","cvss_score":10}],"meta":{"count":1,"errors":[],"warnings":[],"hint":null,"relay":null}}`+"\n" {
			t.Errorf("--fields %q: %s", spec, got)
		}
		if code := cveRun(h, false, log4j, "--fields", spec); code != 0 || h.Stdout.String() != "CVE-2021-44228\n\nCVSS Score\nBase Score: 10.0\n" {
			t.Errorf("--fields %q, human: exit %d, %q", spec, code, h.Stdout.String())
		}
	}
	// The default leaves out the two lists, and all has every field.
	defaultNames := defaultFieldNames()
	for args, want := range map[string][]string{"": defaultNames, "all": cve.FieldNames()} {
		argv := []string{log4j}
		if args != "" {
			argv = append(argv, "--fields", args)
		}
		if code := cveRun(h, true, argv...); code != 0 {
			t.Fatalf("exit %d", code)
		}
		if got := clitest.KeysOf(t, cveEnvelope(h).Data[0]); !slices.Equal(got, want) {
			t.Errorf("%q: keys %v, want %v", args, got, want)
		}
	}
	if code := cveRun(h, true, log4j, "--fields", ""); code != 0 || !strings.HasPrefix(h.Stdout.String(), `{"data":[{"id":"CVE-2021-44228"}],`) {
		t.Errorf(`--fields "": exit %d, %s`, code, h.Stdout.String())
	}
	for _, jsonMode := range clitest.Modes {
		f := h.Failed(cveRun(h, jsonMode, log4j, "--fields", "cvss,id"), 2, jsonMode)
		if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, `"cvss"`) || !strings.Contains(f.Hint, strings.Join(cve.FieldNames(), ", ")+", or all") {
			t.Errorf("unknown field: %+v", f)
		}
	}
	if len(nvd.requests()) != 9 {
		t.Errorf("%d requests, want 9: a usage error sends none", len(nvd.requests()))
	}
}

// The key is keys.nvd from the config file, trimmed. No variable sets it: NVD_API_KEY and
// NYX_KEYS_NVD are not read.
func TestCVE_KeySources(t *testing.T) {
	t.Parallel()
	cfgDir := t.TempDir()
	cfg := clitest.WriteFile(t, cfgDir, "nyx.yaml", "keys:\n  nvd: file-key\n")
	for _, c := range []struct {
		name string
		env  map[string]string
		args []string
		dflt string // the default config file's contents, "" for none
		want string
	}{
		{"keys.nvd in --config", nil, []string{"--config", cfg}, "", "file-key"},
		{"keys.nvd in the default file", nil, nil, "keys:\n  nvd: default-key\n", "default-key"},
		{"keys.nvd is trimmed", nil, nil, "keys:\n  nvd: ' padded-key '\n", "padded-key"},
		{"no variable over keys.nvd", map[string]string{"NVD_API_KEY": "env-key", "NYX_KEYS_NVD": "nyx-key"}, []string{"--config", cfg}, "", "file-key"},
		{"no variable without keys.nvd", map[string]string{"NVD_API_KEY": "env-key", "NYX_KEYS_NVD": "nyx-key"}, nil, "", ""},
		{"no key", nil, nil, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t)
			nvd := newNVD(t, h)
			for k, v := range c.env {
				h.SetEnv(k, v)
			}
			if c.dflt != "" {
				clitest.WriteFile(t, filepath.Dir(h.ConfigPath()), "config.yaml", c.dflt)
			}
			id := nvd.fixture("rejected.json")
			if code := cveRun(h, true, append([]string{id}, c.args...)...); code != 0 {
				t.Fatalf("exit %d: %s", code, h.Stderr.String())
			}
			if keys := nvd.apiKeys(); !slices.Equal(keys, []string{c.want}) {
				t.Errorf("apiKey headers %q, want %q", keys, c.want)
			}
			if w := cveEnvelope(h).Meta.Warnings; len(w) != 0 {
				t.Errorf("warnings %q, want none", w)
			}
		})
	}
}

// CVE uses recon's config validation, including optional default files.
func TestCVE_Configuration(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		set  map[string]any // settings in the default file
		args []string
		code int
	}{
		{"an unreadable config file", nil, []string{"--config", "/nonexistent/nyx.yaml"}, 2},
		{"an invalid config file", nil, []string{"--config", "BAD"}, 2},
		{"an invalid rate.per_host", map[string]any{"rate.per_host": "fast"}, nil, 2},
		{"no default file", nil, nil, 0},
	} {
		h := clitest.New(t)
		nvd := newNVD(t, h)
		for k, v := range c.set {
			h.Set(k, v)
		}
		args := slices.Clone(c.args)
		if len(args) > 1 && args[1] == "BAD" {
			args[1] = clitest.WriteFile(t, t.TempDir(), "bad.yaml", "nonsense_key: 1\n")
		}
		id := nvd.fixture("rejected.json")
		if c.code == 0 {
			if code := cveRun(h, true, append([]string{id}, args...)...); code != 0 {
				t.Errorf("%s: exit %d: %s", c.name, code, h.Stderr.String())
			}
			continue
		}
		if f := h.Failed(cveRun(h, true, append([]string{id}, args...)...), 2, true); f.Code != "INVALID_INPUT" {
			t.Errorf("%s: %+v", c.name, f)
		}
		if len(nvd.requests()) != 0 {
			t.Errorf("%s: the NVD was asked", c.name)
		}
	}
}

// keys.nvd is a valid key in the config file for every command.
func TestCVE_ReconAcceptsKeysNVD(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	cfg := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "keys:\n  nvd: file-key\n")
	if code := h.Recon("a.com", "--config", cfg); code != 0 {
		t.Errorf("exit %d: %s", code, h.Stderr.String())
	}
}

const secretKey = "sekrit-nvd-key-0123"

// Keys stay redacted across success, refusal, validation and echoed-source errors in both
// output modes.
func TestCVE_KeyNeverPrinted(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"default file", "--config"} {
		for _, jsonMode := range clitest.Modes {
			h := clitest.New(t)
			nvd := newNVD(t, h)
			var keyArgs []string
			if source == "default file" {
				h.SetKey("nvd", secretKey)
			} else {
				keyArgs = []string{"--config", clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "keys:\n  nvd: "+secretKey+"\n")}
			}
			ok := nvd.fixture("rejected.json")
			nvd.script("CVE-2021-0401", reply{status: 401})
			nvd.script("CVE-2021-0404", reply{status: 404, header: map[string]string{"message": "no such thing as " + secretKey}})
			for _, args := range [][]string{
				{ok, "--debug"},
				{"CVE-2021-0401", "--debug"},
				{"CVE-2021-0404", "--debug"},
				{ok, "--fields", secretKey},
				{secretKey, ok},
			} {
				code := cveRun(h, jsonMode, append(args, keyArgs...)...)
				if all := h.Stdout.String() + h.Stderr.String(); strings.Contains(all, secretKey) || code == 0 && args[0] != ok {
					t.Errorf("%s, json=%v, %v: exit %d, and the key was printed: %v\n%s", source, jsonMode, args, code, strings.Contains(all, secretKey), all)
				}
			}
			for _, k := range nvd.apiKeys() {
				if k != secretKey {
					t.Errorf("%s: the NVD saw the key %q", source, k)
				}
			}
		}
	}
}

// An unkeyed sixth request cannot fit the rolling window and fails immediately. A keyed batch
// admits all six. Timing bounds distinguish immediate refusal from waiting for the deadline.
func TestCVE_Pacing(t *testing.T) {
	t.Parallel()
	ids := make([]string, 6)
	for i := range ids {
		ids[i] = fmt.Sprintf("CVE-2024-%d", 2000+i)
	}
	h := clitest.New(t)
	nvd := newNVD(t, h)
	for _, id := range ids {
		nvd.entry(id)
	}
	start := time.Now()
	code := cveRun(h, true, append(slices.Clone(ids), "--timeout", "20s")...)
	if el := time.Since(start); el > 10*time.Second {
		t.Errorf("the call took %v; the sixth request should fail at once", el)
	}
	env := cveEnvelope(h)
	if len(env.Data) != 5 || len(env.Meta.Errors) != 1 {
		t.Fatalf("envelope %+v", env)
	}
	// The workers run together, so which ID gets the sixth slot is up to the scheduler: it is the
	// one that is missing.
	var late string
	for _, id := range ids {
		if !slices.Contains(env.ids(), id) {
			late = id
		}
	}
	if late == "" {
		t.Fatalf("every ID was returned: %+v", env)
	}
	f := h.PartialOf(code, true, []string{late}, true)
	e := env.Meta.Errors[0]
	if e.Code != "RATE_LIMITED" || !e.Transient || e.Hint == nil || !strings.HasPrefix(*e.Hint, "retry after ") || !strings.Contains(*e.Hint, "keys.nvd") {
		t.Errorf("entry %+v (hint %v)", e, *e.Hint)
	}
	if !f.Transient || !strings.HasPrefix(f.Hint, "after ") || !strings.HasSuffix(f.Hint, ", run: nyx cve "+late+" --json --timeout 20s") {
		t.Errorf("error %+v", f)
	}
	// Each invocation gets a fresh window, so executing the retry hint can immediately
	// fetch remaining IDs.
	_, cmd, _ := strings.Cut(f.Hint, "run: nyx ")
	if code := h.Run(strings.Fields(cmd)...); code != 0 || !slices.Equal(cveEnvelope(h).ids(), []string{late}) {
		t.Errorf("the hint's command: exit %d, %s", code, h.Stdout.String())
	}

	h.SetKey("nvd", "k")
	if code := cveRun(h, true, append(slices.Clone(ids), "--timeout", "20s")...); code != 0 || len(cveEnvelope(h).Data) != 6 {
		t.Errorf("keyed: exit %d, %s", code, h.Stdout.String())
	}
}

// A request the NVD never answers ends at the deadline as a timeout.
func TestCVE_NeverAnswers(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		t.Run(fmt.Sprint("json=", jsonMode), func(t *testing.T) {
			t.Parallel()
			h := clitest.New(t)
			nvd := newNVD(t, h)
			nvd.hold = true
			start := time.Now()
			f := h.Failed(cveRun(h, jsonMode, "CVE-2021-44228", "--timeout", "500ms"), 1, jsonMode)
			hint := "run: nyx cve CVE-2021-44228" + map[bool]string{true: " --json"}[jsonMode] + " --timeout 500ms, or raise --timeout"
			if f.Code != "TIMEOUT" || !f.Transient || f.Message != "CVE-2021-44228: no answer from the NVD before the deadline" || f.Hint != hint {
				t.Errorf("%+v", f)
			}
			if el := time.Since(start); el > 2*time.Second {
				t.Errorf("the call took %v", el)
			}
		})
	}
}

func TestCVE_BadTimeout(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"soon", "-1s", "0", "10"} {
		h := clitest.New(t)
		nvd := newNVD(t, h)
		f := h.Failed(cveRun(h, true, "CVE-2021-44228", "--timeout", v), 2, true)
		if f.Code != "INVALID_INPUT" || !slices.Equal(f.InputOf("timeout"), []string{v}) {
			t.Errorf("--timeout %s: %+v", v, f)
		}
		if len(nvd.requests()) != 0 {
			t.Errorf("--timeout %s: the NVD was asked", v)
		}
	}
}

// A key the NVD refuses is AUTH_FAILED however the NVD says so, never not
// found, and it stops the batch.
func TestCVE_RefusedKey(t *testing.T) {
	t.Parallel()
	refusals := map[string]reply{
		"a 404 naming the key": {status: 404, header: map[string]string{"message": "Invalid apiKey."}},
		"a 401":                {status: 401},
	}
	for name, rp := range refusals {
		for _, jsonMode := range clitest.Modes {
			h := clitest.New(t)
			h.SetKey("nvd", "bad")
			nvd := newNVD(t, h)
			var ids []string
			for i := range 10 {
				id := fmt.Sprintf("CVE-2024-%d", 3000+i)
				nvd.script(id, rp)
				ids = append(ids, id)
			}
			f := h.Failed(cveRun(h, jsonMode, ids[0]), 1, jsonMode)
			if f.Code != "AUTH_FAILED" || f.Message != ids[0]+": the NVD refused the API key" || f.Hint != "check keys.nvd in "+h.ConfigPath() || f.Transient {
				t.Errorf("%s: %+v", name, f)
			}
			before := len(nvd.requests())
			f = h.Failed(cveRun(h, jsonMode, ids...), 1, jsonMode)
			if f.Code != "AUTH_FAILED" || f.Message != "10 IDs: the NVD refused the API key" {
				t.Errorf("%s, 10 IDs: %+v", name, f)
			}
			if n := len(nvd.requests()) - before; n > 4 {
				t.Errorf("%s: %d requests reached the NVD after the key was refused, want at most 4", name, n)
			}
		}
	}
	// From the config file, the hint names it.
	h := clitest.New(t)
	nvd := newNVD(t, h)
	cfg := clitest.WriteFile(t, t.TempDir(), "nyx.yaml", "keys:\n  nvd: bad\n")
	nvd.script("CVE-2024-3000", reply{status: 401})
	if f := h.Failed(cveRun(h, true, "CVE-2024-3000", "--config", cfg), 1, true); f.Hint != "check keys.nvd in "+cfg {
		t.Errorf("from the file: %+v", f)
	}
	// A 404 that does not name the key is the NVD's error, not a not-found.
	nvd.script("CVE-2024-3001", reply{status: 404, header: map[string]string{"message": "Invalid cveId parameter."}})
	if f := h.Failed(cveRun(h, true, "CVE-2024-3001"), 1, true); f.Code != "UPSTREAM_ERROR" || !strings.Contains(f.Message, "Invalid cveId parameter.") {
		t.Errorf("a plain 404: %+v", f)
	}
}

// One ID failing in a batch: a 503 that persists is a transient upstream
// error and the others are returned.
func TestCVE_OneUpstreamFailure(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	log4j := nvd.fixture("primary-over-secondary.json")
	nvd.script("CVE-2024-0503", reply{status: 503, header: map[string]string{"Retry-After": "0"}})
	f := h.PartialOf(cveRun(h, true, "CVE-2024-0503", log4j), true, []string{"CVE-2024-0503"}, true)
	if !f.Transient || f.Hint != "run: nyx cve CVE-2024-0503 --json" {
		t.Errorf("%+v", f)
	}
	env := cveEnvelope(h)
	if !slices.Equal(env.ids(), []string{log4j}) || env.Meta.Errors[0].Code != "UPSTREAM_ERROR" || !env.Meta.Errors[0].Transient {
		t.Errorf("envelope %+v", env)
	}
	if n := slices.Index(nvd.requests(), "CVE-2024-0503"); n < 0 || len(nvd.requests()) != 4 {
		t.Errorf("requests %v, want the 503 tried three times", nvd.requests())
	}
}

// --debug writes one DEBUG line per attempt and never changes stdout.
func TestCVE_Debug(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	log4j := nvd.fixture("primary-over-secondary.json")
	if code := cveRun(h, true, log4j); code != 0 {
		t.Fatal(code)
	}
	plain := h.Stdout.String()
	if code := cveRun(h, true, log4j, "--debug"); code != 0 || h.Stdout.String() != plain {
		t.Errorf("--debug changed stdout: %q", h.Stdout.String())
	}
	if lines := h.DebugLines(); len(lines) != 1 || !strings.Contains(lines[0], log4j) || !strings.Contains(lines[0], "200") {
		t.Errorf("debug lines %q", lines)
	}
}

// Mid-request signals discard output and redact credentials from both streams.
func TestCVE_Signal(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		h := clitest.New(t)
		h.SetKey("nvd", secretKey)
		h.Signals = make(chan os.Signal, 2)
		nvd := newNVD(t, h)
		nvd.hold = true
		go func() {
			<-nvd.arrived
			h.Signals <- os.Interrupt
		}()
		start := time.Now()
		f := h.Failed(cveRun(h, jsonMode, "CVE-2021-44228", "CVE-2024-3094", "--debug"), 130, jsonMode)
		if f.Code != "INTERRUPTED" {
			t.Errorf("%+v", f)
		}
		if strings.Contains(h.Stderr.String(), secretKey) {
			t.Error("the key was printed")
		}
		if el := time.Since(start); el > 5*time.Second {
			t.Errorf("the call took %v", el)
		}
	}
}

// A signal discards buffered lookup output even after some IDs succeeded, returning INTERRUPTED
// with empty stdout.
func TestCVE_SignalAfterARecord(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		h := clitest.New(t)
		h.Signals = make(chan os.Signal, 2)
		nvd := newNVD(t, h)
		found := nvd.fixture("rejected.json")
		nvd.held = map[string]bool{"CVE-2024-3094": true}
		go func() {
			<-nvd.arrived
			for nvd.inFlightNow() != 1 || len(nvd.requests()) != 2 {
				time.Sleep(5 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond) // the found record's answer is read
			h.Signals <- os.Interrupt
		}()
		f := h.Failed(cveRun(h, jsonMode, found, "CVE-2024-3094"), 130, jsonMode)
		if f.Code != "INTERRUPTED" {
			t.Errorf("%+v", f)
		}
	}
}

// cve keeps no state: the same call against the same NVD gives the same bytes.
func TestCVE_RerunIsTheSame(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		h := clitest.New(t)
		nvd := newNVD(t, h)
		ids := []string{nvd.fixture("primary-over-secondary.json"), "CVE-2099-0001", nvd.fixture("weaknesses.json"), nvd.fixture("long-lists.json")}
		for _, flags := range [][]string{nil, {"--fields", "affected_products,references", "--match", "log4j", "--limit", "1"}} {
			args := slices.Concat(ids, flags)
			code := cveRun(h, jsonMode, args...)
			out, errOut := h.Stdout.String(), h.Stderr.String()
			if again := cveRun(h, jsonMode, args...); again != code || h.Stdout.String() != out || h.Stderr.String() != errOut {
				t.Errorf("json=%v, %v: a second call differs", jsonMode, flags)
			}
		}
	}
}

// nyx cve contacts only the NVD and creates nothing, in the output directory
// or the working directory.
func TestCVE_TouchesNothing(t *testing.T) { //nolint:paralleltest // it changes the working directory, which a parallel test cannot
	h := clitest.New(t)
	nvd := newNVD(t, h)
	cwd := clitest.EmptyDir(t)
	if code := cveRun(h, true, nvd.fixture("rejected.json"), "CVE-2099-0001"); code != 7 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	h.Untouched()
	cwd()
}

// Root and command help expose CVE fields, flags and JSON examples consistently.
func TestCVE_Help(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	if code := h.Run("--help"); code != 0 {
		t.Fatal(code)
	}
	root := h.Stdout.String()
	fieldsLine := "Fields accepted by --fields: " + strings.Join(cve.FieldNames(), ", ") + ", all"
	for _, want := range []string{
		"  nyx cve CVE-2021-44228 CVE-2024-3094 --json\n", "nyx cve <CVE-ID>... [flags]", "Example: nyx cve CVE-2021-44228 CVE-2024-3094 --json",
		"cve flags:", "--fields", "--timeout duration", "--config", fieldsLine,
	} {
		if !strings.Contains(root, want) {
			t.Errorf("the root help lacks %q", want)
		}
	}
	_, cveRef, _ := strings.Cut(root, "nyx cve <CVE-ID>")
	cveRef, _, _ = strings.Cut(cveRef, "\n\n")
	for _, tuning := range []string{"--output-dir", "--rate-per-host", "--engagement"} {
		if strings.Contains(cveRef, tuning) {
			t.Errorf("cve's entry lists %s", tuning)
		}
	}
	if code := h.Run("cve", "--help"); code != 0 {
		t.Fatal(code)
	}
	own := h.Stdout.String()
	for _, l := range clitest.ExampleLines(t, own) {
		if !strings.HasPrefix(strings.TrimSpace(l), "nyx cve") || !strings.Contains(l, "--json") {
			t.Errorf("example %q is not a call of nyx cve that passes --json", l)
		}
	}
	if !strings.Contains(own, fieldsLine) || !strings.Contains(own, "(default 60s)") || clitest.LastLine(own) != clitest.ExitCodesLine {
		t.Errorf("nyx cve --help:\n%s", own)
	}
	// The footer lists the counts, --fields describes the new default and no flag says all is it.
	if !strings.Contains(fieldsLine, "affected_products_count, affected_products, references_count, references") {
		t.Errorf("the field names lack the counts: %s", fieldsLine)
	}
	checkFlagLines(t, own)
	if !strings.Contains(own, "nyx cve CVE-2021-44228 --fields affected_products --match log4j --limit 10 --json") {
		t.Errorf("nyx cve --help lacks the example of --match and --limit:\n%s", own)
	}
	if code := h.Run("help", "cve"); code != 0 || h.Stdout.String() != own {
		t.Errorf("nyx help cve differs from nyx cve --help")
	}
	// The shared flags read true for cve.
	for flag, ok := range map[string]func(string) bool{
		"--json":  func(l string) bool { return !strings.Contains(l, "recon") },
		"--debug": func(l string) bool { return strings.Contains(l, "cve") },
	} {
		line := ""
		for l := range strings.SplitSeq(own, "\n") {
			if strings.Contains(l, flag+" ") {
				line = l
			}
		}
		if !ok(line) {
			t.Errorf("%s does not read true for cve: %q", flag, line)
		}
	}
}

// checkFlagLines verifies field/default wording for --fields, --limit and --match.
func checkFlagLines(t *testing.T, help string) {
	t.Helper()
	for l := range strings.SplitSeq(help, "\n") {
		switch flag, _, _ := strings.Cut(strings.TrimSpace(l), " "); flag {
		case "--fields":
			if strings.Contains(l, `(default "all")`) || !strings.Contains(l, "affected_products") || !strings.Contains(l, "references") {
				t.Errorf("--fields reads %q", l)
			}
		case "--limit", "--match":
			if strings.Contains(l, "(default") {
				t.Errorf("%q reads as if it had a default", l)
			}
		}
	}
}

// Cleaning and terminal wrapping cannot expose full keys or partial key fragments.
func TestCVE_HumanOutputRedactsTheKey(t *testing.T) {
	t.Parallel()
	const key = "nvd-Qx7Rt2Zk9Vb4Nm8Lp3Zz"
	for _, terminal := range []bool{false, true} {
		h := clitest.New(t)
		h.SetKey("nvd", key)
		h.SetEnv("COLUMNS", "80")
		h.StdoutTTY = terminal
		nvd := newNVD(t, h)
		desc := strings.Repeat("a", 70) + key + strings.Repeat("b", 70) + " and " + key[:8] + `\u001b[31m` + key[8:]
		nvd.mu.Lock()
		nvd.entries["CVE-2024-1000"] = `{"id":"CVE-2024-1000","vulnStatus":"Analyzed","published":"2024-01-01T00:00:00.000","lastModified":"2024-01-02T00:00:00.000",` +
			`"descriptions":[{"lang":"en","value":"` + desc + `"}],"references":[]}`
		nvd.mu.Unlock()
		if code := cveRun(h, false, "CVE-2024-1000"); code != 0 {
			t.Fatalf("terminal %v: exit %d: %s", terminal, code, h.Stderr.String())
		}
		out := h.Stdout.String()
		for i := 0; i+8 <= len(key); i++ {
			if strings.Contains(out, key[i:i+8]) {
				t.Errorf("terminal %v: %q of the key reached stdout:\n%s", terminal, key[i:i+8], out)
				break
			}
		}
		if strings.Count(out, "****") < 2 {
			t.Errorf("terminal %v: both keys should be masked:\n%s", terminal, out)
		}
	}
}

const (
	hintBoth     = "use --fields affected_products,references (or --fields all) to list them"
	hintProducts = "use --fields affected_products (or --fields all) to list them"
	hintRefs     = "use --fields references (or --fields all) to list them"

	// The heading of each list in human mode when its count is shown and it has entries.
	tippedProducts = "Affected Products (--fields affected_products to show)"
	tippedRefs     = "References (--fields references to show)"
)

// recordOf indexes record JSON by field name.
func recordOf(t *testing.T, raw json.RawMessage) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// listOf extracts list entries from record JSON.
func listOf(t *testing.T, rec map[string]json.RawMessage, key string) []json.RawMessage {
	t.Helper()
	var l []json.RawMessage
	if err := json.Unmarshal(rec[key], &l); err != nil {
		t.Fatalf("%s: %v", key, err)
	}
	return l
}

// Default output size depends on list counts, not list contents.
func TestCVE_DefaultDoesNotGrowWithTheLists(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	long, one := nvd.fixture("long-lists.json"), nvd.fixture("one-each.json")
	defaultNames := defaultFieldNames()
	for id, want := range map[string][2]string{long: {`{"total":6}`, `{"total":5}`}, one: {`{"total":1}`, `{"total":1}`}} {
		if code := cveRun(h, true, id); code != 0 {
			t.Fatalf("exit %d: %s", code, h.Stderr.String())
		}
		raw := cveEnvelope(h).Data[0]
		rec := recordOf(t, raw)
		if got := clitest.KeysOf(t, raw); !slices.Equal(got, defaultNames) {
			t.Errorf("%s: keys %v", id, got)
		}
		if string(rec["affected_products_count"]) != want[0] || string(rec["references_count"]) != want[1] {
			t.Errorf("%s: counts %s and %s, want %v", id, rec["affected_products_count"], rec["references_count"], want)
		}
		if strings.Contains(string(raw), "log4j") || strings.Contains(string(raw), "https://") {
			t.Errorf("%s: an entry of a list is in the default record: %s", id, raw)
		}
	}
	lines := map[string]int{}
	for _, id := range []string{long, one} {
		if code := cveRun(h, false, id); code != 0 {
			t.Fatalf("human: exit %d: %s", code, h.Stderr.String())
		}
		out := h.Stdout.String()
		lines[id] = strings.Count(out, "\n")
		for _, bad := range []string{"- ", "https://", "log4j"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s: %q is in the default human output:\n%s", id, bad, out)
			}
		}
		for _, want := range []string{tippedProducts + "\n", tippedRefs + "\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: no %q section:\n%s", id, want, out)
			}
		}
	}
	if lines[long] != lines[one] {
		t.Errorf("the default is %d lines for long lists and %d for one entry each", lines[long], lines[one])
	}
	if code := cveRun(h, false, long); code != 0 || !strings.Contains(h.Stdout.String(), tippedProducts+"\n6 listed\n") || !strings.Contains(h.Stdout.String(), tippedRefs+"\n5 listed\n") {
		t.Errorf("human: exit %d\n%s", code, h.Stdout.String())
	}
}

// List fields imply counts; all selects everything and empty --fields retains only id.
func TestCVE_FieldsWithCounts(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	long := nvd.fixture("long-lists.json")
	for _, c := range []struct {
		spec string
		keys []string
		refs string
	}{
		{"references_count", []string{"id", "references_count"}, ""},
		{"affected_products_count,references_count", []string{"id", "affected_products_count", "references_count"}, ""},
		{"references", []string{"id", "references_count", "references"}, `{"total":5}`},
		{"affected_products,references", []string{"id", "affected_products_count", "affected_products", "references_count", "references"}, `{"total":5}`},
		{"all", cve.FieldNames(), `{"total":5}`},
		{"", []string{"id"}, ""},
	} {
		if code := cveRun(h, true, long, "--fields", c.spec); code != 0 {
			t.Fatalf("--fields %q: exit %d: %s", c.spec, code, h.Stderr.String())
		}
		raw := cveEnvelope(h).Data[0]
		keys := clitest.KeysOf(t, raw)
		if !slices.Equal(keys, c.keys) {
			t.Errorf("--fields %q: keys %v, want %v", c.spec, keys, c.keys)
		}
		if got := string(recordOf(t, raw)["references_count"]); c.refs != "" && got != c.refs {
			t.Errorf("--fields %q: references_count %s", c.spec, got)
		}
	}
	// In human mode a count alone and a list with its number read as the layout says.
	if code := cveRun(h, false, long, "--fields", "references_count"); code != 0 || h.Stdout.String() != "CVE-2023-0100\n\n"+tippedRefs+"\n5 listed\n" {
		t.Errorf("a count alone: exit %d, %q", code, h.Stdout.String())
	}
	if code := cveRun(h, false, long, "--fields", "references", "--limit", "2"); code != 0 || !strings.Contains(h.Stdout.String(), "References (5)\n") {
		t.Errorf("a list: exit %d, %q", code, h.Stdout.String())
	}
}

// Only omitted nonempty lists produce expansion hints, in JSON metadata or human section
// headings.
func TestCVE_ListHint(t *testing.T) {
	t.Parallel()
	both, products, refs := []string{"affected_products", "references"}, []string{"affected_products"}, []string{"references"}
	for _, c := range []struct {
		name     string
		ids      []string // fixtures
		flags    []string
		want     string   // "" for no hint
		tips     []string // the lists whose heading names their flag in human mode
		wantCode int
	}{
		{"the default names both", []string{"long-lists.json"}, nil, hintBoth, both, 0},
		{"the id alone names both, with no heading to name them in", []string{"long-lists.json"}, []string{"--fields", "id"}, hintBoth, nil, 0},
		{"all says nothing", []string{"long-lists.json"}, []string{"--fields", "all"}, "", nil, 0},
		{"both lists says nothing", []string{"long-lists.json"}, []string{"--fields", "affected_products,references"}, "", nil, 0},
		{"one list names the other", []string{"long-lists.json"}, []string{"--fields", "affected_products"}, hintRefs, nil, 0},
		{"one list and the other's count names the other", []string{"long-lists.json"}, []string{"--fields", "affected_products,references_count"}, hintRefs, refs, 0},
		{"lists with no entries in any record", []string{"rejected.json", "primary-over-secondary.json"}, nil, "", nil, 0},
		{"a list with entries in one record", []string{"rejected.json", "references.json"}, nil, hintRefs, refs, 0},
		{"a match that matches only references", []string{"long-lists.json"}, []string{"--match", "psirt"}, hintRefs, refs, 0},
		{"a match that matches only products", []string{"long-lists.json"}, []string{"--match", "tomcat"}, hintProducts, products, 0},
		{"a match that matches nothing", []string{"long-lists.json"}, []string{"--match", "zzz"}, "", nil, 0},
	} {
		for _, jsonMode := range clitest.Modes {
			h := clitest.New(t)
			nvd := newNVD(t, h)
			args := slices.Clone(c.flags)
			for _, f := range c.ids {
				args = append([]string{nvd.fixture(f)}, args...)
			}
			if code := cveRun(h, jsonMode, args...); code != c.wantCode {
				t.Fatalf("%s, json=%v: exit %d: %s", c.name, jsonMode, code, h.Stderr.String())
			}
			if jsonMode {
				checkJSONHint(t, h, c.name, c.want)
			} else {
				checkHumanHint(t, h, c.name, c.tips)
			}
		}
	}
}

// checkJSONHint checks meta.hint is want (null for ""), and that nothing else carried it.
func checkJSONHint(t *testing.T, h *clitest.Harness, name, want string) {
	t.Helper()
	hint := cveEnvelope(h).Meta.Hint
	if want == "" && hint != nil || want != "" && (hint == nil || *hint != want) {
		t.Errorf("%s: meta.hint %v, want %q", name, hint, want)
	}
	if h.Stderr.Len() != 0 {
		t.Errorf("%s: --json wrote %q to stderr", name, h.Stderr.String())
	}
}

// checkHumanHint verifies only the expected list headings carry flags, with no stderr output.
func checkHumanHint(t *testing.T, h *clitest.Harness, name string, tips []string) {
	t.Helper()
	out := h.Stdout.String()
	for _, l := range []struct{ name, heading string }{
		{"affected_products", tippedProducts},
		{"references", tippedRefs},
	} {
		if named, tipped := slices.Contains(tips, l.name), strings.Contains(out, l.heading+"\n"); named != tipped {
			t.Errorf("%s: %s tipped %v, want %v:\n%s", name, l.name, tipped, named, out)
		}
	}
	if h.Stderr.Len() != 0 {
		t.Errorf("%s: wrote %q to stderr", name, h.Stderr.String())
	}
	if strings.Contains(out, "use --fields") {
		t.Errorf("%s: the JSON hint is on stdout:\n%s", name, out)
	}
}

// Partial batches still include list-expansion hints for returned records.
func TestCVE_ListHintInABatch(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		h := clitest.New(t)
		nvd := newNVD(t, h)
		long := nvd.fixture("long-lists.json")
		nvd.script("CVE-2099-0003", reply{status: 500})
		h.PartialOf(cveRun(h, jsonMode, long, cveGone), jsonMode, []string{cveGone}, true)
		if jsonMode {
			if hint := cveEnvelope(h).Meta.Hint; hint == nil || *hint != hintBoth {
				t.Errorf("PARTIAL: meta.hint %v", hint)
			}
		} else {
			if strings.Contains(h.Stderr.String(), "use --fields") || !strings.Contains(h.Stdout.String(), tippedProducts+"\n") {
				t.Errorf("PARTIAL: the flag should be after the heading, not on stderr:\n%s\n%s", h.Stdout.String(), h.Stderr.String())
			}
		}
		// No record came back: mixed codes is a PARTIAL with nothing to list, and there is no line.
		h.PartialOf(cveRun(h, jsonMode, cveGone, "CVE-2099-0003"), jsonMode, []string{cveGone, "CVE-2099-0003"}, false)
		if jsonMode {
			if hint := cveEnvelope(h).Meta.Hint; hint != nil {
				t.Errorf("no record: meta.hint %q", *hint)
			}
		} else if strings.Contains(h.Stderr.String(), "use --fields") || strings.Contains(h.Stdout.String(), "(--fields") {
			t.Errorf("no record: %s", h.Stderr.String())
		}
	}
}

// --limit keeps the first entries of each shown list in the NVD's order, and says how many it left out.
func TestCVE_Limit(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	long := nvd.fixture("long-lists.json")
	if code := cveRun(h, true, long, "--fields", "affected_products,references", "--limit", "2"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	rec := recordOf(t, cveEnvelope(h).Data[0])
	products, refs := listOf(t, rec, "affected_products"), listOf(t, rec, "references")
	if len(products) != 2 || len(refs) != 2 || !strings.Contains(string(products[1]), `"version_start_including":"2.4.0"`) || !strings.Contains(string(refs[1]), "github.com") {
		t.Errorf("--limit 2 kept %s and %s", products, refs)
	}
	if string(rec["affected_products_count"]) != `{"total":6,"omitted":4}` || string(rec["references_count"]) != `{"total":5,"omitted":3}` {
		t.Errorf("counts %s and %s", rec["affected_products_count"], rec["references_count"])
	}
	// A limit above a list's length leaves none out, and says so as 0 in JSON and not at all in human mode.
	if code := cveRun(h, true, long, "--fields", "affected_products,references", "--limit", "5"); code != 0 {
		t.Fatal(code)
	}
	rec = recordOf(t, cveEnvelope(h).Data[0])
	if string(rec["affected_products_count"]) != `{"total":6,"omitted":1}` || string(rec["references_count"]) != `{"total":5,"omitted":0}` || len(listOf(t, rec, "references")) != 5 {
		t.Errorf("--limit 5: counts %s and %s", rec["affected_products_count"], rec["references_count"])
	}
	if code := cveRun(h, false, long, "--fields", "affected_products,references", "--limit", "5"); code != 0 ||
		strings.Count(h.Stdout.String(), "more not shown") != 1 || !strings.Contains(h.Stdout.String(), "1 more not shown\n") {
		t.Errorf("--limit 5, human: exit %d\n%s", code, h.Stdout.String())
	}
	// Without --limit every entry is shown, and the counts have no omitted key.
	if code := cveRun(h, true, long, "--fields", "affected_products,references"); code != 0 {
		t.Fatal(code)
	}
	rec = recordOf(t, cveEnvelope(h).Data[0])
	if len(listOf(t, rec, "affected_products")) != 6 || string(rec["affected_products_count"]) != `{"total":6}` {
		t.Errorf("no limit: %s", rec["affected_products_count"])
	}
	if code := cveRun(h, false, long, "--fields", "affected_products,references"); code != 0 || strings.Contains(h.Stdout.String(), "not shown") {
		t.Errorf("no limit, human: exit %d\n%s", code, h.Stdout.String())
	}
	// Only the shown list has an omitted count.
	if code := cveRun(h, true, long, "--fields", "references,affected_products_count", "--limit", "2"); code != 0 {
		t.Fatal(code)
	}
	if rec = recordOf(t, cveEnvelope(h).Data[0]); string(rec["affected_products_count"]) != `{"total":6}` || string(rec["references_count"]) != `{"total":5,"omitted":3}` {
		t.Errorf("one list shown: %s and %s", rec["affected_products_count"], rec["references_count"])
	}
}

// A --limit that is not a positive integer, or is given twice, or has no list to cut, is a usage error.
func TestCVE_BadLimit(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		args []string
		hint string // what the hint holds, "" for any
	}{
		{"zero", []string{"--limit", "0", "--fields", "references"}, ""},
		{"negative", []string{"--limit", "-1", "--fields", "references"}, ""},
		{"a word", []string{"--limit", "abc", "--fields", "references"}, ""},
		{"a fraction", []string{"--limit", "1.5", "--fields", "references"}, ""},
		{"empty", []string{"--limit", "", "--fields", "references"}, ""},
		{"too long for an int", []string{"--limit", "99999999999999999999", "--fields", "references"}, ""},
		{"twice", []string{"--limit", "1", "--limit", "2", "--fields", "references"}, ""},
		{"with the default fields", []string{"--limit", "2"}, "add affected_products or references to --fields"},
		{"with other fields", []string{"--limit", "2", "--fields", "cvss_score"}, "add affected_products or references to --fields"},
		{"with only a count", []string{"--limit", "2", "--fields", "references_count"}, "add affected_products or references to --fields"},
		{"with an empty --fields", []string{"--limit", "2", "--fields", ""}, "add affected_products or references to --fields"},
	} {
		for _, jsonMode := range clitest.Modes {
			h := clitest.New(t)
			nvd := newNVD(t, h)
			args := slices.Concat([]string{nvd.fixture("long-lists.json")}, c.args)
			f := h.Failed(cveRun(h, jsonMode, args...), 2, jsonMode)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "--limit") || c.hint != "" && !strings.Contains(f.Hint, c.hint) {
				t.Errorf("%s, json=%v: %+v", c.name, jsonMode, f)
			}
			if len(nvd.requests()) != 0 {
				t.Errorf("%s: the NVD was asked", c.name)
			}
		}
	}
}

// --match keeps the entries of a list that contain the text, ignoring case and
// surrounding space, and counts them against the total.
func TestCVE_Match(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	long := nvd.fixture("long-lists.json")
	for _, match := range []string{"log4j", "LOG4J", " log4j ", "apache log4j"} {
		if code := cveRun(h, true, long, "--fields", "affected_products,references", "--match", match); code != 0 {
			t.Fatalf("--match %q: exit %d: %s", match, code, h.Stderr.String())
		}
		rec := recordOf(t, cveEnvelope(h).Data[0])
		if match == "apache log4j" {
			if len(listOf(t, rec, "references")) != 0 || string(rec["references_count"]) != `{"total":5,"matched":0}` {
				t.Errorf("--match %q: references %s, %s", match, rec["references"], rec["references_count"])
			}
		}
		if len(listOf(t, rec, "affected_products")) != 3 || string(rec["affected_products_count"]) != `{"total":6,"matched":3}` {
			t.Errorf("--match %q: %s, %s", match, rec["affected_products"], rec["affected_products_count"])
		}
	}
	// The default fields hold the counts, so a match counts against them with no list shown.
	if code := cveRun(h, true, long, "--match", "log4j"); code != 0 {
		t.Fatal(code)
	}
	rec := recordOf(t, cveEnvelope(h).Data[0])
	if string(rec["affected_products_count"]) != `{"total":6,"matched":3}` || string(rec["references_count"]) != `{"total":5,"matched":2}` || rec["references"] != nil {
		t.Errorf("--match with the default: %s, %s", rec["affected_products_count"], rec["references_count"])
	}
	if code := cveRun(h, false, long, "--match", "log4j"); code != 0 || !strings.Contains(h.Stdout.String(), tippedProducts+"\n3 of 6 match\n") || !strings.Contains(h.Stdout.String(), tippedRefs+"\n2 of 5 match\n") {
		t.Errorf("--match, human: exit %d\n%s", code, h.Stdout.String())
	}
	// A count alone is enough to match against.
	if code := cveRun(h, true, long, "--fields", "references_count", "--match", "x"); code != 0 {
		t.Errorf("--fields references_count --match x: exit %d: %s", code, h.Stderr.String())
	}
	// A reference matches by its tag.
	if code := cveRun(h, true, long, "--fields", "references", "--match", "vendor advisory"); code != 0 || len(listOf(t, recordOf(t, cveEnvelope(h).Data[0]), "references")) != 2 {
		t.Errorf("a tag: exit %d: %s", code, h.Stdout.String())
	}
}

// --match with nothing to show it, or with no text, or twice, is a usage error.
func TestCVE_BadMatch(t *testing.T) {
	t.Parallel()
	const hint = "add affected_products, references or their counts to --fields"
	for _, c := range []struct {
		name string
		args []string
		hint string
	}{
		{"empty", []string{"--match", ""}, ""},
		{"blank", []string{"--match", "   "}, ""},
		{"twice", []string{"--match", "a", "--match", "b"}, ""},
		{"with no list or count", []string{"--match", "log4j", "--fields", "id,cvss_score"}, hint},
		{"with an empty --fields", []string{"--match", "log4j", "--fields", ""}, hint},
	} {
		for _, jsonMode := range clitest.Modes {
			h := clitest.New(t)
			nvd := newNVD(t, h)
			f := h.Failed(cveRun(h, jsonMode, append([]string{nvd.fixture("long-lists.json")}, c.args...)...), 2, jsonMode)
			if f.Code != "INVALID_INPUT" || !strings.Contains(f.Message, "--match") || c.hint != "" && !strings.Contains(f.Hint, c.hint) {
				t.Errorf("%s, json=%v: %+v", c.name, jsonMode, f)
			}
			if len(nvd.requests()) != 0 {
				t.Errorf("%s: the NVD was asked", c.name)
			}
		}
	}
	// An unknown field is the one problem: no second, misleading one about the match.
	h := clitest.New(t)
	newNVD(t, h)
	f := h.Failed(cveRun(h, true, "CVE-2021-44228", "--fields", "bogus", "--match", "x", "--limit", "2"), 2, true)
	if strings.Contains(f.Message, "--match") || strings.Contains(f.Message, "--limit") {
		t.Errorf("a bad --fields also gave: %+v", f)
	}
}

// A no-match filter empties list contents without removing the CVE or changing lookup success.
func TestCVE_MatchNeverRemovesARecord(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		h := clitest.New(t)
		nvd := newNVD(t, h)
		long, rejected, one := nvd.fixture("long-lists.json"), nvd.fixture("rejected.json"), nvd.fixture("one-each.json")
		ids := []string{long, rejected, one}
		if code := cveRun(h, jsonMode, append(slices.Clone(ids), "--fields", "affected_products,references")...); code != 0 {
			t.Fatalf("exit %d", code)
		}
		without := h.Stdout.String()
		if code := cveRun(h, jsonMode, append(slices.Clone(ids), "--fields", "affected_products,references", "--match", "zzzz-nothing")...); code != 0 || h.Stderr.Len() != 0 {
			t.Fatalf("json=%v: exit %d, stderr %q", jsonMode, code, h.Stderr.String())
		}
		if jsonMode {
			env := cveEnvelope(h)
			if env.Meta.Count != 3 || !slices.Equal(env.ids(), ids) {
				t.Errorf("meta.count %d, ids %v", env.Meta.Count, env.ids())
			}
			for i, want := range []string{`{"total":6,"matched":0}`, `{"total":0,"matched":0}`, `{"total":1,"matched":0}`} {
				rec := recordOf(t, env.Data[i])
				if string(rec["affected_products_count"]) != want || len(listOf(t, rec, "affected_products")) != 0 || string(rec["affected_products"]) != "[]" {
					t.Errorf("record %d: %s, %s", i, rec["affected_products_count"], rec["affected_products"])
				}
			}
			continue
		}
		out := h.Stdout.String()
		if strings.Count(out, "CVE-") != strings.Count(without, "CVE-") {
			t.Errorf("a record was removed:\n%s", out)
		}
		for _, want := range []string{"Affected Products (0 of 6 match)\nNo affected products match.\n", "References (0 of 5 match)\nNo references match.\n",
			"Affected Products (0 of 0 match)\nNo affected products listed.\n", "References (0 of 0 match)\nNo references listed.\n",
			"Affected Products (0 of 1 match)\nNo affected products match.\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("human output lacks %q:\n%s", want, out)
			}
		}
	}
}

// --match does not change what a batch with a failure returns.
func TestCVE_MatchDoesNotChangeAPartialResult(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		h := clitest.New(t)
		nvd := newNVD(t, h)
		long := nvd.fixture("long-lists.json")
		nvd.script("CVE-2024-0503", reply{status: 503, header: map[string]string{"Retry-After": "0"}})
		args := []string{long, cveGone, "CVE-2024-0503", "--fields", "affected_products"}
		without := h.PartialOf(cveRun(h, jsonMode, args...), jsonMode, []string{cveGone, "CVE-2024-0503"}, true)
		var envWithout lookupEnvelope
		if jsonMode {
			envWithout = cveEnvelope(h)
		}
		with := h.PartialOf(cveRun(h, jsonMode, append(args, "--match", "zzz")...), jsonMode, []string{cveGone, "CVE-2024-0503"}, true)
		if with.Message != without.Message || with.Code != without.Code || !slices.Equal(with.Targets, without.Targets) {
			t.Errorf("json=%v: the error differs:\n%+v\n%+v", jsonMode, without, with)
		}
		if jsonMode {
			env := cveEnvelope(h)
			a, _ := json.Marshal(envWithout.Meta.Errors)
			b, _ := json.Marshal(env.Meta.Errors)
			if env.Meta.Count != envWithout.Meta.Count || string(a) != string(b) {
				t.Errorf("meta differs: %s and %s", a, b)
			}
		}
	}
}

// The match is made before the limit: the limit and what is left out count the matching entries.
func TestCVE_MatchThenLimit(t *testing.T) {
	t.Parallel()
	h := clitest.New(t)
	nvd := newNVD(t, h)
	if code := cveRun(h, true, nvd.fixture("long-lists.json"), "--fields", "affected_products", "--match", "log4j", "--limit", "1"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.Stderr.String())
	}
	rec := recordOf(t, cveEnvelope(h).Data[0])
	products := listOf(t, rec, "affected_products")
	if len(products) != 1 || !strings.Contains(string(products[0]), `"version_end_excluding":"2.3.1"`) || string(rec["affected_products_count"]) != `{"total":6,"matched":3,"omitted":2}` {
		t.Errorf("%s, %s", products, rec["affected_products_count"])
	}
	// A match only the third entry has is the first the limit keeps.
	if code := cveRun(h, true, nvd.fixture("long-lists.json"), "--fields", "affected_products", "--match", "tomcat", "--limit", "1"); code != 0 {
		t.Fatal(code)
	}
	if products = listOf(t, recordOf(t, cveEnvelope(h).Data[0]), "affected_products"); len(products) != 1 || !strings.Contains(string(products[0]), "tomcat") {
		t.Errorf("%s", products)
	}
	if code := cveRun(h, false, nvd.fixture("long-lists.json"), "--fields", "affected_products,references", "--match", "log4j", "--limit", "1"); code != 0 ||
		!strings.Contains(h.Stdout.String(), "Affected Products (3 of 6 match)\n- apache log4j (>= 2.0.1, < 2.3.1)\n2 more not shown\n") {
		t.Errorf("human: exit %d\n%s", code, h.Stdout.String())
	}
}

// The command that retries what failed repeats --limit and --match as they were given, quoted.
func TestCVE_RetryRepeatsLimitAndMatch(t *testing.T) {
	t.Parallel()
	for _, jsonMode := range clitest.Modes {
		h := clitest.New(t)
		nvd := newNVD(t, h)
		long := nvd.fixture("long-lists.json")
		nvd.script("CVE-2024-0503", reply{status: 503, header: map[string]string{"Retry-After": "0"}})
		f := h.PartialOf(cveRun(h, jsonMode, "CVE-2024-0503", long, "--fields", "references", "--limit", "2", "--match", " Log4J "), jsonMode, []string{"CVE-2024-0503"}, true)
		want := "run: nyx cve CVE-2024-0503" + map[bool]string{true: " --json"}[jsonMode] + " --fields references --limit 2 --match ' Log4J '"
		if f.Hint != want {
			t.Errorf("json=%v: hint %q, want %q", jsonMode, f.Hint, want)
		}
	}
	// Without them given, the command does not name them.
	h := clitest.New(t)
	nvd := newNVD(t, h)
	nvd.script("CVE-2024-0503", reply{status: 503, header: map[string]string{"Retry-After": "0"}})
	if f := h.PartialOf(cveRun(h, true, "CVE-2024-0503", nvd.fixture("long-lists.json")), true, []string{"CVE-2024-0503"}, true); f.Hint != "run: nyx cve CVE-2024-0503 --json" {
		t.Errorf("hint %q", f.Hint)
	}
}

// A key in the --match, or in a matched reference, is masked: in the retry command, and in the matched list.
func TestCVE_MatchedKeyIsMasked(t *testing.T) {
	t.Parallel()
	const key = "nvd-Qx7Rt2Zk9Vb4Nm8Lp3Zz"
	for _, jsonMode := range clitest.Modes {
		h := clitest.New(t)
		h.SetKey("nvd", key)
		nvd := newNVD(t, h)
		nvd.mu.Lock()
		nvd.entries["CVE-2024-1000"] = `{"id":"CVE-2024-1000","vulnStatus":"Analyzed","published":"2024-01-01T00:00:00.000","lastModified":"2024-01-02T00:00:00.000",` +
			`"descriptions":[{"lang":"en","value":"About it."}],"references":[{"url":"https://example.com/?token=` + key + `","tags":["Patch"]},{"url":"https://example.com/other"}]}`
		nvd.mu.Unlock()
		nvd.script("CVE-2024-0503", reply{status: 503, header: map[string]string{"Retry-After": "0"}})
		f := h.PartialOf(cveRun(h, jsonMode, "CVE-2024-0503", "CVE-2024-1000", "--fields", "references", "--match", key), jsonMode, []string{"CVE-2024-0503"}, true)
		// JSON preserves original source text while human rendering applies masking.
		all := h.Stderr.String()
		if !jsonMode {
			all += h.Stdout.String()
		}
		for i := 0; i+8 <= len(key); i++ {
			if strings.Contains(all, key[i:i+8]) {
				t.Errorf("json=%v: %q of the key reached the output:\n%s", jsonMode, key[i:i+8], all)
				break
			}
		}
		if !strings.Contains(f.Hint, "--match") || !strings.Contains(f.Hint, "****") {
			t.Errorf("json=%v: the retry command %q should hold the masked match", jsonMode, f.Hint)
		}
		out := h.Stdout.String()
		if jsonMode && !strings.Contains(out, `"matched":1`) || !jsonMode && (!strings.Contains(out, "****") || !strings.Contains(out, "References (1 of 2 match)")) {
			t.Errorf("json=%v: the matched reference should be shown, masked in human mode:\n%s", jsonMode, out)
		}
	}
}

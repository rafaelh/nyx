package recon_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// Source hosts the fake procedures of these tests declare. Any procedure in the harness makes its
// host a hostname nyx declares, so it is accepted as a key of sources.base_urls.
const (
	reconBrokerAlphaHost = "api.alpha.test"
	reconBrokerBetaHost  = "api.beta.test"
)

// reconBrokerAnswer answers a request as a source does, from its path and query alone, so a
// broker and the test hook's fake give the same answer to the same request. A crt.sh query (q)
// gets crt.sh's JSON; any other request gets a list of names made from its path and job.
func reconBrokerAnswer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if q := r.URL.Query().Get("q"); q != "" {
		root := strings.TrimPrefix(q, "%.")
		fmt.Fprintf(w, `[{"common_name":"","name_value":"www.%s\nmail.%s"}]`, root, root)
		return
	}
	proc := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	fmt.Fprintf(w, `{"names":[%q]}`, r.URL.Query().Get("job")+"."+proc+".a.com")
}

// reconBrokerFake is a source reached directly, through the test hook (Egress.SourceBaseURLs),
// that answers as reconBrokerAnswer does and records the path and query of each request. Set for
// a mapped host, it is a canary: a broker is consulted first, so it must hear nothing.
type reconBrokerFake struct {
	URL string

	mu   sync.Mutex
	reqs []string
}

func newReconBrokerFake(t *testing.T) *reconBrokerFake {
	t.Helper()
	f := &reconBrokerFake{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.reqs = append(f.reqs, r.URL.Path+"?"+r.URL.RawQuery)
		f.mu.Unlock()
		reconBrokerAnswer(w, r)
	}))
	t.Cleanup(srv.Close)
	f.URL = srv.URL
	return f
}

// requests are the path and query of each request the fake received, in order.
func (f *reconBrokerFake) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

// reconBrokerPaths are the path and query of each request the broker received, in order.
func reconBrokerPaths(b *egresstest.Broker) []string {
	var out []string
	for _, r := range b.Requests() {
		out = append(out, r.Path+"?"+r.RawQuery)
	}
	return out
}

// newReconBroker starts a broker on loopback whose certificate names localhost, answering as
// reconBrokerAnswer does.
func newReconBroker(t *testing.T) *egresstest.Broker {
	t.Helper()
	return egresstest.NewBroker(t, egresstest.BrokerOptions{Handler: reconBrokerAnswer})
}

// reconBrokerMap writes sources.base_urls, mapping each source host to its base URL, and
// sources.ca_file when caFile is not "".
func reconBrokerMap(h *clitest.Harness, caFile string, hostAndBase ...string) {
	h.T.Helper()
	m := map[string]any{}
	for i := 0; i+1 < len(hostAndBase); i += 2 {
		m[hostAndBase[i]] = hostAndBase[i+1]
	}
	h.Set("sources.base_urls", m)
	if caFile != "" {
		h.Set("sources.ca_file", caFile)
	}
}

// reconBrokerFetch asks host for job's names, as a third-party procedure does, attaching the key
// of keySource when it is not "". A failed request is warned about, with its error, as well as
// returned, so its text reaches meta.warnings.
func reconBrokerFetch(ctx context.Context, e egress.Clients, proc, host, keySource, job string) ([]run.Observation, error) {
	res, err := e.ThirdParty.Do(ctx, egress.ThirdPartyRequest{Method: http.MethodGet,
		URL: "https://" + host + "/v1/" + proc + "?job=" + job, KeySource: keySource})
	if err != nil {
		run.Warnf(ctx, "%s: lookup of %s failed: %v", proc, job, err)
		return nil, err
	}
	if res.Status != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", res.Status)
	}
	var body struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(res.Body, &body); err != nil {
		return nil, err
	}
	var out []run.Observation
	for _, n := range body.Names {
		out = append(out, testkit.Obs("hostname", n))
	}
	return out, nil
}

// reconBrokerProc is a third-party procedure named name whose jobs j000… each ask host for names.
func reconBrokerProc(name, host, keySource string, jobs int) *testkit.Procedure {
	return &testkit.Procedure{ProcedureName: name, Kind: run.ThirdParty, Src: []string{host},
		JobsFn: func(run.View) []run.Job { return testkit.Keys("j", jobs) },
		RunFn: func(ctx context.Context, c run.Job, e egress.Clients) ([]run.Observation, error) {
			return reconBrokerFetch(ctx, e, name, host, keySource, c.Key)
		}}
}

// reconBrokerArgs are the arguments of a run of a.com that the per-source rate does not slow.
func reconBrokerArgs(extra ...string) []string {
	return append([]string{"a.com", "--rate-per-source", "1000"}, extra...)
}

// reconBrokerClosedPort is a loopback port that refuses connections.
func reconBrokerClosedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// reconBrokerRefused checks that alpha's one job, j000, failed because its broker, named
// brokerHost, is class (in-scope or excluded), and that neither the broker nor the source heard
// from it.
func reconBrokerRefused(t *testing.T, h *clitest.Harness, b *egresstest.Broker, canary *reconBrokerFake, brokerHost, class string) {
	t.Helper()
	if got := b.Requests(); len(got) != 0 {
		t.Errorf("the broker received %d requests, want none", len(got))
	}
	if got := canary.requests(); len(got) != 0 {
		t.Errorf("the mapped source was contacted directly: %q", got)
	}
	failed := h.FailedJobs("alpha")
	if len(failed) != 1 || failed[0].Key != "j000" {
		t.Fatalf("alpha's failed jobs = %+v, want j000", failed)
	}
	if msg := failed[0].Err; !strings.Contains(msg, brokerHost) || !strings.Contains(msg, class+"; third-party clients never contact it") {
		t.Errorf("the failure %q does not refuse the broker %s as %s", msg, brokerHost, class)
	}
	if got := h.Completed("a.com", "alpha"); len(got) != 0 {
		t.Errorf("alpha's refused job is recorded as completed: %v", got)
	}
}

// --- mapping in a recon run ---

// A source mapped in sources.base_urls is asked through its broker; a source with no mapping in
// the same run is asked directly.
func TestReconBroker_MappedSourceGoesToTheBrokerAndAnUnmappedOneDirect(t *testing.T) {
	t.Parallel()
	alpha := reconBrokerProc("alpha", reconBrokerAlphaHost, "", 2)
	beta := reconBrokerProc("beta", reconBrokerBetaHost, "", 2)
	h := clitest.New(t, alpha, beta)
	canary, direct := newReconBrokerFake(t), newReconBrokerFake(t)
	h.Egress.SourceBaseURLs = map[string]string{reconBrokerAlphaHost: canary.URL, reconBrokerBetaHost: direct.URL}
	b := newReconBroker(t)
	reconBrokerMap(h, b.CAFile, reconBrokerAlphaHost, b.BaseURL("localhost"))

	if code := h.Recon(reconBrokerArgs("--json")...); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.Stderr.String())
	}
	want := []string{"/v1/alpha?job=j000", "/v1/alpha?job=j001"}
	if got := clitest.Sorted(reconBrokerPaths(b)); !slices.Equal(got, want) {
		t.Errorf("the broker received %q, want alpha's requests %q", got, want)
	}
	for _, r := range b.Requests() {
		if r.Host != "localhost:"+b.Port || r.ServerName != "localhost" {
			t.Errorf("the broker's request has Host %q and server name %q, want the broker's", r.Host, r.ServerName)
		}
	}
	if got := canary.requests(); len(got) != 0 {
		t.Errorf("the mapped source was contacted directly: %q", got)
	}
	if got, want := clitest.Sorted(direct.requests()), []string{"/v1/beta?job=j000", "/v1/beta?job=j001"}; !slices.Equal(got, want) {
		t.Errorf("the unmapped source received %q, want beta's requests %q", got, want)
	}
	if got := h.Completed("a.com", "alpha"); !slices.Equal(got, []string{"j000", "j001"}) {
		t.Errorf("alpha completed %v, want both jobs", got)
	}
}

// --- a broker the scope covers ---

// A broker hostname the scope holds in scope is never contacted: its job fails, so the run is
// partial, while another source's jobs complete. The job is not recorded as done, so a resumed
// run with a broker outside the scope completes it.
func TestReconBroker_InScopeBrokerHostnameFailsItsJob(t *testing.T) { // mutation target
	t.Parallel()
	for _, jsonMode := range []bool{true, false} {
		t.Run(fmt.Sprint("json=", jsonMode), func(t *testing.T) {
			t.Parallel()
			alpha := reconBrokerProc("alpha", reconBrokerAlphaHost, "", 1)
			beta := reconBrokerProc("beta", reconBrokerBetaHost, "", 2)
			h := clitest.New(t, alpha, beta)
			canary, direct := newReconBrokerFake(t), newReconBrokerFake(t)
			h.Egress.SourceBaseURLs = map[string]string{reconBrokerAlphaHost: canary.URL, reconBrokerBetaHost: direct.URL}
			// The certificate names the in-scope host too, so only the scope can stop the request.
			b := egresstest.NewBroker(t, egresstest.BrokerOptions{Names: []string{"localhost", "broker.a.com"}, Handler: reconBrokerAnswer})
			reconBrokerMap(h, b.CAFile, reconBrokerAlphaHost, b.BaseURL("broker.a.com"))

			args := reconBrokerArgs("--debug")
			if jsonMode {
				args = append(args, "--json")
			}
			h.Partial(h.Recon(args...), jsonMode)
			reconBrokerRefused(t, h, b, canary, "broker.a.com", "in-scope")
			if got := h.Completed("a.com", "beta"); !slices.Equal(got, []string{"j000", "j001"}) {
				t.Errorf("beta completed %v, want both its jobs", got)
			}

			// A broker outside the scope: the resumed run asks it and completes the job.
			reconBrokerMap(h, b.CAFile, reconBrokerAlphaHost, b.BaseURL("localhost"))
			if code := h.Recon("-e", "a.com", "--resume", "--rate-per-source", "1000", "--json"); code != 0 {
				t.Fatalf("the resumed run: exit %d\n%s", code, h.Stderr.String())
			}
			if got := reconBrokerPaths(b); !slices.Equal(got, []string{"/v1/alpha?job=j000"}) {
				t.Errorf("the broker received %q, want alpha's one request", got)
			}
			if got := h.Completed("a.com", "alpha"); !slices.Equal(got, []string{"j000"}) {
				t.Errorf("alpha completed %v after the resumed run, want j000", got)
			}
		})
	}
}

// A localhost broker is refused when the scope holds 127.0.0.1 in an in-scope netblock or an
// excluded range, and asked in an engagement whose scope holds neither.
func TestReconBroker_BrokerAddressInScopeFailsItsJob(t *testing.T) { // mutation target
	t.Parallel()
	for _, c := range []struct{ name, flag, value, class string }{
		{"in-scope netblock", "--cidr", "127.0.0.1/32", "in-scope"},
		{"excluded range", "--exclude", "127.0.0.0/8", "excluded"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			alpha := reconBrokerProc("alpha", reconBrokerAlphaHost, "", 1)
			beta := reconBrokerProc("beta", reconBrokerBetaHost, "", 1)
			h := clitest.New(t, alpha, beta)
			canary, direct := newReconBrokerFake(t), newReconBrokerFake(t)
			h.Egress.SourceBaseURLs = map[string]string{reconBrokerAlphaHost: canary.URL, reconBrokerBetaHost: direct.URL}
			b := newReconBroker(t)
			reconBrokerMap(h, b.CAFile, reconBrokerAlphaHost, b.BaseURL("localhost"))

			h.Partial(h.Recon(reconBrokerArgs("--json", "--debug", c.flag, c.value)...), true)
			reconBrokerRefused(t, h, b, canary, "localhost", c.class)
			if got := h.Completed("a.com", "beta"); !slices.Equal(got, []string{"j000"}) {
				t.Errorf("beta completed %v, want its job", got)
			}

			// The same run in an engagement whose scope holds neither asks the broker.
			if code := h.Recon(reconBrokerArgs("-e", "fixed", "--json")...); code != 0 {
				t.Fatalf("the run with the scope fixed: exit %d\n%s", code, h.Stderr.String())
			}
			if got := reconBrokerPaths(b); !slices.Equal(got, []string{"/v1/alpha?job=j000"}) {
				t.Errorf("the broker received %q, want alpha's one request", got)
			}
			if got := h.Completed("fixed", "alpha"); !slices.Equal(got, []string{"j000"}) {
				t.Errorf("alpha completed %v, want j000", got)
			}
		})
	}
}

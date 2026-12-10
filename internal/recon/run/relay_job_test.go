package run

import (
	"context"
	"errors"
	"iter"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
)

// relayJobProcedure is a procedure whose one job sends a request through the relay and ignores
// the outcome.
type relayJobProcedure struct{}

func (relayJobProcedure) Name() string                                     { return "relayjob" }
func (relayJobProcedure) Contact() Contact                                 { return ThirdParty }
func (relayJobProcedure) Sources() []string                                { return []string{"api.source.test"} }
func (relayJobProcedure) Configured(Env) (bool, string)                    { return true, "" }
func (relayJobProcedure) Describe() Description                            { return Description{} }
func (relayJobProcedure) Jobs(context.Context, View) iter.Seq2[Job, error] { return nil }

func (relayJobProcedure) Run(ctx context.Context, _ Job, e egress.Clients) ([]Observation, error) {
	_, _ = e.ThirdParty.Do(ctx, egress.ThirdPartyRequest{Method: "GET", URL: "https://api.source.test/x"})
	return nil, nil
}

// A job that met the relay's down latch while the run's context was still live is cancelled, not
// failed or completed, and is marked not done so later passes skip it and the next run retries it.
func TestRunOne_RelayDownIsCancelledNotFailed(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	_ = ln.Close() // nothing listens there now, so the relay can't be reached
	rl := egress.NewRelay(config.Relay{Addr: netip.AddrPortFrom(addr.Addr(), addr.Port())}, nil)
	e := egress.New(egress.Options{Relay: rl, ConnectTimeout: 2 * time.Second})
	r := &Runner{cfg: Config{Emitter: &events{}}, failed: map[string]map[string]bool{}, stats: map[string]*procedureStats{}, aborted: map[string]error{}}
	s := relayJobProcedure{}
	sr := &procedureRun{r: r, ctx: context.Background(), s: s, name: s.Name(), clients: e.Clients(false, s.Sources())}

	sr.runOne(Job{Key: "j1"})

	if rl.Down() == nil {
		t.Fatal("the relay is not latched down, so the job never met the latch")
	}
	if sr.ctx.Err() != nil {
		t.Fatal("the run's context was cancelled; the job must meet the latch before it is")
	}
	st := r.stats[s.Name()]
	if st == nil || st.cancelled != 1 || st.failed != 0 || st.completed != 0 {
		t.Errorf("stats = %+v, want one cancelled job and no failed or completed one", st)
	}
	if !r.failed[s.Name()]["j1"] {
		t.Error("the job is not marked not done, so a later pass would run it again")
	}
}

// challengedAbortProcedure is a procedure whose one job meets a bot challenge and then the
// source's quota.
type challengedAbortProcedure struct{ relayJobProcedure }

func (challengedAbortProcedure) Run(context.Context, Job, egress.Clients) ([]Observation, error) {
	return nil, errors.Join(&Challenged{Provider: "Example"}, egress.ErrQuota)
}

// A challenge beside an abort does not complete the job: the abort fails it, and the procedure
// sits out the rest of the run.
func TestRunOne_ChallengeBesideAbortFails(t *testing.T) {
	t.Parallel()
	r := &Runner{cfg: Config{Emitter: &events{}}, failed: map[string]map[string]bool{}, stats: map[string]*procedureStats{}, aborted: map[string]error{}}
	s := challengedAbortProcedure{}
	sr := &procedureRun{r: r, ctx: context.Background(), s: s, name: s.Name()}

	sr.runOne(Job{Key: "j1"})

	if r.aborted[s.Name()] == nil {
		t.Error("the quota error beside the challenge did not abort the procedure")
	}
	if st := r.stats[s.Name()]; st == nil || st.failed != 1 || st.succeeded != 0 {
		t.Errorf("stats = %+v, want one failed job and no succeeded one", st)
	}
	if len(sr.challenged) != 0 {
		t.Errorf("challenged = %v, want none counted for a job that failed", sr.challenged)
	}
}

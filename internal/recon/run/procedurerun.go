package run

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/rafaelh/nyx/internal/console"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/fault"
)

// procedureRun manages one procedure pass. The calling goroutine enumerates jobs and queues them
// for a worker pool, listing ahead of the workers so progress lines know the total early. Fields below the worker counters belong to the producer; runProcedure reads them
// after workers finish.
type procedureRun struct {
	r    *Runner
	ctx  context.Context // run context carrying the warning handler for Jobs and Run
	s    Procedure
	name string

	done        map[string]struct{} // completed keys in stored form
	redoPending bool
	retiring    bool
	clients     egress.Clients
	view        View
	workers     int

	queue     chan Job // admitted jobs, which feed passes on to the workers
	progress  progress
	attempted atomic.Int64
	aborted   atomic.Int64 // jobs failed because the procedure aborted

	challengedMu sync.Mutex
	challenged   map[string]int // jobs answered with a bot challenge, by provider

	// all deduplicates yielded keys in their stored, redacted form. Redo and retirement
	// need all valid keys, including completed and deferred ones; other passes keep neither,
	// so all holds at most the jobs sent, failed or aborted in this pass.
	all     map[string]struct{}
	keepAll bool
	// Jobs consume the budget in enumeration order. Once a job exceeds the remaining
	// budget, it and later pending jobs are deferred. They stay in all only under redo and
	// retirement, so their existing evidence survives. The first pending job is always
	// admitted, even if its cost exceeds the budget.
	budget       int // zero disables budgeting
	spent        int
	deferredCost int
	enumFailed   bool
	running      bool // whether the running state has been displayed
}

// newProcedureRun loads the pass's completed jobs, pending redo, clients and remaining budget.
func (r *Runner) newProcedureRun(ctx context.Context, s Procedure) (*procedureRun, error) {
	name := s.Name()
	done, err := r.st.Completed(name)
	if err != nil {
		return nil, err
	}
	pend, err := r.st.PendingRedo()
	if err != nil {
		return nil, err
	}
	sr := &procedureRun{r: r, ctx: withWarner(ctx, r.warn), s: s, name: name, done: done,
		redoPending: slices.Contains(pend, name)}
	if s.Contact() != None {
		sr.clients = r.cfg.Egress.Clients(s.Contact() == Target, s.Sources())
	}
	sr.view = r.built.Load().view(r)
	sr.view.done = done

	sr.workers = r.cfg.Settings.Concurrency
	if wc, ok := s.(WorkerCounter); ok {
		sr.workers = wc.Workers(r.cfg.Settings)
	}
	// With no workers the first send on work would block forever.
	sr.workers = max(sr.workers, 1)

	_, sr.retiring = s.(Retiring)
	sr.keepAll = sr.redoPending || sr.retiring
	sr.all = map[string]struct{}{}
	if b, ok := s.(Budgeted); ok {
		sr.budget = max(b.Budget(r.cfg.Settings), 1)
	}
	r.mu.Lock()
	sr.spent = r.stat(name).spent
	r.mu.Unlock()
	unit := s.Describe().Unit
	sr.progress.reportsUnits = unit != ""
	if unit == "" {
		unit = "jobs"
	}
	sr.progress.every = r.cfg.ProgressEvery
	if sr.progress.every <= 0 {
		sr.progress.every = DefaultProgressEvery
	}
	sr.progress.show = func(done, total int64, listed bool) { r.showProgress(name, unit, done, total, listed) }
	return sr, nil
}

// execute runs the pass's jobs, showing their progress while they last.
func (sr *procedureRun) execute() {
	sr.progress.start()
	defer sr.progress.finish()
	sr.queue = make(chan Job)
	work := make(chan Job)
	go sr.feed(work)
	var wg sync.WaitGroup
	for range sr.workers {
		wg.Go(func() {
			for c := range work {
				sr.runOne(c)
			}
		})
	}
	sr.produce()
	sr.progress.listed.Store(true)
	close(sr.queue)
	wg.Wait()
}

// feed passes queued jobs to the workers in the order they were admitted, holding those the
// workers are not ready for, so listing every job takes about as long as Jobs does rather than as
// long as running them. It closes work once the queue is closed and drained, or the run is
// cancelled: a held job then stays incomplete, like one never listed.
func (sr *procedureRun) feed(work chan<- Job) {
	defer close(work)
	queue := sr.queue
	var held []Job
	for queue != nil || len(held) > 0 {
		var send chan<- Job
		var next Job
		if len(held) > 0 {
			send, next = work, held[0]
		}
		select {
		case c, ok := <-queue:
			if !ok {
				queue = nil
				continue
			}
			held = append(held, c)
		case send <- next:
			held[0] = Job{} // release its input
			held = held[1:]
		case <-sr.ctx.Done():
			return
		}
	}
}

// abortFail counts a failure caused by a procedure abort. runProcedure emits one warning for the
// abort rather than one per job.
func (sr *procedureRun) abortFail(key string, cause error) {
	sr.r.recordFailure(sr.name, key, errors.Is(cause, ErrKeyRejected))
	sr.aborted.Add(1)
}

// abortedEarlier counts the job as attempted and failed if its procedure already aborted this
// run.
func (sr *procedureRun) abortedEarlier(key string) bool {
	cause := sr.r.abortErr(sr.name)
	if cause == nil {
		return false
	}
	sr.attempted.Add(1)
	sr.abortFail(key, cause)
	return true
}

// runOne executes a worker's job and stores its result. Cancellation leaves the job
// incomplete for retry next run.
func (sr *procedureRun) runOne(c Job) {
	r, name := sr.r, sr.name
	jp := &jobProgress{p: &sr.progress}
	defer jp.end(c)
	// A verify run reports what became of each job it names.
	outcome, reason := VerifyNotRun, reasonEnded
	defer func() {
		if r.verify != nil {
			r.verify.set(name, r.st.JobKey(c.Key), outcome, reason)
		}
	}()
	if sr.ctx.Err() != nil {
		return
	}
	if sr.abortedEarlier(c.Key) {
		outcome, reason = VerifyFailed, r.abortErr(name).Error() // set before abortedEarlier saw it
		return
	}
	fault.PointDetail("in-flight", c.Key)
	jobCtx, rec := egress.WithRelayRecorder(context.WithValue(sr.ctx, jobProgressKey{}, jp))
	obs, err := runJob(jobCtx, sr.s, c, sr.clients)
	if sr.ctx.Err() != nil {
		r.count(name, func(s *procedureStats) { s.cancelled++ })
		return
	}
	rerr := rec.Err()
	if errors.Is(rerr, egress.ErrRelayUnusable) {
		// It met the relay's down latch before onDown cancelled the run: it is cancelled too,
		// and later passes skip it.
		r.markNotDone(name, c.Key, func(s *procedureStats) { s.cancelled++ })
		reason = rerr.Error()
		return
	}
	if errors.Is(err, ErrPending) && !aborts(err) {
		sr.attempted.Add(1)
		r.markNotDone(name, c.Key, func(*procedureStats) {})
		reason = err.Error()
		return
	}
	if rerr != nil {
		// A relay problem is never a negative answer, even when the procedure ignored it.
		if errors.Is(rerr, egress.ErrRelayNoIPv6) {
			sr.attempted.Add(1)
			r.relayPending(name, c.Key)
			reason = rerr.Error()
			return
		}
		err = withRelayError(err, rerr)
	}
	// A challenge is an answer, if not to what was asked: the job completes, keeping what it
	// found before. A relay problem or an abort beside it still fails the job.
	ch, challenged := errors.AsType[*Challenged](err)
	challenged = challenged && rerr == nil && !aborts(err)
	if challenged {
		err = nil
	}
	r.count(name, func(s *procedureStats) {
		s.completed++
		if err == nil {
			s.succeeded++
		}
	})
	sr.attempted.Add(1)
	if aborts(err) {
		r.mu.Lock()
		if r.aborted[name] == nil {
			r.aborted[name] = err
		}
		r.mu.Unlock()
		r.debugFailure(name, c.Key, err)
		sr.abortFail(c.Key, err)
		outcome, reason = VerifyFailed, err.Error()
		return
	}
	if err != nil {
		r.failJob(name, c.Key, err)
		outcome, reason = VerifyFailed, err.Error()
		return
	}
	if challenged {
		sr.challenge(ch.Provider)
		r.st.CompleteKeeping(name, c.Key, obs, rec.Requests()...)
		outcome, reason = VerifyFailed, ch.Error()+"; its earlier result stands"
		return
	}
	r.st.Complete(name, c.Key, obs, rec.Requests()...)
	outcome, reason = VerifyRechecked, ""
}

// challenge counts a job answered with provider's bot challenge.
func (sr *procedureRun) challenge(provider string) {
	sr.challengedMu.Lock()
	defer sr.challengedMu.Unlock()
	if sr.challenged == nil {
		sr.challenged = map[string]int{}
	}
	sr.challenged[provider]++
}

// enumFail records one enumeration failure per run so repeated passes can terminate.
func (sr *procedureRun) enumFail(err error) {
	sr.enumFailed = true
	const enumKey = "(enumeration)"
	r := sr.r
	r.verify.notRun(sr.name, "listing its procedure's jobs failed: "+err.Error())
	// Cancellation leaves enumeration for the next run and does not count as a failure.
	if !r.hasFailed(sr.name, enumKey) && sr.ctx.Err() == nil {
		r.failJob(sr.name, enumKey, err)
		r.count(sr.name, func(s *procedureStats) { s.completed++ })
		sr.attempted.Add(1)
	}
}

// produce queues pending jobs for the workers. A panic in Jobs becomes an enumeration failure;
// execute still closes the channel and waits for workers.
func (sr *procedureRun) produce() {
	var panicked error
	defer func() {
		if panicked != nil {
			sr.enumFail(panicked)
		}
	}()
	defer RecoverInto(&panicked)
	for c, cerr := range sr.s.Jobs(sr.ctx, sr.view) {
		if sr.ctx.Err() != nil {
			return
		}
		if cerr != nil {
			sr.enumFail(cerr)
			continue
		}
		if !sr.admit(c) {
			continue
		}
		if !sr.running {
			sr.r.setState(sr.name, console.StateRunning, "", 0, 0)
			sr.running = true
		}
		sr.progress.total.Add(sr.progress.units(c))
		select {
		case sr.queue <- c:
		case <-sr.ctx.Done():
			return
		}
	}
}

// admit rejects duplicate, completed or previously failed jobs. After a procedure abort it counts
// pending jobs as failed; after the budget is spent it defers them.
func (sr *procedureRun) admit(c Job) bool {
	r := sr.r
	stored := r.st.JobKey(c.Key)
	if _, dup := sr.all[stored]; dup {
		return false
	}
	if r.verify != nil {
		// A verify run performs each job it names once, completed or not, and no other.
		sr.all[stored] = struct{}{}
		return r.verify.claim(sr.name, stored)
	}
	if _, ok := sr.done[stored]; ok {
		if sr.keepAll {
			sr.all[stored] = struct{}{}
		}
		return false
	}
	admitted, keep := false, true
	switch {
	case r.hasFailed(sr.name, c.Key):
	case !sr.withinBudget(c):
		// A deferred key is kept only for redo and retirement, so a backlog far over the budget
		// is counted without being held, even after an abort.
		keep = sr.keepAll
	case sr.abortedEarlier(c.Key):
		sr.running = true
	default:
		admitted = true
	}
	if keep {
		sr.all[stored] = struct{}{}
	}
	return admitted
}

// withinBudget charges the job's cost or defers it when the budget is exhausted. An unbudgeted job
// is admitted without a charge.
func (sr *procedureRun) withinBudget(c Job) bool {
	if sr.budget == 0 || c.Unbudgeted {
		return true
	}
	cost := max(c.Cost, 1)
	if sr.deferredCost > 0 || (sr.spent > 0 && sr.spent+cost > sr.budget) {
		sr.deferredCost += cost
		return false
	}
	sr.spent += cost
	return true
}

// sweep finishes redo and retires obsolete jobs, returning whether records changed. It waits
// for successful enumeration, with no failed read through the pass's view: otherwise it could
// remove evidence for jobs that were never listed because of the error.
func (sr *procedureRun) sweep() (bool, error) {
	// A verify run lists only the jobs it names, so the rest would read as gone.
	if sr.enumFailed || sr.view.cache.readFailed.Load() || sr.r.verify != nil {
		return false, nil
	}
	r := sr.r
	swept := false
	if sr.redoPending {
		if err := r.st.Flush(); err != nil {
			return false, err
		}
		var err error
		if swept, err = r.st.FinishRedo(sr.name, sr.all); err != nil {
			return false, err
		}
	}
	// Only completed jobs have observations that may need retirement.
	if sr.retiring && sr.unlisted() {
		retired, err := r.st.Retire(sr.name, sr.all)
		if err != nil {
			return false, err
		}
		swept = swept || retired
	}
	return swept, nil
}

func (sr *procedureRun) unlisted() bool {
	for k := range sr.done {
		if _, ok := sr.all[k]; !ok {
			return true
		}
	}
	return false
}

// withRelayError makes a job's error name the relay problem recorded for it: err itself when it
// already carries one, and otherwise err beside it, or it alone when the job returned no error.
func withRelayError(err, relayErr error) error {
	switch {
	case err == nil:
		return relayErr
	case egress.IsRelayError(err) && !errors.Is(err, egress.ErrRelayNoIPv6): // that one is the job pending
		return err
	}
	return fmt.Errorf("%w; %w", err, relayErr)
}

// aborts reports whether err abandons the procedure's remaining jobs for this run: an
// ErrAbortProcedure, or a spent source allowance.
func aborts(err error) bool {
	return errors.Is(err, ErrAbortProcedure) || errors.Is(err, egress.ErrQuota)
}

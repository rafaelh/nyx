package run

import (
	"slices"
	"sync"

	"github.com/rafaelh/nyx/internal/recon/store"
)

// A verify run performs again only the jobs Config.Verify names, such as those behind one
// finding (nyx recon verify). It performs each once, even when it has completed, without charging
// the procedure's budget, and performs no other job. It refreshes nothing, sweeps nothing a job no
// longer lists, and leaves the refresh bookkeeping as the last run left it (store.StartRunKeeping),
// so the next plain run refreshes or continues as it would have. It keeps the egress policy it
// starts with, built from the records as they were, so it contacts only what the contact verdict
// allowed before it began. Its derivations, output and change log are those of any run.

// The outcomes of a job a verify run names.
const (
	// VerifyRechecked is a job performed again whose result replaced its earlier one.
	VerifyRechecked = "rechecked"
	// VerifyFailed is a job performed again that failed, or was answered with a bot challenge, so
	// its earlier result stands.
	VerifyFailed = "failed"
	// VerifyNotRun is a job not performed again: its procedure did not run, no longer lists it, or
	// the run ended first.
	VerifyNotRun = "not-run"
)

// VerifiedJob is the outcome of one job a verify run names.
type VerifiedJob struct {
	// Procedure and Key name the job, its key in the stored, redacted form.
	Procedure, Key string
	// Outcome is VerifyRechecked, VerifyFailed or VerifyNotRun.
	Outcome string
	// Reason says why a job failed or was not run; "" when it was rechecked.
	Reason string
}

// The reasons a job was not performed again that are not its procedure's own.
const (
	// ReasonNotListed is why a job its procedure no longer lists was not performed again.
	ReasonNotListed = "its procedure no longer lists it: what it checks is out of scope, or a setting changed its key"
	// reasonEnded is why a job the run did not reach was not performed again.
	reasonEnded = "the run ended before it was performed"
)

// verifying tracks the jobs of a verify run. Its methods do nothing on a nil receiver, which is
// every other run.
type verifying struct {
	mu     sync.Mutex
	order  []store.Observer
	jobs   map[store.Observer]*VerifiedJob
	listed map[store.Observer]bool // the jobs admitted in this run
	procs  map[string]bool
}

// newVerifying tracks jobs, or returns nil when there are none: a run that is not a verify run.
func newVerifying(jobs []store.Observer) *verifying {
	if len(jobs) == 0 {
		return nil
	}
	v := &verifying{jobs: map[store.Observer]*VerifiedJob{}, listed: map[store.Observer]bool{}, procs: map[string]bool{}}
	for _, j := range jobs {
		if _, dup := v.jobs[j]; dup {
			continue
		}
		v.order = append(v.order, j)
		v.jobs[j] = &VerifiedJob{Procedure: j.Procedure, Key: j.JobKey, Outcome: VerifyNotRun, Reason: reasonEnded}
		v.procs[j.Procedure] = true
	}
	return v
}

// runs reports whether procedure has a job the run performs again. Every procedure has one in a
// run that is not a verify run.
func (v *verifying) runs(procedure string) bool { return v == nil || v.procs[procedure] }

// claim reports whether the job of procedure with the stored key is one to perform again that
// has not yet been listed in this run, and marks it listed.
func (v *verifying) claim(procedure, stored string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	o := store.Observer{Procedure: procedure, JobKey: stored}
	j := v.jobs[o]
	if j == nil || v.listed[o] {
		return false
	}
	v.listed[o] = true
	return true
}

// set records the outcome of the job of procedure with the stored key.
func (v *verifying) set(procedure, stored, outcome, reason string) {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if j := v.jobs[store.Observer{Procedure: procedure, JobKey: stored}]; j != nil {
		j.Outcome, j.Reason = outcome, reason
	}
}

// notRun records reason as why the jobs of procedure not yet listed in this run were not
// performed again.
func (v *verifying) notRun(procedure, reason string) {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for o, j := range v.jobs {
		if o.Procedure == procedure && !v.listed[o] {
			j.Reason = reason
		}
	}
}

// list is the outcome of each job, in the order the run was given them.
func (v *verifying) list() []VerifiedJob {
	if v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]VerifiedJob, len(v.order))
	for i, o := range v.order {
		out[i] = *v.jobs[o]
	}
	return slices.Clip(out)
}

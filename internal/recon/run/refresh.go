package run

import "slices"

// A plain run of an engagement refreshes its earlier results: each procedure performs its jobs
// again when the run first reaches it, and the redo sweep then drops what they no longer find.
// A procedure is reset only when it runs, so the records of a skipped, gated or unreached
// procedure stay current. A run limited by --redo or --resume refreshes nothing else.
//
// A refresh lasts until a run finishes. An interrupted, timed-out or failed run leaves the run
// unfinished, and the next run continues it rather than starting again, so runs cut short by a
// deadline still converge. A procedure the last finished run left jobs for (deferred by its
// budget, or abandoned when its quota ran out) is not refreshed until it catches up, or every
// run would redo the same first slice of its backlog.

// refreshing reports whether this run carries out refreshes.
func (r *Runner) refreshing() bool { return r.cfg.Redo == "" && !r.cfg.Resume }

// startRun marks the run unfinished. Unless the last run did not finish or this run does not
// refresh, it also marks each procedure without a backlog as due a refresh.
func (r *Runner) startRun() error {
	unfinished, err := r.st.RunUnfinished()
	if err != nil {
		return err
	}
	var due []string
	if !unfinished && r.refreshing() {
		backlog, err := r.st.Backlog()
		if err != nil {
			return err
		}
		for _, s := range r.cfg.Procedures {
			if n := s.Name(); !slices.Contains(backlog, n) {
				due = append(due, n)
			}
		}
	}
	return r.st.StartRun(due)
}

// refresh resets s's completed jobs if s is due a refresh. A procedure whose source limits or
// charges for queries, which is one that takes a key, keeps the jobs it completed today.
func (r *Runner) refresh(s Procedure) error {
	if !r.refreshing() {
		return nil
	}
	name := s.Name()
	due, err := r.st.RefreshDue(name)
	if err != nil || !due {
		return err
	}
	before := ""
	if s.Describe().Key != "" {
		before = r.today()
	}
	return r.st.Refresh(name, before)
}

// backlog lists the procedures this run deferred or abandoned jobs for.
func (r *Runner) backlog() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, s := range r.cfg.Procedures {
		n := s.Name()
		if r.aborted[n] != nil || (r.stats[n] != nil && r.stats[n].deferred > 0) {
			out = append(out, n)
		}
	}
	return out
}

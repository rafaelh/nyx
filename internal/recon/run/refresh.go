package run

import (
	"slices"

	"github.com/rafaelh/nyx/internal/recon/store"
)

// A plain run of an engagement refreshes its earlier results: each procedure performs its jobs
// again when the run first reaches it, and the redo sweep then drops what they no longer find.
// A procedure is reset only when it runs, so the records of a skipped, gated or unreached
// procedure stay current. A run limited by --redo or --resume refreshes nothing else, and a
// procedure in the no_refresh setting is not refreshed: it keeps its completed jobs and does only
// new work, as under --resume, until --redo names it.
//
// A refresh lasts until a run finishes. An interrupted, timed-out or failed run leaves the run
// unfinished, and the next run continues it rather than starting again, so runs cut short by a
// deadline still converge. A procedure the last finished run left jobs for (deferred by its
// budget, or abandoned when its quota ran out) is not refreshed until it catches up, or every
// run would redo the same first slice of its backlog.

// refreshing reports whether this run carries out refreshes.
func (r *Runner) refreshing() bool { return r.cfg.Redo == "" && !r.cfg.Resume && r.verify == nil }

// startRun marks the run unfinished and records its start time and the ports and skip list it
// runs with, replacing the last run's info. Unless the last run did not finish or this run does not
// refresh, it also marks each procedure without a backlog as due a refresh. A verify run records
// only its start time and settings.
func (r *Runner) startRun() error {
	settings := store.RunSettings{Ports: r.cfg.Settings.Ports, Skip: r.cfg.Settings.Skip}
	if r.verify != nil {
		return r.st.StartRunKeeping(settings)
	}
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
	return r.st.StartRunWith(due, settings)
}

// finishRun records that the run finished and which procedures it left jobs for. A verify run
// records neither, leaving the refresh bookkeeping as the last run left it.
func (r *Runner) finishRun() error {
	if r.verify != nil {
		return nil
	}
	return r.st.FinishRun(r.backlog())
}

// refresh resets s's completed jobs if s is due a refresh. A procedure whose source limits or
// charges for queries, which is one that takes a key, keeps the jobs it completed today. A
// procedure in no_refresh keeps them all, and says so when it has any.
func (r *Runner) refresh(s Procedure) error {
	if !r.refreshing() {
		return nil
	}
	name := s.Name()
	due, err := r.st.RefreshDue(name)
	if err != nil || !due {
		return err
	}
	if slices.Contains(r.cfg.Settings.NoRefresh, name) {
		return r.keepEarlier(name)
	}
	before := ""
	if s.Describe().Key != "" {
		before = r.today()
	}
	return r.st.Refresh(name, before)
}

// keepEarlier clears name's refresh mark, keeping its completed jobs, and notes that it was not
// refreshed when it has any: a first run has nothing to keep.
func (r *Runner) keepEarlier(name string) error {
	kept, err := r.st.KeepEarlier(name)
	if err != nil || !kept {
		return err
	}
	r.emit("note", map[string]any{"name": name,
		"text": name + ": earlier results kept rather than refreshed (the no_refresh setting); --redo " + name + " performs it again"})
	return nil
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

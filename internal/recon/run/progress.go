package run

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultProgressEvery is how often the console shows a running procedure's progress when
// Config.ProgressEvery is zero. A procedure that finishes sooner shows none.
const DefaultProgressEvery = 30 * time.Second

// progress counts one procedure pass's work for its progress lines: the units of the jobs admitted
// so far and of the jobs, or parts of jobs, finished. listed is set once every job has been listed,
// so total is final.
type progress struct {
	total, done  atomic.Int64
	listed       atomic.Bool
	stop         chan struct{}
	wg           sync.WaitGroup
	every        time.Duration
	show         func(done, total int64, listed bool)
	reportsUnits bool // whether jobs count in units that Progress can report
}

// units is what job c counts towards the total: its cost in units, or one job.
func (p *progress) units(c Job) int64 {
	if p.reportsUnits {
		return int64(max(c.Cost, 0))
	}
	return 1
}

// start shows progress every p.every until finish.
func (p *progress) start() {
	p.stop = make(chan struct{})
	p.wg.Go(func() {
		t := time.NewTicker(p.every)
		defer t.Stop()
		for {
			select {
			case <-p.stop:
				return
			case <-t.C:
				if total := p.total.Load(); total > 0 {
					p.show(min(p.done.Load(), total), total, p.listed.Load())
				}
			}
		}
	})
}

// finish stops the progress lines and waits for the last to be shown.
func (p *progress) finish() {
	close(p.stop)
	p.wg.Wait()
}

// jobProgress is what one running job has reported with Progress.
type jobProgress struct {
	p        *progress
	reported atomic.Int64
}

// end counts what is left of job c as done, whether it succeeded, failed or was cancelled.
func (j *jobProgress) end(c Job) {
	if left := j.p.units(c) - j.reported.Load(); left > 0 {
		j.p.done.Add(left)
	}
}

type jobProgressKey struct{}

// Progress reports that the job running under ctx has finished n more units of its Cost, so the
// console's progress line moves during a long job. It counts only for a procedure whose
// Description names a Unit. Whatever a job has not reported counts when the job ends.
func Progress(ctx context.Context, n int) {
	j, ok := ctx.Value(jobProgressKey{}).(*jobProgress)
	if !ok || !j.p.reportsUnits || n <= 0 {
		return
	}
	j.reported.Add(int64(n))
	j.p.done.Add(int64(n))
}

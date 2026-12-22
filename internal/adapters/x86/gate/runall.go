package gate

import (
	"context"
	"sync"
)

// MaxJobs is the most compiles RunAll runs at once, whatever is asked for.
const MaxJobs = 4

// Result is the outcome of checking one function of a list.
type Result struct {
	// Function is the list entry that was checked.
	Function Function
	// Verdict is the comparison; meaningful only when Err is nil.
	Verdict Verdict
	// Err is a *CompileError, a *RefusedError, or another error for unusable arguments and files.
	Err error
}

// RunAll runs Check for every function of list, each against base (base.Function is replaced). At most jobs checks run at
// once: jobs below 1 means 1, and jobs above MaxJobs is cut to MaxJobs. The results are in list order.
func RunAll(ctx context.Context, base Config, list []Function, jobs int, run Runner) []Result {
	if jobs < 1 {
		jobs = 1
	}
	if jobs > MaxJobs {
		jobs = MaxJobs
	}
	results := make([]Result, len(list))
	slots := make(chan struct{}, jobs)
	var wg sync.WaitGroup
	for i, fn := range list {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			cfg := base
			cfg.Function = fn
			v, err := Check(ctx, cfg, run)
			results[i] = Result{Function: fn, Verdict: v, Err: err}
		}()
	}
	wg.Wait()
	return results
}

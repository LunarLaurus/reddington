package gate

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"reddington/internal/adapters/x86/object"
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
	size := batchSize(base)
	for at := 0; at < len(list); at += size {
		part := list[at:min(at+size, len(list))]
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			var built []*object.Object
			if size > 1 {
				built = prebuild(ctx, base, part, run)
			}
			for i, fn := range part {
				cfg := base
				cfg.Function = fn
				if built != nil {
					cfg.prebuilt = built[i]
				}
				v, err := Check(ctx, cfg, run)
				results[at+i] = Result{Function: fn, Verdict: v, Err: err}
			}
		}()
	}
	wg.Wait()
	agreeZeroBases(results)
	return results
}

// agreeZeroBases turns DIFFERENT every SAME result whose source puts a zero-filled segment at another base than a SAME
// result of the same source does. Every function of one source comes from the same object, so one segment has one place;
// zeros alone pin no address, and this is what does.
func agreeZeroBases(results []Result) {
	type key struct{ source, segment string }
	bases := map[key]map[uint32]bool{}
	for _, r := range results {
		if r.Err != nil || !r.Verdict.Same {
			continue
		}
		for seg, b := range r.Verdict.ZeroBases {
			k := key{r.Function.Source, seg}
			if bases[k] == nil {
				bases[k] = map[uint32]bool{}
			}
			bases[k][b] = true
		}
	}
	for i, r := range results {
		if r.Err != nil || !r.Verdict.Same {
			continue
		}
		for seg := range r.Verdict.ZeroBases {
			if found := bases[key{r.Function.Source, seg}]; len(found) > 1 {
				results[i].Verdict.Same = false
				results[i].Verdict.Distance = &Distance{Bases: 1} // the bytes are equal and the gate still refuses
				results[i].Verdict.Reason = fmt.Sprintf("the functions of %s put segment %s at %d different addresses (%s)",
					r.Function.Source, seg, len(found), describeAddresses(found))
				break
			}
		}
	}
}

// describeAddresses writes a set of addresses in increasing order.
func describeAddresses(set map[uint32]bool) string {
	list := make([]uint32, 0, len(set))
	for a := range set {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })
	parts := make([]string, len(list))
	for i, a := range list {
		parts[i] = fmt.Sprintf("0x%08x", a)
	}
	return strings.Join(parts, ", ")
}

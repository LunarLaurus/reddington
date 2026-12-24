package landing

import (
	"context"
	"errors"
	"sort"
	"strings"
)

// badUnit is a unit that broke the check on its own, and the public reason.
type badUnit struct {
	unit   Unit
	reason string
}

// evaluator says whether a set of units passes the check. A set that does not pass reports the tool that failed. An error is
// a failure to find out, never a verdict.
type evaluator func(ctx context.Context, set []Unit) (green bool, red *RedError, err error)

// bisect splits a set that is red until every red part is one unit. A set that passes goes to good whole. The halves are cut
// by position in address order, so a rerun cuts in the same places. The caller checks the union of good, because two parts
// can pass alone and fail together.
func (l *lander) bisect(ctx context.Context, units []Unit, eval evaluator) (good []Unit, bad []badUnit, err error) {
	var walk func(set []Unit) error
	walk = func(set []Unit) error {
		if len(set) == 0 {
			return nil
		}
		green, red, err := eval(ctx, set)
		if err != nil {
			return err
		}
		if green {
			good = append(good, set...)
			return nil
		}
		if len(set) == 1 {
			bad = append(bad, badUnit{unit: set[0], reason: RefusalReason(red)})
			return nil
		}
		mid := len(set) / 2
		if err := walk(set[:mid]); err != nil {
			return err
		}
		return walk(set[mid:])
	}
	if err := walk(units); err != nil {
		return nil, nil, err
	}
	sort.Slice(good, func(i, j int) bool { return good[i].Lowest() < good[j].Lowest() })
	sort.Slice(bad, func(i, j int) bool { return bad[i].unit.Lowest() < bad[j].unit.Lowest() })
	return good, bad, nil
}

// localGreen runs the project's own tools on the base plus the set, in the working copy, and commits it as a real landing
// would, so the checks that read history see the commit. It is the check before anything is pushed.
func (l *lander) localGreen(ctx context.Context, set []Unit) (bool, *RedError, error) {
	if err := l.d.Repo.Reset(ctx, l.base); err != nil {
		return false, nil, err
	}
	return l.settle(ctx, set)
}

// settle materializes a set on the current tree and runs the checks. A red tool is a verdict; anything else is an error.
func (l *lander) settle(ctx context.Context, set []Unit) (bool, *RedError, error) {
	if _, err := l.materialize(ctx, set); err != nil {
		return l.redOrError(err)
	}
	if err := l.runChecks(ctx); err != nil {
		return l.redOrError(err)
	}
	return true, nil, nil
}

func (l *lander) redOrError(err error) (bool, *RedError, error) {
	var red *RedError
	if errors.As(err, &red) {
		l.noteRed(red)
		return false, red, nil
	}
	return false, nil, err
}

// key names a set of units by its files, for remembering what was tried.
func key(set []Unit) string {
	names := make([]string, 0, len(set))
	for _, u := range set {
		names = append(names, u.File)
	}
	sort.Strings(names)
	return strings.Join(names, "\x00")
}

// noteRed tells the operator's own log which tool was red and what it printed. The output may hold paths, so it goes to
// Deps.Log only, never into a report, a pull request, a comment or the ledger.
func (l *lander) noteRed(red *RedError) {
	if l.d.Log == nil || red == nil {
		return
	}
	lines := strings.Split(strings.TrimRight(red.Output, "\r\n"), "\n")
	if len(lines) > 30 {
		lines = lines[len(lines)-30:]
	}
	l.d.Log("the check is red: " + red.Command + "\n" + strings.Join(lines, "\n"))
}

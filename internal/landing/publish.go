package landing

import (
	"context"
	"fmt"
	"strings"
	"time"

	"reddington/internal/attribution"
	"reddington/internal/prbot"
)

// forgeCheck is the name a refusal gives when the forge's own check, not a local tool, found the fault.
const forgeCheck = "the forge check"

// publish pushes the branch, opens the pull request, waits for the forge's check and merges. A red check is bisected by new
// commits on the same branch, and the function that breaks it is recorded as refused.
func (l *lander) publish(ctx context.Context, good []Unit, refusals []Refusal) error {
	opts := l.text(good)
	if err := l.d.Repo.Push(ctx, l.report.Branch); err != nil {
		return err
	}
	head, err := l.d.Repo.Head(ctx)
	if err != nil {
		return err
	}
	l.report.HeadSHA = head
	subject, err := attribution.LandingSubject(opts)
	if err != nil {
		return err
	}
	body, err := attribution.LandingBody(opts)
	if err != nil {
		return err
	}
	pr, err := l.d.Creator.Create(ctx, prbot.CreateOptions{Repo: l.o.Project.Repo, Base: l.d.Repo.Base, Head: l.report.Branch,
		Title: subject, Body: body, Contributor: l.o.Credit.Login})
	if err != nil {
		return err
	}
	l.report.PRNumber, l.report.PRURL = pr.Number, pr.URL
	// Before the check is awaited and before any merge: a pull request must never be merged without its labels.
	if err := l.d.Forge.AddLabels(ctx, l.o.Project.Repo, pr.Number, l.o.Labels); err != nil {
		return err
	}

	state, err := l.waitCheck(ctx, head)
	if err != nil {
		return err
	}
	title := subject
	if state == prbot.CheckFailure {
		var final []Unit
		var remoteBad []badUnit
		final, remoteBad, head, err = l.bisectRemote(ctx, good)
		if err != nil {
			return err
		}
		l.report.HeadSHA = head
		more := l.refusals(remoteBad)
		refusals = append(refusals, more...)
		l.report.Refused = refusals
		l.report.Landed = l.landed(final, l.gaps)
		if title, err = attribution.LandingSubject(l.text(final)); err != nil {
			return err
		}
	}
	if err := l.record(ctx, refusals); err != nil {
		return err
	}
	if len(refusals) > 0 {
		if err := l.d.Forge.Comment(ctx, l.o.Project.Repo, pr.Number, commentFor(refusals)); err != nil {
			return err
		}
	}
	if err := l.d.Forge.Merge(ctx, l.o.Project.Repo, pr.Number, head, title); err != nil {
		return err
	}
	l.report.Merged = true
	return l.reportBase(ctx, head)
}

// reportBase tells the coordinator the merge commit of the landing, when the ledger can be told. The pull request is merged
// whatever happens here, so a failure is an error of its own that says so. It is also not lost: the coordinator moves its base
// to any later descendant of its current base, so the merge commit of the next landing carries this one with it.
func (l *lander) reportBase(ctx context.Context, head string) error {
	sink, ok := l.d.Ledger.(BaseSink)
	if !ok {
		return nil
	}
	commit, err := l.d.Repo.MergeCommit(ctx, l.base, head)
	if err == nil {
		l.report.MergeCommit = commit
		err = sink.ReportBase(ctx, commit)
	}
	if err != nil {
		l.report.BaseError = err.Error()
		return fmt.Errorf("landing: the pull request is merged, but the coordinator's base commit was not moved: %w", err)
	}
	return nil
}

// commentFor says which functions were left out. It names functions and a tool, never a path or an output.
func commentFor(refusals []Refusal) string {
	var b strings.Builder
	b.WriteString("Left out of this pull request because they break the project's check, and recorded as refused:\n\n")
	for _, r := range refusals {
		fmt.Fprintf(&b, "- %s (%s)\n", r.Name, r.Reason)
	}
	return b.String()
}

// waitCheck polls the forge's check for sha until it is no longer pending. The timeout counts the waits between polls.
func (l *lander) waitCheck(ctx context.Context, sha string) (prbot.CheckState, error) {
	var waited time.Duration
	for {
		state, err := l.d.Forge.CheckState(ctx, l.o.Project.Repo, sha, l.o.Project.CheckName)
		if err != nil {
			return prbot.CheckPending, err
		}
		if state != prbot.CheckPending {
			return state, nil
		}
		if waited >= l.o.Timeout {
			return prbot.CheckPending, ErrCheckTimeout
		}
		if err := l.d.Sleep(ctx, l.o.Poll); err != nil {
			return prbot.CheckPending, err
		}
		waited += l.o.Poll
	}
}

// bisectRemote finds the units the forge's check does not accept, by pushing one new commit per trial on the branch and
// waiting for the check of each. A trial sets the tree to the base plus the trial's units, so the branch only grows. It
// returns the units that pass, the ones that do not, and the head that holds exactly the passing set.
func (l *lander) bisectRemote(ctx context.Context, units []Unit) (good []Unit, bad []badUnit, head string, err error) {
	// A check that is not green on the base proves nothing about the functions.
	state, err := l.waitCheck(ctx, l.base)
	if err != nil {
		return nil, nil, "", err
	}
	if state != prbot.CheckSuccess {
		return nil, nil, "", ErrBaseRedOnForge
	}
	tried := map[string]bool{key(units): false} // the whole set is the head that was just found red
	last := ""
	trial := func(ctx context.Context, set []Unit) (bool, *RedError, error) {
		if ok, seen := tried[key(set)]; seen {
			return ok, &RedError{Command: forgeCheck}, nil
		}
		if err := l.d.Repo.ReplaceTree(ctx, l.base); err != nil {
			return false, nil, err
		}
		green, red, err := l.settle(ctx, set)
		if err != nil {
			return false, nil, err
		}
		if !green {
			return false, nil, fmt.Errorf("landing: the project's own check is red in a retry (%s) after it passed before the push", red.Command)
		}
		if err := l.d.Repo.Push(ctx, l.report.Branch); err != nil {
			return false, nil, err
		}
		sha, err := l.d.Repo.Head(ctx)
		if err != nil {
			return false, nil, err
		}
		state, err := l.waitCheck(ctx, sha)
		if err != nil {
			return false, nil, err
		}
		tried[key(set)] = state == prbot.CheckSuccess
		last = key(set)
		return state == prbot.CheckSuccess, &RedError{Command: forgeCheck}, nil
	}
	good, bad, err = l.bisect(ctx, units, trial)
	if err != nil {
		return nil, nil, "", err
	}
	if len(good) == 0 {
		return nil, nil, "", ErrNothingGreen
	}
	if last != key(good) {
		// The branch's tip holds some other trial: make the tip hold the passing set, and wait for its check.
		if err := l.d.Repo.ReplaceTree(ctx, l.base); err != nil {
			return nil, nil, "", err
		}
		green, _, err := l.settle(ctx, good)
		if err != nil {
			return nil, nil, "", err
		}
		if !green {
			return nil, nil, "", ErrJointFailure
		}
		if err := l.d.Repo.Push(ctx, l.report.Branch); err != nil {
			return nil, nil, "", err
		}
		sha, err := l.d.Repo.Head(ctx)
		if err != nil {
			return nil, nil, "", err
		}
		state, err := l.waitCheck(ctx, sha)
		if err != nil {
			return nil, nil, "", err
		}
		if state != prbot.CheckSuccess {
			return nil, nil, "", fmt.Errorf("%w: the units that passed one by one fail together on the forge", ErrJointFailure)
		}
	}
	head, err = l.d.Repo.Head(ctx)
	if err != nil {
		return nil, nil, "", err
	}
	return good, bad, head, nil
}

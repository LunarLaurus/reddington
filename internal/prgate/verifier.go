package prgate

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"reddington/internal/prbot"
	"reddington/internal/repoclone"
)

// Forge is what the verifier asks of GitHub. *prbot.Host is one.
type Forge interface {
	OpenPulls(ctx context.Context, repo string) ([]prbot.Pull, error)
	SetStatus(ctx context.Context, repo, sha, statusContext, state, description string) error
	Comment(ctx context.Context, repo string, number int, body string) error
	AddLabels(ctx context.Context, repo string, number int, names []string) error
}

// Verifier answers one project's pull requests.
type Verifier struct {
	Forge Forge
	Clone *repoclone.Clone
	Gater Gater
	// Target is the program on this host. A first source for an open function is held to the size its bytes show.
	Target string
	// Score ranks two answers for one function. Nil means LaneScorer.
	Score Scorer
	// Repo is owner/repo and Branch the branch a pull request must be against.
	Repo, Branch string
	Lists        Lists
	// StatePath is the state file.
	StatePath string
	// Real posts the status, the comment and the label. Without it the run is a dry run: it posts nothing and writes no
	// state.
	Real bool
	// Log receives one line for each thing the operator should see.
	Log func(string)
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// Report is the answer for one pull request.
type Report struct {
	Number  int    `json:"number"`
	Head    string `json:"head"`
	Author  string `json:"author"`
	State   string `json:"state"`
	Status  string `json:"status"`
	Label   string `json:"label"`
	Comment string `json:"comment"`
	Posted  bool   `json:"posted"`
}

// Evaluate gates the head commit against the base commit, both held by the clone.
func (v *Verifier) Evaluate(ctx context.Context, base, head string) (Decision, error) {
	job, err := v.gather(ctx, base, head)
	if err != nil {
		return Decision{}, err
	}
	return v.decide(ctx, job)
}

// gather is Gather with the open sizes checked against the target.
func (v *Verifier) gather(ctx context.Context, base, head string) (*Job, error) {
	job, err := Gather(ctx, v.Clone, base, head, v.Lists)
	if err != nil {
		return nil, err
	}
	if err := job.checkSizes(v.Target); err != nil {
		return nil, err
	}
	return job, nil
}

func (v *Verifier) decide(ctx context.Context, job *Job) (Decision, error) {
	if len(job.Refusals) > 0 {
		return Decision{Refusals: job.Refusals}, nil
	}
	score := v.Score
	if score == nil {
		score = LaneScorer{}
	}
	before, err := v.Gater.Gate(ctx, job.Base, job.BaseList, job.Symbols)
	if err != nil {
		return Decision{}, err
	}
	after, err := v.Gater.Gate(ctx, job.Head, job.HeadList, job.Symbols)
	if err != nil {
		return Decision{}, err
	}
	if len(before) != len(job.BaseList) || len(after) != len(job.HeadList) {
		return Decision{}, errors.New("prgate: the gate did not answer for every function")
	}
	// A matched function of the base branch that the gate cannot even compile means this host, or the base branch, is
	// broken. Judging against it would hide a loss, so nothing is answered until the operator has looked.
	old, fresh := byName(before), byName(after)
	for _, c := range job.Claims {
		if r, ok := old[c.Name]; ok && c.BaseState == stateMatch && (r.Verdict == "COMPILE-FAILED" || r.Verdict == "ERROR") {
			return Decision{}, fmt.Errorf("prgate: the gate cannot compile %s of the base branch, which is matched there", c.Name)
		}
	}
	claims := job.Claims
	for i := range claims {
		if r, ok := old[claims[i].Name]; ok {
			claims[i].Base = &r
		}
		if r, ok := fresh[claims[i].Name]; ok {
			claims[i].Head = &r
		}
	}
	return Decide(claims, score), nil
}

func byName(rows []Row) map[string]Row {
	out := make(map[string]Row, len(rows))
	for _, r := range rows {
		out[r.Name] = r
	}
	return out
}

// Poll answers every open pull request against the branch whose head has not been answered yet. A pull request that
// cannot be gated is reported in the error and tried again next time; the others are still answered.
func (v *Verifier) Poll(ctx context.Context) ([]Report, error) {
	state, err := LoadState(v.StatePath)
	if err != nil {
		return nil, err
	}
	if err := v.Clone.Fetch(ctx); err != nil {
		return nil, err
	}
	base, err := v.Clone.BranchHead(ctx, v.Branch)
	if err != nil {
		return nil, err
	}
	pulls, err := v.Forge.OpenPulls(ctx, v.Repo)
	if err != nil {
		return nil, err
	}
	var reports []Report
	var failures []error
	for _, pull := range pulls {
		key := strconv.Itoa(pull.Number)
		if pull.Base != v.Branch || state.Done[key] == pull.Head || state.Done[key] == v.limited(pull.Head) {
			continue
		}
		// A block made while this poll runs holds from the next pull request on.
		if err := state.takeBlocks(v.StatePath); err != nil {
			return reports, err
		}
		report, done, err := v.answer(ctx, state, base, pull)
		if err != nil {
			failures = append(failures, fmt.Errorf("pull request %d: %w", pull.Number, err))
			continue
		}
		reports = append(reports, report)
		if v.Real {
			state.Done[key] = done
			if err := state.saveKeepingBlocks(v.StatePath); err != nil {
				return reports, err
			}
		}
	}
	return reports, errors.Join(failures...)
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// limited is what Done holds for a head that waits for another day.
func (v *Verifier) limited(head string) string {
	return head + " over the limit " + v.now().UTC().Format("2006-01-02")
}

func (v *Verifier) answer(ctx context.Context, state *State, base string, pull prbot.Pull) (Report, string, error) {
	done := pull.Head
	author := state.Author(pull.Author)
	var decision Decision
	if author.Blocked {
		decision = Decision{Refusals: []string{"the operator has blocked this author"}}
	} else {
		if err := v.Clone.FetchPull(ctx, pull.Number); err != nil {
			return Report{}, "", err
		}
		job, err := v.gather(ctx, base, pull.Head)
		if err != nil {
			return Report{}, "", err
		}
		if len(job.Refusals) == 0 && !author.Admit(job.Digests, v.now()) {
			decision = Decision{Refusals: []string{fmt.Sprintf(
				"the daily limit of %d functions for this author is reached; push again or wait for the next day", author.Limit())}}
			done = v.limited(pull.Head)
		} else {
			decision, err = v.decide(ctx, job)
			// A source that keeps the gate busy past its limit is answered, or it would be run again at every poll.
			if errors.Is(err, ErrGateTimeout) {
				decision, err = Decision{Refusals: []string{
					"the gate did not finish within its time limit; push again, or ask the operator to raise the limit"}}, nil
			}
			if err != nil {
				return Report{}, "", err
			}
		}
	}
	if decision.Passed {
		author.Credit(decision.Findings)
	}
	status, description := decision.Status()
	report := Report{Number: pull.Number, Head: pull.Head, Author: pull.Author, State: status, Status: description,
		Label: decision.Label(), Comment: decision.Comment(pull.Head)}
	if !v.Real {
		return report, done, nil
	}
	if err := v.Forge.SetStatus(ctx, v.Repo, pull.Head, StatusContext, status, description); err != nil {
		return Report{}, "", err
	}
	if err := v.Forge.Comment(ctx, v.Repo, pull.Number, report.Comment); err != nil {
		return Report{}, "", err
	}
	// The status is what gates; a missing label does not undo it.
	if err := v.Forge.AddLabels(ctx, v.Repo, pull.Number, []string{report.Label}); err != nil && v.Log != nil {
		v.Log(fmt.Sprintf("pull request %d: label not added: %v", pull.Number, err))
	}
	report.Posted = true
	return report, done, nil
}

package prgate

import "sort"

// The header states.
const (
	stateMatch = "MATCH"
	stateOpen  = "OPEN"
	stateStub  = "STUB"
)

// Claim is one function of a pull request: what the base branch and the head declare for it and what the gate answered
// for each. A nil Base means the base branch has no source to gate.
type Claim struct {
	Name                 string
	Address              uint32
	BaseState, HeadState string
	Base, Head           *Row
	// Changed says that the pull request changes the source that declares the function, or moves it to another file.
	Changed bool
}

// Outcome is what a claim does to the project.
type Outcome int

// The outcomes. Only a gain lets a pull request pass, and one refusal stops it.
const (
	OutcomeSame Outcome = iota
	OutcomeGain
	OutcomeRefused
)

// Finding is one judged function. Why is a fixed phrase of this package: nothing the contributor or the compiler wrote.
type Finding struct {
	Claim   Claim
	Outcome Outcome
	Why     string
}

// Judge decides one claim.
func Judge(c Claim, score Scorer) Finding {
	refuse := func(why string) Finding { return Finding{c, OutcomeRefused, why} }
	same := func(why string) Finding { return Finding{c, OutcomeSame, why} }
	gain := func(why string) Finding { return Finding{c, OutcomeGain, why} }

	scoredBefore := c.BaseState == stateMatch || c.BaseState == stateOpen
	switch c.HeadState {
	case "":
		if scoredBefore {
			return refuse("its header was removed, so the source of the base branch is lost")
		}
		return same("not declared")
	case stateStub:
		if scoredBefore {
			return refuse("a scored source was turned into a stub")
		}
		return same("a stub has no score")
	}
	if c.Head == nil {
		return refuse("the gate gave no answer")
	}
	head := *c.Head
	baseScored := c.Base != nil && score.Scored(*c.Base)
	baseSame := c.Base != nil && c.Base.Verdict == verdictSame
	// A function the pull request does not touch, answering as it did on the base branch, is not held against it.
	untouched := !c.Changed && c.BaseState == c.HeadState && c.Base != nil && c.Base.Verdict == head.Verdict &&
		c.Base.Distance == head.Distance && c.Base.Masked == head.Masked && c.Base.Resolved == head.Resolved

	switch {
	case baseSame && head.Verdict != verdictSame:
		return refuse("a matched function is lost")
	case untouched:
		return same("as on the base branch")
	case c.HeadState == stateMatch && head.Verdict != verdictSame:
		return refuse("the header says MATCH and the gate does not say SAME")
	case !score.Scored(head) && head.Verdict == verdictDifferent:
		return refuse("the gate's score line is not one the verifier reads")
	case !score.Scored(head):
		return refuse("the source does not compile or the gate refuses it")
	case !baseScored:
		return gain("first scored source")
	}
	switch n := score.Compare(head, *c.Base); {
	case n < 0:
		return refuse("the score is worse than on the base branch")
	case n > 0:
		return gain("closer than on the base branch")
	}
	return same("the score is as on the base branch")
}

// Decision is the answer for a whole pull request.
type Decision struct {
	Passed bool
	// NeedsOperator says that nothing is wrong and nothing is gained: a change of taste, which waits for the operator.
	NeedsOperator bool
	// Refusals are reasons that hold for the pull request as a whole, such as a forbidden file. Fixed phrases, with a
	// validated path at most.
	Refusals []string
	Findings []Finding
}

// Decide judges every claim. A pull request passes when nothing refuses it and at least one function is a gain.
func Decide(claims []Claim, score Scorer) Decision {
	var d Decision
	gains, refused := 0, 0
	for _, c := range claims {
		f := Judge(c, score)
		switch f.Outcome {
		case OutcomeGain:
			gains++
		case OutcomeRefused:
			refused++
		}
		d.Findings = append(d.Findings, f)
	}
	sort.SliceStable(d.Findings, func(i, j int) bool { return d.Findings[i].Claim.Address < d.Findings[j].Claim.Address })
	d.Passed = refused == 0 && gains > 0
	d.NeedsOperator = refused == 0 && gains == 0
	return d
}

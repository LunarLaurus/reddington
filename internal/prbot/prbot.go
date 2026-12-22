// Package prbot prepares attributed PR bodies, but only for work that has
// passed the authoritative gate. It holds no credentials and never opens a PR
// itself; that is done by a separate, server-side step using public identity data.
package prbot

import (
	"errors"
	"fmt"

	"reddington/internal/attribution"
	"reddington/internal/verify"
)

// Verifier is the authoritative gate dependency.
type Verifier interface {
	Verify(in verify.Input) (verify.Verdict, error)
}

// Preparer turns a verified result into an attributed PR body.
type Preparer struct {
	verifier Verifier
}

// New creates a Preparer. A nil verifier is rejected at prepare time.
func New(v Verifier) *Preparer {
	return &Preparer{verifier: v}
}

// Prepare verifies the submitted work and renders the PR body. It refuses
// unclaimed work, failed verification and invalid contributor identity.
func (p *Preparer) Prepare(in verify.Input, identity attribution.Identity) (string, error) {
	if p == nil || p.verifier == nil {
		return "", errors.New("prbot: no verifier")
	}
	if !in.ContributorMatch {
		return "", errors.New("prbot: no claimed match to prepare")
	}
	verdict, err := p.verifier.Verify(in)
	if err != nil {
		return "", fmt.Errorf("prbot: verification error: %w", err)
	}
	if !verdict.Accepted {
		return "", fmt.Errorf("prbot: match not verified: %s", verdict.Reason)
	}
	if err := identity.Validate(); err != nil {
		return "", fmt.Errorf("prbot: %w", err)
	}
	return attribution.PRBody(attribution.PROptions{
		ProjectID:    in.ProjectID,
		ConfigHash:   in.ConfigHash,
		JobKey:       in.JobKey,
		Rows:         1,
		Contributors: []attribution.Identity{identity},
	})
}

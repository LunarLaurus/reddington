package prbot

import (
	"context"
	"fmt"

	"reddington/internal/attribution"
	"reddington/internal/verify"
)

// Publish is the only path that opens a PR for contributed work. It prepares an
// attributed body through the authoritative gate first; a failed verification,
// unclaimed work or an invalid identity means no PR is created at all.
func Publish(
	ctx context.Context,
	preparer *Preparer,
	creator PRCreator,
	in verify.Input,
	identity attribution.Identity,
	opts CreateOptions,
) (CreateResult, error) {
	if preparer == nil || creator == nil {
		return CreateResult{}, fmt.Errorf("prbot: preparer and creator are required")
	}
	body, err := preparer.Prepare(in, identity)
	if err != nil {
		return CreateResult{}, err
	}
	opts.Body = body
	result, err := creator.Create(ctx, opts)
	if err != nil {
		return CreateResult{}, fmt.Errorf("prbot: create PR: %w", err)
	}
	return result, nil
}

package prbot

import (
	"context"
	"errors"
	"fmt"
)

// DryRunBaseURL is the non-routable URL DryRunCreator advertises. It makes a
// preview unmistakably different from a real PR URL.
const DryRunBaseURL = "https://dry-run.invalid"

// DryRunCreator previews a PR without any network call. It validates exactly
// the same inputs as HTTPCreator and always returns the same deterministic
// result for the same options.
type DryRunCreator struct{}

func (DryRunCreator) Create(ctx context.Context, opts CreateOptions) (CreateResult, error) {
	if ctx == nil {
		return CreateResult{}, errors.New("prbot: nil context")
	}
	if err := ctx.Err(); err != nil {
		return CreateResult{}, fmt.Errorf("prbot: dry run canceled: %w", err)
	}
	owner, repo, err := validateCreateOptions(opts)
	if err != nil {
		return CreateResult{}, err
	}
	return CreateResult{
		URL:    fmt.Sprintf("%s/repos/%s/%s/pulls/1", DryRunBaseURL, owner, repo),
		Number: 1,
	}, nil
}

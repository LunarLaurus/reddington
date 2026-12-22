// Package prbot opens attributed pull requests for verified work. Credentials
// are supplied at runtime from a Keyring; they are never read from files or
// the environment, and never enter a PR body, result or error.
package prbot

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// PRCreator opens a pull request. Implementations must fail closed on invalid
// input and never expose the runtime token in a result or error.
type PRCreator interface {
	Create(ctx context.Context, opts CreateOptions) (CreateResult, error)
}

// CreateOptions describes the PR to open. Repo is "owner/repo". Contributor is
// an optional public login: it is metadata only and is not sent as a REST
// field, because attribution belongs in Body.
type CreateOptions struct {
	Repo        string
	Base        string
	Head        string
	Title       string
	Body        string
	Contributor string
}

// CreateResult is the public pull request reference returned by the host.
type CreateResult struct {
	URL    string `json:"html_url"`
	Number int    `json:"number"`
}

// validateCreateOptions checks every field that reaches a URL or a header.
// It returns the split owner and repo so callers cannot disagree about how a
// repository identifier was parsed.
func validateCreateOptions(opts CreateOptions) (owner, repo string, err error) {
	if strings.Count(opts.Repo, "/") != 1 {
		return "", "", errors.New("prbot: repo must be owner/repo")
	}
	parts := strings.Split(opts.Repo, "/")
	owner, repo = parts[0], parts[1]
	for field, value := range map[string]string{"owner": owner, "repo": repo} {
		if !validRepoPart(value) {
			return "", "", fmt.Errorf("prbot: invalid %s in repo", field)
		}
	}
	for field, value := range map[string]string{
		"base": opts.Base, "head": opts.Head, "title": opts.Title,
	} {
		if strings.TrimSpace(value) == "" {
			return "", "", fmt.Errorf("prbot: %s required", field)
		}
		if err := validateNoControl(field, value); err != nil {
			return "", "", err
		}
	}
	if err := validateNoControl("contributor", opts.Contributor); err != nil {
		return "", "", err
	}
	return owner, repo, nil
}

func validRepoPart(part string) bool {
	if part == "" || part == "." || part == ".." {
		return false
	}
	for _, r := range part {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') &&
			(r < '0' || r > '9') && r != '.' && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

func validateNoControl(field, value string) error {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("prbot: control character in %s", field)
		}
	}
	return nil
}

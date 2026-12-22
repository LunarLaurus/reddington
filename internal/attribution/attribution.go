// Package attribution formats PR attribution from public identity data only.
// Tokens and credentials never enter this package or its output.
package attribution

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Identity is public contributor data: name, email and optional git login.
type Identity struct {
	Name  string `json:"name"`
	Email string `json:"email"`
	Login string `json:"login"`
}

// Validate rejects empty fields, control characters and header-injection
// attempts. It never inspects credentials because none are accepted.
func (i Identity) Validate() error {
	if strings.TrimSpace(i.Name) == "" {
		return errors.New("contributor name required")
	}
	if strings.TrimSpace(i.Email) == "" {
		return errors.New("contributor email required")
	}
	if !strings.Contains(i.Email, "@") {
		return errors.New("invalid contributor email")
	}
	for _, field := range []string{i.Name, i.Email, i.Login} {
		for _, r := range field {
			if r < 0x20 || r == 0x7f {
				return errors.New("control character in contributor identity")
			}
		}
	}
	if strings.ContainsAny(i.Name, "<>\n\r") || strings.ContainsAny(i.Email, "<>\n\r") {
		return errors.New("header injection in contributor identity")
	}
	return nil
}

// CoAuthorLine returns the git trailer for one validated identity.
func CoAuthorLine(i Identity) (string, error) {
	if err := i.Validate(); err != nil {
		return "", err
	}
	return fmt.Sprintf("Co-authored-by: %s <%s>", strings.TrimSpace(i.Name), strings.TrimSpace(i.Email)), nil
}

// PROptions is the provenance needed to render a PR body.
type PROptions struct {
	ProjectID    string
	ConfigHash   string
	JobKey       string
	Rows         int
	Contributors []Identity
}

// PRBody renders a deterministic, deduplicated PR body with sorted co-authors.
func PRBody(opts PROptions) (string, error) {
	if strings.TrimSpace(opts.ProjectID) == "" {
		return "", errors.New("project id required")
	}
	seen := make(map[string]bool)
	var lines []string
	for _, c := range opts.Contributors {
		key := strings.ToLower(c.Email + "|" + c.Name)
		if seen[key] {
			continue
		}
		seen[key] = true
		line, err := CoAuthorLine(c)
		if err != nil {
			return "", err
		}
		lines = append(lines, line)
	}
	sort.Strings(lines)
	var b strings.Builder
	fmt.Fprintf(&b, "Reddington verified contribution for %s\n\n", opts.ProjectID)
	if opts.ConfigHash != "" {
		fmt.Fprintf(&b, "- Config hash: %s\n", opts.ConfigHash)
	}
	if opts.JobKey != "" {
		fmt.Fprintf(&b, "- Job key: %s\n", opts.JobKey)
	}
	fmt.Fprintf(&b, "- Verified result rows: %d\n", opts.Rows)
	if len(lines) > 0 {
		b.WriteString("\n")
		b.WriteString(strings.Join(lines, "\n"))
		b.WriteString("\n")
	}
	return b.String(), nil
}

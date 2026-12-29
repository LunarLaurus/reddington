package prbot

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Pull is one open pull request. Author is the forge's login of who opened it, never a name a commit claims.
type Pull struct {
	Number int
	Head   string
	Base   string
	Author string
}

const (
	pullPage  = 20
	pullPages = 25
)

// OpenPulls lists the open pull requests of repo, drafts included.
func (h *Host) OpenPulls(ctx context.Context, repo string) ([]Pull, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return nil, err
	}
	var pulls []Pull
	for page := 1; page <= pullPages; page++ {
		endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls?state=open&per_page=%d&limit=%d&page=%d", h.baseURL,
			url.PathEscape(owner), url.PathEscape(name), pullPage, pullPage, page)
		var out []struct {
			Number int `json:"number"`
			Head   struct {
				SHA string `json:"sha"`
			} `json:"head"`
			Base struct {
				Ref string `json:"ref"`
			} `json:"base"`
			User struct {
				Login string `json:"login"`
			} `json:"user"`
		}
		if err := h.do(ctx, http.MethodGet, endpoint, nil, "list pull requests", &out); err != nil {
			return nil, err
		}
		for _, p := range out {
			// A login such as "renovate[bot]" is not a plain name; it is kept as far as it is printable.
			login := strings.TrimSuffix(p.User.Login, "[bot]")
			if p.Number <= 0 || !shaPattern.MatchString(p.Head.SHA) || !validRepoPart(login) {
				continue
			}
			pulls = append(pulls, Pull{Number: p.Number, Head: p.Head.SHA, Base: p.Base.Ref, Author: p.User.Login})
		}
		if len(out) < pullPage {
			break
		}
	}
	return pulls, nil
}

// SetStatus posts a commit status. state is "success" or "failure".
func (h *Host) SetStatus(ctx context.Context, repo, sha, statusContext, state, description string) error {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return err
	}
	if !shaPattern.MatchString(sha) {
		return errors.New("prbot: sha must be a full lower-case commit id")
	}
	if state != "success" && state != "failure" {
		return errors.New("prbot: state must be success or failure")
	}
	if strings.TrimSpace(statusContext) == "" {
		return errors.New("prbot: status context required")
	}
	if len(description) > 140 {
		description = description[:140]
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/statuses/%s", h.baseURL, url.PathEscape(owner), url.PathEscape(name), sha)
	return h.do(ctx, http.MethodPost, endpoint,
		map[string]any{"state": state, "context": statusContext, "description": description}, "set commit status", nil)
}

package prbot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// The forges a Host speaks to. Both take the same pull request and comment calls as HTTPCreator; they differ in how a merge
// is asked for and in where the result of an Actions job is reported.
const (
	ForgeGitHub = "github"
	ForgeGitea  = "gitea"
)

// CheckState is what a forge says about one named check of one commit.
type CheckState int

// The three answers. A check that has not been reported yet is CheckPending: absence is never taken as success.
const (
	CheckPending CheckState = iota
	CheckSuccess
	CheckFailure
)

// String names the state for reports.
func (s CheckState) String() string {
	return [...]string{"pending", "success", "failure"}[s]
}

// StatusError is a forge answer that was not a success. It holds the numeric status only: the body is host-controlled and
// may echo the token.
type StatusError struct {
	// Op names the call, for example "merge pull request".
	Op string
	// Status is the HTTP status.
	Status int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("prbot: %s: status %d", e.Op, e.Status)
}

// Host reads the state of a commit's check and merges or comments on a pull request. It shares the token rules of
// HTTPCreator: the token comes from the caller at run time, goes only into the Authorization header, and never appears in
// an error or a result.
type Host struct {
	baseURL string
	token   string
	forge   string

	// Client is injectable for tests; nil uses http.DefaultClient.
	Client *http.Client
	// UserAgent is sent with every request; empty sends DefaultUserAgent.
	UserAgent string
}

// NewHost fails closed on an unknown forge, a missing or unsafe token and a base URL that would send the token in clear
// text to a remote host.
func NewHost(forge, baseURL, token string) (*Host, error) {
	if forge != ForgeGitHub && forge != ForgeGitea {
		return nil, fmt.Errorf("prbot: unknown forge %q (use %s or %s)", forge, ForgeGitHub, ForgeGitea)
	}
	if err := validateToken(token); err != nil {
		return nil, err
	}
	base, err := normalizeBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	return &Host{baseURL: base, token: token, forge: forge}, nil
}

var shaPattern = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// splitRepo parses "owner/repo" the way validateCreateOptions does.
func splitRepo(repo string) (owner, name string, err error) {
	if strings.Count(repo, "/") != 1 {
		return "", "", errors.New("prbot: repo must be owner/repo")
	}
	parts := strings.Split(repo, "/")
	if !validRepoPart(parts[0]) || !validRepoPart(parts[1]) {
		return "", "", errors.New("prbot: invalid owner or repo")
	}
	return parts[0], parts[1], nil
}

// CheckState says whether the check named check has passed for the commit sha. Every run of that name for the commit must
// have passed: a check that fires on both a push and a pull request has two runs. Nothing found is CheckPending. A run
// that ended in any way but success (skipped and neutral included, which prove nothing) is CheckFailure.
func (h *Host) CheckState(ctx context.Context, repo, sha, check string) (CheckState, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return CheckPending, err
	}
	if !shaPattern.MatchString(sha) {
		return CheckPending, errors.New("prbot: sha must be a full lower-case commit id")
	}
	if strings.TrimSpace(check) == "" {
		return CheckPending, errors.New("prbot: check name required")
	}
	if err := validateNoControl("check name", check); err != nil {
		return CheckPending, err
	}
	base := fmt.Sprintf("%s/repos/%s/%s/commits/%s", h.baseURL, url.PathEscape(owner), url.PathEscape(name), sha)
	if h.forge == ForgeGitHub {
		query := url.Values{"check_name": {check}, "filter": {"all"}, "per_page": {"100"}}
		var out struct {
			CheckRuns []struct {
				Name       string  `json:"name"`
				Status     string  `json:"status"`
				Conclusion *string `json:"conclusion"`
			} `json:"check_runs"`
		}
		if err := h.do(ctx, http.MethodGet, base+"/check-runs?"+query.Encode(), nil, "read check runs", &out); err != nil {
			return CheckPending, err
		}
		var states []CheckState
		for _, run := range out.CheckRuns {
			if run.Name != check {
				continue
			}
			switch {
			case run.Status != "completed":
				states = append(states, CheckPending)
			case run.Conclusion != nil && *run.Conclusion == "success":
				states = append(states, CheckSuccess)
			default:
				states = append(states, CheckFailure)
			}
		}
		return combine(states), nil
	}
	var out struct {
		Statuses []struct {
			Context string `json:"context"`
			Status  string `json:"status"`
		} `json:"statuses"`
	}
	if err := h.do(ctx, http.MethodGet, base+"/status", nil, "read commit status", &out); err != nil {
		return CheckPending, err
	}
	var states []CheckState
	for _, st := range out.Statuses {
		// An Actions job is reported as "<workflow> / <job> (<event>)".
		if st.Context != check && !strings.Contains(st.Context, " / "+check+" (") {
			continue
		}
		switch st.Status {
		case "success":
			states = append(states, CheckSuccess)
		case "pending":
			states = append(states, CheckPending)
		default:
			states = append(states, CheckFailure)
		}
	}
	return combine(states), nil
}

// combine folds the runs of one check: any failure is a failure, else any pending or no run at all is pending.
func combine(states []CheckState) CheckState {
	result := CheckSuccess
	if len(states) == 0 {
		return CheckPending
	}
	for _, s := range states {
		switch s {
		case CheckFailure:
			return CheckFailure
		case CheckPending:
			result = CheckPending
		case CheckSuccess:
		}
	}
	return result
}

// Merge merges pull request number with a merge commit. The merge is tied to sha, the head that was checked, so a push made
// after the check cannot ride in on it. A title, when given, is the merge commit's subject: a landing that dropped functions
// after the pull request was opened says how many it kept. A forge that cannot merge answers with a *StatusError.
func (h *Host) Merge(ctx context.Context, repo string, number int, sha, title string) error {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return err
	}
	if number <= 0 {
		return errors.New("prbot: pull request number required")
	}
	if !shaPattern.MatchString(sha) {
		return errors.New("prbot: sha must be a full lower-case commit id")
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/merge", h.baseURL, url.PathEscape(owner), url.PathEscape(name), number)
	if err := validateNoControl("merge title", title); err != nil {
		return err
	}
	if h.forge == ForgeGitea {
		// Gitea's field names are spelled differently across versions; its decoder ignores case but not underscores, so a
		// title is sent under both spellings.
		body := map[string]any{"Do": "merge", "head_commit_id": sha}
		if title != "" {
			body["MergeTitleField"], body["merge_title_field"] = title, title
		}
		return h.do(ctx, http.MethodPost, endpoint, body, "merge pull request", nil)
	}
	var out struct {
		Merged bool `json:"merged"`
	}
	body := map[string]any{"merge_method": "merge", "sha": sha}
	if title != "" {
		body["commit_title"] = title
	}
	if err := h.do(ctx, http.MethodPut, endpoint, body, "merge pull request", &out); err != nil {
		return err
	}
	if !out.Merged {
		return errors.New("prbot: merge pull request: the forge did not merge it")
	}
	return nil
}

// Comment adds a comment to pull request number.
func (h *Host) Comment(ctx context.Context, repo string, number int, body string) error {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return err
	}
	if number <= 0 {
		return errors.New("prbot: pull request number required")
	}
	if strings.TrimSpace(body) == "" {
		return errors.New("prbot: comment body required")
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments", h.baseURL, url.PathEscape(owner), url.PathEscape(name), number)
	return h.do(ctx, http.MethodPost, endpoint, map[string]any{"body": body}, "comment on pull request", nil)
}

// do sends one request and, when out is not nil, decodes a JSON answer into it. Only a numeric status is ever reported for
// a non-2xx answer.
func (h *Host) do(ctx context.Context, method, endpoint string, payload any, op string, out any) error {
	if h == nil || h.baseURL == "" || h.token == "" {
		return errors.New("prbot: host not configured")
	}
	if ctx == nil {
		return errors.New("prbot: nil context")
	}
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("prbot: encode %s payload", op)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return fmt.Errorf("prbot: build %s request", op)
	}
	req.Header.Set("Authorization", "Bearer "+h.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if h.forge == ForgeGitHub {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	agent := strings.TrimSpace(h.UserAgent)
	if agent == "" || strings.ContainsAny(agent, "\r\n") {
		agent = DefaultUserAgent
	}
	req.Header.Set("User-Agent", agent)
	client := h.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("prbot: %s: %w", op, scrubURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &StatusError{Op: op, Status: resp.StatusCode}
	}
	if out == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("prbot: read %s answer", op)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("prbot: invalid %s answer", op)
	}
	return nil
}

// scrubURLError drops the request URL a transport error carries, and keeps the cause.
func scrubURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

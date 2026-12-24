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
	"strings"

	"reddington/internal/platform"
)

// HTTPCreator POSTs to the GitHub/Gitea REST endpoint
// /repos/{owner}/{repo}/pulls. Its token is supplied at runtime by the caller
// (from a platform.Keyring via TokenFromKeyring, which may be backed by the OS
// store, a file or an environment variable the operator named); it is never
// embedded in source, logged, or sent in the JSON body.
type HTTPCreator struct {
	baseURL string
	token   string

	// Client is injectable for tests; nil uses http.DefaultClient.
	Client *http.Client
	// UserAgent is sent with every request; empty sends DefaultUserAgent.
	UserAgent string
}

// DefaultUserAgent is the User-Agent a creator sends when none is configured.
const DefaultUserAgent = "reddington-prbot"

// NewHTTPCreator fails closed on a missing or unsafe token and a base URL that
// would send the token in clear text to a remote host. Loopback HTTP is
// allowed for local tests and self-hosted proxies on the same machine.
func NewHTTPCreator(baseURL, token string) (*HTTPCreator, error) {
	if err := validateToken(token); err != nil {
		return nil, err
	}
	base, err := normalizeBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	return &HTTPCreator{baseURL: base, token: token}, nil
}

func (c *HTTPCreator) Create(ctx context.Context, opts CreateOptions) (CreateResult, error) {
	if c == nil || c.baseURL == "" || c.token == "" {
		return CreateResult{}, errors.New("prbot: PR creator not configured")
	}
	if ctx == nil {
		return CreateResult{}, errors.New("prbot: nil context")
	}
	owner, repo, err := validateCreateOptions(opts)
	if err != nil {
		return CreateResult{}, err
	}

	payload, err := json.Marshal(prPayload{
		Title: opts.Title, Head: opts.Head, Base: opts.Base, Body: opts.Body,
	})
	if err != nil {
		return CreateResult{}, errors.New("prbot: encode pull request payload")
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls", c.baseURL, url.PathEscape(owner), url.PathEscape(repo))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return CreateResult{}, errors.New("prbot: build pull request request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent())

	client := c.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return CreateResult{}, fmt.Errorf("prbot: create pull request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Non-2xx bodies are host-controlled and may echo the token, so only the
	// numeric status is reported.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CreateResult{}, fmt.Errorf("prbot: create pull request: status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return CreateResult{}, errors.New("prbot: read create pull request response")
	}
	var parsed prResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return CreateResult{}, errors.New("prbot: invalid create pull request response")
	}
	if parsed.HTMLURL == "" || parsed.Number <= 0 || strings.Contains(parsed.HTMLURL, c.token) {
		return CreateResult{}, errors.New("prbot: create pull request response missing url or number")
	}
	return CreateResult{URL: parsed.HTMLURL, Number: parsed.Number}, nil
}

// userAgent is the configured User-Agent, one line, or the default.
func (c *HTTPCreator) userAgent() string {
	agent := strings.TrimSpace(c.UserAgent)
	if agent == "" || strings.ContainsAny(agent, "\r\n") {
		return DefaultUserAgent
	}
	return agent
}

type prPayload struct {
	Title string `json:"title"`
	Head  string `json:"head"`
	Base  string `json:"base"`
	Body  string `json:"body"`
}

type prResponse struct {
	HTMLURL string `json:"html_url"`
	Number  int    `json:"number"`
}

// TokenFromKeyring reads the runtime PR token from the caller-supplied keyring.
// It fails closed when the keyring, service, user or token is absent, and it
// deliberately discards keyring error text: a broken keyring must not be able
// to leak a credential through an error message.
func TokenFromKeyring(k platform.Keyring, service, user string) (string, error) {
	if k == nil {
		return "", errors.New("prbot: no keyring")
	}
	if strings.TrimSpace(service) == "" || strings.TrimSpace(user) == "" {
		return "", errors.New("prbot: keyring service and user required")
	}
	token, err := k.Get(service, user)
	if err != nil {
		return "", fmt.Errorf("prbot: PR token unavailable for service %q user %q", service, user)
	}
	if err := validateToken(token); err != nil {
		return "", err
	}
	return token, nil
}

func validateToken(token string) error {
	if strings.TrimSpace(token) == "" {
		return errors.New("prbot: PR token is empty")
	}
	return validateNoControl("PR token", token)
}

func normalizeBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("prbot: API base URL required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("prbot: invalid API base URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Host == "" {
		return "", errors.New("prbot: invalid API base URL")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !platform.IsLoopbackHost(u.Hostname()) {
			return "", errors.New("prbot: API base URL must use https")
		}
	default:
		return "", fmt.Errorf("prbot: unsupported API base URL scheme %q", u.Scheme)
	}
	return strings.TrimRight(raw, "/"), nil
}

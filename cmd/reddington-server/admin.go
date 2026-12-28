package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"reddington/internal/server"
	"reddington/internal/settings"
)

// adminCommands are the subcommands that talk to a running server's admin listener.
var adminCommands = map[string]bool{"approve": true, "deny": true, "connections": true, "contributors": true, "revoke": true}

// runAdmin runs one operator command and returns the process exit code. Nothing here can approve over the public
// listener: the commands read the loopback address and token the running server wrote in its state directory, so they work
// only for a process that can read that directory.
func runAdmin(args []string, in io.Reader, out, errw io.Writer) int {
	if len(args) == 0 || !adminCommands[args[0]] {
		_, _ = fmt.Fprintln(errw, "usage: reddington-server [--config FILE] | approve CODE | deny CODE | connections | contributors | revoke ID")
		return 2
	}
	name := args[0]
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(errw)
	defaultPath, err := server.DefaultConfigPath()
	if err != nil {
		_, _ = fmt.Fprintln(errw, "default config path:", err)
		return 1
	}
	var configPath, stateDirFlag string
	var timeout time.Duration
	set := settings.New(fs, settings.ProcessEnv)
	set.StringVar(&configPath, settings.ServerConfig.WithDefault(defaultPath))
	set.StringVar(&stateDirFlag, settings.ServerStateDir)
	set.DurationVar(&timeout, settings.ServerAdminTimeout)
	if settings.Capture(fs) {
		return 2
	}
	// Flags may come before or after the positional argument (approve CODE --config FILE).
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	positional := fs.Args()
	if len(positional) > 0 {
		head := positional[0]
		if err := fs.Parse(positional[1:]); err != nil {
			return 2
		}
		positional = append([]string{head}, fs.Args()...)
	}
	if err := set.Resolve(); err != nil {
		_, _ = fmt.Fprintln(errw, err)
		return 2
	}
	cfg, err := server.LoadConfig(configPath)
	if err != nil {
		_, _ = fmt.Fprintln(errw, "load config:", err)
		return 1
	}
	if stateDirFlag != "" {
		cfg.StateDir = stateDirFlag
	}
	stateDir, err := server.ResolveStateDir(*cfg)
	if err != nil {
		_, _ = fmt.Fprintln(errw, err)
		return 1
	}
	client, err := newAdminClient(stateDir, timeout)
	if err != nil {
		_, _ = fmt.Fprintln(errw, err)
		return 1
	}
	need := func(what string) (string, bool) {
		if len(positional) != 1 {
			_, _ = fmt.Fprintf(errw, "%s needs exactly one %s\n", name, what)
			return "", false
		}
		return positional[0], true
	}
	switch name {
	case "connections":
		return client.listConnections(out, errw)
	case "contributors":
		return client.listContributors(out, errw)
	case "approve":
		code, ok := need("code")
		if !ok {
			return 2
		}
		return client.approve(code, in, out, errw)
	case "deny":
		code, ok := need("code")
		if !ok {
			return 2
		}
		return client.simple("/admin/deny", map[string]string{"code": code}, "denied", out, errw)
	default: // revoke
		id, ok := need("contributor id")
		if !ok {
			return 2
		}
		return client.simple("/admin/revoke", map[string]string{"contributor_id": id}, "revoked", out, errw)
	}
}

type adminClient struct {
	base  string
	token string
	http  *http.Client
}

func newAdminClient(stateDir string, timeout time.Duration) (*adminClient, error) {
	addr, token, err := server.ReadAdminDescriptor(stateDir)
	if err != nil {
		return nil, err
	}
	return &adminClient{base: "http://" + addr, token: token, http: &http.Client{Timeout: timeout}}, nil
}

// call sends one admin request and returns the status and body.
func (c *adminClient) call(method, path string, body any) (int, []byte, error) {
	var payload io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		payload = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, payload) //nolint:gosec // G704: the address is the loopback one the server wrote
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req) //nolint:gosec // G704: the request goes to that loopback address only
	if err != nil {
		return 0, nil, fmt.Errorf("the admin listener did not answer (is the server running?): %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, err
}

func (c *adminClient) pending() ([]server.PendingView, error) {
	status, raw, err := c.call(http.MethodGet, "/admin/connections", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("the server answered %d", status)
	}
	var list struct {
		Pending []server.PendingView `json:"pending"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list.Pending, nil
}

func (c *adminClient) listConnections(out, errw io.Writer) int {
	list, err := c.pending()
	if err != nil {
		_, _ = fmt.Fprintln(errw, err)
		return 1
	}
	if len(list) == 0 {
		_, _ = fmt.Fprintln(out, "no connections are waiting")
		return 0
	}
	for _, p := range list {
		_, _ = fmt.Fprintf(out, "%s  project %s  label %q  key %s  expires in %ds\n", p.Code, displayText(p.Project), displayText(p.Label), p.Fingerprint, p.ExpiresIn)
	}
	return 0
}

func (c *adminClient) listContributors(out, errw io.Writer) int {
	status, raw, err := c.call(http.MethodGet, "/admin/contributors", nil)
	if err != nil || status != http.StatusOK {
		_, _ = fmt.Fprintln(errw, "could not list contributors:", err, status)
		return 1
	}
	var list struct {
		Contributors []server.Contributor `json:"contributors"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		_, _ = fmt.Fprintln(errw, err)
		return 1
	}
	for _, ct := range list.Contributors {
		state := "active"
		if ct.Revoked {
			state = "revoked"
		}
		_, _ = fmt.Fprintf(out, "%s  project %s  label %q  key %s  %s\n", ct.ID, displayText(ct.Project), displayText(ct.Label), ct.Fingerprint, state)
	}
	return 0
}

// approve shows the request and approves it only when the operator types the word yes. There is no switch to skip the
// question. The fingerprint shown is sent back, so the server refuses if the request changed in between.
func (c *adminClient) approve(code string, in io.Reader, out, errw io.Writer) int {
	list, err := c.pending()
	if err != nil {
		_, _ = fmt.Fprintln(errw, err)
		return 1
	}
	var found *server.PendingView
	want := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	for i := range list {
		if list[i].Code == want {
			found = &list[i]
		}
	}
	if found == nil {
		_, _ = fmt.Fprintln(errw, "no waiting connection with that code (it may have expired)")
		return 1
	}
	_, _ = fmt.Fprint(out, approvalPrompt(*found))
	_, _ = fmt.Fprint(out, "Approve this contributor? Type yes to approve: ")
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		_, _ = fmt.Fprintln(errw, err)
		return 1
	}
	if strings.TrimSpace(line) != "yes" {
		_, _ = fmt.Fprintln(out, "\nnot approved")
		return 1
	}
	status, raw, err := c.call(http.MethodPost, "/admin/approve", map[string]string{"code": found.Code, "fingerprint": found.Fingerprint})
	if err != nil {
		_, _ = fmt.Fprintln(errw, err)
		return 1
	}
	if status != http.StatusOK {
		_, _ = fmt.Fprintf(errw, "the server refused (%d): %s\n", status, strings.TrimSpace(string(raw)))
		return 1
	}
	var reply struct {
		ContributorID string `json:"contributor_id"`
	}
	_ = json.Unmarshal(raw, &reply)
	_, _ = fmt.Fprintf(out, "\napproved: contributor %s\n", reply.ContributorID)
	return 0
}

func (c *adminClient) simple(path string, body any, done string, out, errw io.Writer) int {
	status, raw, err := c.call(http.MethodPost, path, body)
	if err != nil {
		_, _ = fmt.Fprintln(errw, err)
		return 1
	}
	if status != http.StatusOK {
		_, _ = fmt.Fprintf(errw, "the server refused (%d): %s\n", status, strings.TrimSpace(string(raw)))
		return 1
	}
	_, _ = fmt.Fprintln(out, done)
	return 0
}

// displayText makes text from the server safe to print next to a key fingerprint: every character outside printable ASCII
// (bidirectional overrides, separators, invisible and look-alike characters, controls) becomes "?". New labels are already
// restricted to printable ASCII; this covers a contributors.json written before that rule.
func displayText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// approvalPrompt is what the operator reads before typing yes: the project, the label and the key fingerprint, with every
// character outside printable ASCII shown as "?".
func approvalPrompt(p server.PendingView) string {
	return fmt.Sprintf("Connection request %s"+string(rune(10))+"  project:     %s"+string(rune(10))+"  label:       %s"+string(rune(10))+
		"  key finger:  %s"+string(rune(10)), p.Code, displayText(p.Project), displayText(p.Label), p.Fingerprint)
}

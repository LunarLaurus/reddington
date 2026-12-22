package contributor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"reddington/internal/server"
)

// Connector runs the device-code connection: it sends the public key to the server, shows the code the operator approves, and
// waits for the server's answer.
type Connector struct {
	Store  Store
	Client *http.Client
	// Out receives the instructions for the person; it never receives a key.
	Out io.Writer
	// PollEvery is the pause between polls; three seconds when zero.
	PollEvery time.Duration
}

// Connect asks the server for a contributor identity for the project and returns the id the server assigned once the operator
// has approved it. It fails when the request is denied or expires, when ctx ends, and when the server answers with another
// key's fingerprint than the one sent.
func (c Connector) Connect(ctx context.Context, project, label string) (string, error) {
	priv, err := c.Store.LoadOrCreate(project)
	if err != nil {
		return "", err
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return "", errors.New("contributor: the contributor key has no public half")
	}
	base := strings.TrimRight(c.Store.ServerURL, "/")
	body := struct {
		Project   string `json:"project"`
		PublicKey string `json:"public_key"`
		Label     string `json:"label"`
	}{project, base64.StdEncoding.EncodeToString(pub), label}
	var started server.ConnectResponse
	if status, err := c.post(ctx, base+"/connect", body, &started); err != nil {
		return "", err
	} else if status == http.StatusForbidden {
		return "", errors.New("contributor: the server refuses this key: the contributor was revoked by the operator")
	} else if status != http.StatusOK {
		return "", fmt.Errorf("contributor: the server refused the connection (%d)", status)
	}
	fingerprint := server.Fingerprint(pub)
	c.say("Your connection code is %s (valid for %d seconds).\n", started.Code, started.ExpiresIn)
	c.say("Ask the server's operator to run: reddington-server approve %s\n", started.Code)
	c.say("They will be shown your key fingerprint, which should read: %s\n", fingerprint)

	every := c.PollEvery
	if every <= 0 {
		every = 3 * time.Second
	}
	for {
		var answer struct {
			ContributorID string `json:"contributor_id"`
			Fingerprint   string `json:"fingerprint"`
		}
		status, err := c.post(ctx, base+"/connect/poll", map[string]string{"poll_token": started.PollToken}, &answer)
		if err != nil {
			return "", err
		}
		switch status {
		case http.StatusAccepted:
			select {
			case <-ctx.Done():
				return "", fmt.Errorf("contributor: stopped waiting for approval: %w", ctx.Err())
			case <-time.After(every):
			}
		case http.StatusOK:
			if answer.Fingerprint != fingerprint || answer.ContributorID == "" {
				return "", errors.New("contributor: the server answered with a different key fingerprint than the one sent; nothing was stored")
			}
			if err := c.Store.SaveID(project, answer.ContributorID); err != nil {
				return "", err
			}
			c.say("Approved. Your contributor id is %s.\n", answer.ContributorID)
			return answer.ContributorID, nil
		case http.StatusForbidden:
			return "", errors.New("contributor: the operator denied the connection")
		case http.StatusGone:
			return "", errors.New("contributor: the connection code expired or was already collected; run connect again")
		default:
			return "", fmt.Errorf("contributor: the server answered %d while waiting for approval", status)
		}
	}
}

func (c Connector) say(format string, args ...any) {
	if c.Out != nil {
		_, _ = fmt.Fprintf(c.Out, format, args...)
	}
}

// post sends a JSON body and decodes the JSON answer into out when there is one.
func (c Connector) post(ctx context.Context, url string, body, out any) (int, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := c.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req) //nolint:gosec // G704: the URL is the server the person chose with --server
	if err != nil {
		return 0, fmt.Errorf("contributor: reach the server: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if out != nil && (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted) {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("contributor: bad answer from the server: %w", err)
		}
	}
	return resp.StatusCode, nil
}

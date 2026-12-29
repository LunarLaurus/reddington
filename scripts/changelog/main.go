// Command changelog records a release in CHANGELOG.md.
//
// It reads the Gitea release of --tag, adds the "## Release notes" section of the merged pull request's body (PR_BODY) to
// the release when there is one, puts the release's text into CHANGELOG.md of the branch, commits and pushes. A changelog
// that already has the tag is left alone, so the job can be rerun. The token is read from RELEASE_TOKEN.
//
// CI runs it after the release is made (see .gitea/workflows/release.yml), from a checkout that can push the branch.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	tokenEnv    = "RELEASE_TOKEN"
	bodyEnv     = "PR_BODY"
	file        = "CHANGELOG.md"
	maxResponse = 4 << 20
	pushTries   = 3
)

// release is the part of a Gitea release this command needs.
type release struct {
	ID      int64     `json:"id"`
	Body    string    `json:"body"`
	Created time.Time `json:"created_at"`
}

// options say what to record and where.
type options struct {
	api, token, tag, prBody string
	dir, branch             string
	name, email             string
}

func main() {
	var o options
	flag.StringVar(&o.tag, "tag", "", "release tag, such as v0.73.0")
	flag.StringVar(&o.api, "api", "", "the repository's API root, such as https://gitea.example/api/v1/repos/owner/repo")
	flag.StringVar(&o.dir, "dir", ".", "a checkout that can push the branch")
	flag.StringVar(&o.branch, "branch", "master", "the branch that holds the changelog")
	flag.StringVar(&o.name, "author-name", "", "author of the commit")
	flag.StringVar(&o.email, "author-email", "", "author's address")
	flag.Parse()
	o.token, o.prBody = os.Getenv(tokenEnv), os.Getenv(bodyEnv)
	if !o.complete() {
		fmt.Fprintf(os.Stderr, "changelog: --tag, --api, --author-name, --author-email and %s are needed\n", tokenEnv)
		os.Exit(2)
	}
	if err := recordWithin(5*time.Minute, o); err != nil {
		fmt.Fprintf(os.Stderr, "changelog: %v\n", err)
		os.Exit(1)
	}
}

// complete says whether everything a run needs was given. There is no default author: who commits is the caller's to say.
func (o options) complete() bool {
	return o.tag != "" && o.api != "" && o.token != "" && o.name != "" && o.email != ""
}

// recordWithin records the release, and gives up after limit.
func recordWithin(limit time.Duration, o options) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return record(ctx, &http.Client{Timeout: time.Minute}, o)
}

// record puts the pull request's section on the release, then the release into the changelog.
func record(ctx context.Context, client *http.Client, o options) error {
	var rel release
	if err := call(ctx, client, o, http.MethodGet, "/releases/tags/"+url.PathEscape(o.tag), nil, &rel); err != nil {
		return fmt.Errorf("find the release of %s: %w", o.tag, err)
	}
	if rel.ID == 0 {
		return fmt.Errorf("the release of %s has no id", o.tag)
	}
	body := rel.Body
	if _, section := splitNotes(o.prBody); section != "" {
		body = releaseBody(rel.Body, section)
		if body != rel.Body {
			patch := map[string]string{"body": body}
			if err := call(ctx, client, o, http.MethodPatch, fmt.Sprintf("/releases/%d", rel.ID), patch, nil); err != nil {
				return fmt.Errorf("add the release notes to %s: %w", o.tag, err)
			}
		}
	}
	return push(ctx, o, entry(o.tag, rel.Created.UTC().Format(time.DateOnly), body))
}

// push commits the entry on top of the branch as the remote has it now. Another merge may move the branch between the
// fetch and the push, so a refused push is made again on the new head.
func push(ctx context.Context, o options, text string) error {
	var last error
	for range pushTries {
		if err := git(ctx, o, "fetch", "origin", o.branch); err != nil {
			return err
		}
		if err := git(ctx, o, "checkout", "--force", "--detach", "FETCH_HEAD"); err != nil {
			return err
		}
		path := filepath.Join(o.dir, file)
		old, err := os.ReadFile(path) //nolint:gosec // G304: the changelog of the checkout
		if err != nil {
			return err
		}
		updated := insert(string(old), o.tag, text)
		if updated == string(old) {
			fmt.Printf("%s already has %s\n", file, o.tag)
			return nil
		}
		if err := os.WriteFile(path, []byte(updated), 0o644); err != nil { //nolint:gosec // G306: a tracked text file
			return err
		}
		// "[skip ci]": the commit changes one text file, and no workflow has to run for it.
		message := "docs: changelog for " + o.tag + " [skip ci]"
		if err := git(ctx, o, "-c", "user.name="+o.name, "-c", "user.email="+o.email, "commit", "-m", message, "--", file); err != nil {
			return err
		}
		if last = git(ctx, o, "push", "origin", "HEAD:refs/heads/"+o.branch); last == nil {
			return nil
		}
	}
	return fmt.Errorf("push %s: %w", o.branch, last)
}

// git runs one git command in the checkout.
func git(ctx context.Context, o options, args ...string) error {
	cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // G204: the arguments are this command's own
	cmd.Dir = o.dir
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return nil
}

// call sends one request to the repository's API. A status outside 200-299 is an error.
func call(ctx context.Context, client *http.Client, o options, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, o.api+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "token "+o.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req) //nolint:gosec // G704: the API root is named by the workflow, not by a patch
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return errors.New(method + " " + path + ": " + resp.Status)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

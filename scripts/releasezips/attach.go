package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
)

// tokenEnv is the environment variable that holds the Gitea token used to attach the files. It is never a flag, so the
// token does not show in a process list or in a log of the command line.
const tokenEnv = "RELEASE_TOKEN"

// maxAttachResponse bounds what is read back from the server.
const maxAttachResponse = 4 << 20

// asset is the part of a Gitea release asset this command needs.
type asset struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// release is the part of a Gitea release this command needs.
type release struct {
	ID int64 `json:"id"`
}

// attachFiles lists the files in dir that go on a release: the zips and their .sha256 files, sorted by name.
func attachFiles(dir string) ([]string, error) {
	var files []string
	for _, pattern := range []string{"*.zip", "*.zip.sha256"} {
		match, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			return nil, err
		}
		files = append(files, match...)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no zip or .sha256 file in %s: build them first", dir)
	}
	sort.Strings(files)
	return files, nil
}

// attach puts every zip and .sha256 file of dir on the release of tag. api is the repository's API root, for example
// https://gitea.example/api/v1/repos/owner/repo. A file whose name the release already holds is deleted first and then
// uploaded again, so rerunning the job after a partial run replaces what it left and never fails on the duplicate.
func attach(ctx context.Context, client *http.Client, api, token, tag, dir string) error {
	if token == "" {
		return fmt.Errorf("%s is not set", tokenEnv)
	}
	files, err := attachFiles(dir)
	if err != nil {
		return err
	}
	c := apiClient{client: client, api: api, token: token}
	var rel release
	if err := c.do(ctx, http.MethodGet, "/releases/tags/"+url.PathEscape(tag), "", nil, &rel); err != nil {
		return fmt.Errorf("find the release of %s: %w", tag, err)
	}
	if rel.ID == 0 {
		return fmt.Errorf("the release of %s has no id", tag)
	}
	assetsPath := fmt.Sprintf("/releases/%d/assets", rel.ID)
	var held []asset
	if err := c.do(ctx, http.MethodGet, assetsPath, "", nil, &held); err != nil {
		return fmt.Errorf("list the assets of %s: %w", tag, err)
	}
	byName := map[string][]int64{}
	for _, a := range held {
		byName[a.Name] = append(byName[a.Name], a.ID)
	}
	for _, file := range files {
		name := filepath.Base(file)
		for _, id := range byName[name] {
			fmt.Printf("Removing the earlier %s from release %s\n", name, tag)
			if err := c.do(ctx, http.MethodDelete, fmt.Sprintf("%s/%d", assetsPath, id), "", nil, nil); err != nil {
				return fmt.Errorf("remove the earlier %s: %w", name, err)
			}
		}
		fmt.Printf("Attaching %s to release %s\n", name, tag)
		body, contentType, err := multipartFile(file)
		if err != nil {
			return err
		}
		if err := c.do(ctx, http.MethodPost, assetsPath+"?name="+url.QueryEscape(name), contentType, body, nil); err != nil {
			return fmt.Errorf("attach %s: %w", name, err)
		}
	}
	return nil
}

// multipartFile returns the body of an upload of file as the form field "attachment", and its content type.
func multipartFile(file string) (io.Reader, string, error) {
	data, err := os.ReadFile(file) //nolint:gosec // G304: a file this command listed in the output directory
	if err != nil {
		return nil, "", err
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("attachment", filepath.Base(file))
	if err != nil {
		return nil, "", err
	}
	if _, err := part.Write(data); err != nil {
		return nil, "", err
	}
	if err := w.Close(); err != nil {
		return nil, "", err
	}
	return &buf, w.FormDataContentType(), nil
}

// apiClient sends authenticated requests to a Gitea repository API.
type apiClient struct {
	client *http.Client
	api    string
	token  string
}

// do sends one request. A status outside 200-299 is an error with the start of the body; a JSON body is decoded into out
// when out is not nil.
func (c apiClient) do(ctx context.Context, method, path, contentType string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.api+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "token "+c.token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.client.Do(req) //nolint:gosec // G704: the API root is named by the workflow, not by a patch
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAttachResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if len(raw) > 300 {
			raw = raw[:300]
		}
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, bytes.TrimSpace(raw))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("the server's answer to " + method + " " + path + " is not the JSON expected: " + err.Error())
	}
	return nil
}

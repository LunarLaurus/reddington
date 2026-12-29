package repoclone

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
)

// maxListBytes is the most a tree or diff listing may hold.
const maxListBytes = 16 << 20

// Entry is one file of a commit: its path, git file mode and blob id. In a list of changes, a deleted file has the mode
// "000000".
type Entry struct {
	Path, Mode, Blob string
}

// FetchPull brings the head of pull request number into the clone. Both GitHub and Gitea publish it as refs/pull/N/head.
func (c *Clone) FetchPull(ctx context.Context, number int) error {
	if number <= 0 {
		return errors.New("repoclone: a pull request number is required")
	}
	ref := fmt.Sprintf("refs/pull/%d/head", number)
	_, err := c.git(ctx, nil, "fetch", "--quiet", "--no-tags", "--", c.remote, "+"+ref+":"+ref)
	return err
}

// BranchHead is the commit of the remote's branch as last fetched.
func (c *Clone) BranchHead(ctx context.Context, branch string) (string, error) {
	if !validBranch(branch) {
		return "", errors.New("repoclone: unusable branch name")
	}
	out, err := c.git(ctx, nil, "rev-parse", "--verify", "refs/remotes/origin/"+branch+"^{commit}")
	return strings.TrimSpace(string(out)), err
}

// MergeBase is the best common ancestor of two commits.
func (c *Clone) MergeBase(ctx context.Context, a, b string) (string, error) {
	if !ValidCommit(a) || !ValidCommit(b) {
		return "", errors.New("repoclone: a commit id must be 40 hex digits")
	}
	out, err := c.git(ctx, nil, "merge-base", a, b)
	return strings.TrimSpace(string(out)), err
}

// Tree lists the files of a commit under the given top-level directories. Paths are returned as git holds them and are not
// validated: the caller decides what an unusable one means.
func (c *Clone) Tree(ctx context.Context, commit string, dirs ...string) ([]Entry, error) {
	if !ValidCommit(commit) {
		return nil, fmt.Errorf("repoclone: %q is not a 40-digit commit id", commit)
	}
	args := []string{"ls-tree", "-r", "-z", "--full-tree", commit, "--"}
	for _, dir := range dirs {
		if !ValidPath(dir) {
			return nil, fmt.Errorf("repoclone: %q is not a clean repository path", dir)
		}
		args = append(args, dir)
	}
	out, err := c.git(ctx, &limitWriter{max: maxListBytes}, args...)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	for _, record := range strings.Split(string(out), "\x00") {
		if record == "" {
			continue
		}
		meta, path, ok := strings.Cut(record, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 {
			return nil, errors.New("repoclone: unreadable tree listing")
		}
		entries = append(entries, Entry{Path: path, Mode: fields[0], Blob: fields[2]})
	}
	return entries, nil
}

// Changes lists the files that differ between two commits, with the mode and blob each has in to. A rename is a delete and
// an add.
func (c *Clone) Changes(ctx context.Context, from, to string) ([]Entry, error) {
	if !ValidCommit(from) || !ValidCommit(to) {
		return nil, errors.New("repoclone: a commit id must be 40 hex digits")
	}
	out, err := c.git(ctx, &limitWriter{max: maxListBytes}, "diff-tree", "-r", "-z", "--raw", "--no-renames",
		"--no-commit-id", "--no-abbrev", from, to)
	if err != nil {
		return nil, err
	}
	fields := strings.Split(string(out), "\x00")
	var entries []Entry
	for i := 0; i+1 < len(fields); i += 2 {
		meta := strings.Fields(strings.TrimPrefix(fields[i], ":"))
		if len(meta) != 5 {
			return nil, errors.New("repoclone: unreadable diff listing")
		}
		entries = append(entries, Entry{Path: fields[i+1], Mode: meta[1], Blob: meta[3]})
	}
	return entries, nil
}

// Blobs reads the named blobs with one `git cat-file --batch`. A blob over maxBytes, or a total over maxTotal, is an
// error.
func (c *Clone) Blobs(ctx context.Context, ids []string, maxBytes, maxTotal int) (map[string][]byte, error) {
	var input bytes.Buffer
	for _, id := range ids {
		if !ValidCommit(id) {
			return nil, fmt.Errorf("repoclone: %q is not a 40-digit object id", id)
		}
		input.WriteString(id + "\n")
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "--git-dir="+c.dir, "cat-file", "--batch") //nolint:gosec // G204: fixed git verbs; ids are validated and go to stdin
	cmd.Env = c.env
	cmd.Stdin = &input
	// cat-file answers "<id> <type> <size>" per object, so maxTotal plus a line per id bounds the output.
	out := &limitWriter{max: maxTotal + 128*len(ids) + 1}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("repoclone: git cat-file: %w", err)
	}
	reader := bufio.NewReader(&out.buf)
	blobs := make(map[string][]byte, len(ids))
	for _, id := range ids {
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil, errors.New("repoclone: cat-file answered short")
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != id || fields[1] != "blob" {
			return nil, fmt.Errorf("repoclone: %s is not a blob the clone holds", id)
		}
		size, err := strconv.Atoi(fields[2])
		if err != nil || size < 0 || size > maxBytes {
			return nil, fmt.Errorf("repoclone: blob %s is larger than %d bytes", id, maxBytes)
		}
		data := make([]byte, size+1)
		if _, err := io.ReadFull(reader, data); err != nil {
			return nil, errors.New("repoclone: cat-file answered short")
		}
		blobs[id] = data[:size]
	}
	return blobs, nil
}

// Package publiccheck refuses things that must not reach a public repository: game and compiler files, other binaries,
// disassembly listings, credentials, and private network names or home paths. It is the Go form of the scaffold's
// tools/public_check.py, with the same rules, the same lines and the same exit codes.
//
// Exit 0: clean. Exit 1: findings. Exit 2: could not check, or checked nothing. It is a safety net, not proof.
package publiccheck

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// Exit codes.
const (
	ExitClean    = 0
	ExitFindings = 1
	ExitCannot   = 2
)

// badExtensions are file types that never belong in a public repository.
var badExtensions = setOf(strings.Fields("exe dll obj lib res tds map ilc ild ilf ils csm wgt iso bin cue img mdf mds nrg " +
	"zip 7z rar cab gpr gzf gdt i64 idb pem pfx p12 key"))

// magics are the first bytes of files that must not be committed, with a NUL in the first 512 bytes.
var magics = []struct {
	prefix []byte
	what   string
}{
	{[]byte("MZ"), "DOS or Windows executable"},
	{[]byte("PK\x03\x04"), "zip archive"},
	{[]byte("7z\xbc\xaf\x27\x1c"), "7z archive"},
	{[]byte("MSCF"), "cabinet archive"},
	{[]byte("Rar!"), "rar archive"},
}

// listing matches a line of a disassembly or hex dump; listingLines of them make a finding.
var listing = regexp.MustCompile(`(?m)^\s*(?:[.\w]+:)?(?:0x)?[0-9A-Fa-f]{6,8}:?\s+(?:[0-9A-Fa-f]{2}\s+){2,}`)

const listingLines = 10

// replacementChar stands in for a byte that is not valid UTF-8, as the script's decode with errors="replace" does.
var replacementChar = string(rune(0xFFFD))

// rule is one thing to look for in text: it reports where the first match starts.
type rule struct {
	name string
	find func(text string) (int, bool)
}

func regexRule(name, pattern string) rule {
	rx := regexp.MustCompile(pattern)
	return rule{name, func(text string) (int, bool) {
		loc := rx.FindStringIndex(text)
		if loc == nil {
			return 0, false
		}
		return loc[0], true
	}}
}

// privateIPRule finds a private IPv4 address that is not part of a longer run of digits and dots. The script's pattern
// is written with a look-behind and a look-ahead, which the regexp package lacks; this checks the same two characters.
func privateIPRule() rule {
	rx := regexp.MustCompile(`(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}`)
	return rule{"private IP address", func(text string) (int, bool) {
		for pos := 0; pos <= len(text); {
			loc := rx.FindStringIndex(text[pos:])
			if loc == nil {
				return 0, false
			}
			start, end := pos+loc[0], pos+loc[1]
			before := start == 0 || !strings.ContainsRune("0123456789.", rune(text[start-1]))
			after := end == len(text) || !strings.ContainsRune("0123456789.", rune(text[end]))
			if before && after {
				return start, true
			}
			pos = start + 1
		}
		return 0, false
	}}
}

// builtinRules are the secret and private-name patterns of the script, in its order.
func builtinRules() []rule {
	return []rule{
		regexRule("private key", `-----BEGIN [A-Z ]*PRIVATE KEY`),
		regexRule("GitHub token", `\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})`),
		regexRule("API key", `\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{30,}`),
		regexRule("AWS key", `\bAKIA[0-9A-Z]{16}\b`),
		regexRule("password in URL", `[a-z][a-z0-9+.-]*://[^\s/:@<>$]+:[^\s/@<>$]+@`),
		regexRule("credential assignment",
			`(?i)\b(?:password|passwd|secret|api_?key|access_?token|auth_?token)\b["']?\s*[:=]\s*["'][^"'\s<>$]{8,}["']`),
		privateIPRule(),
		regexRule("home folder path", `(?:/home/|/Users/|[A-Za-z]:\\{1,2}Users\\{1,2})[A-Za-z0-9_][\w.-]*`),
	}
}

// localRules reads .public-check-local in root: one regular expression per line, matched without regard to case.
func localRules(root string) ([]rule, error) {
	data, err := os.ReadFile(filepath.Join(root, ".public-check-local")) //nolint:gosec // G304: the project's own file
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []rule
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rx, err := regexp.Compile("(?i)" + strings.TrimSpace(line))
		if err != nil {
			return nil, fmt.Errorf(".public-check-local: %w", err)
		}
		out = append(out, regexRule("private pattern", rx.String()))
	}
	return out, nil
}

// textFindings names the rule and the line. It never returns the matched text, because logs may be public.
func textFindings(text string, rules []rule) []string {
	var out []string
	for _, r := range rules {
		if at, ok := r.find(text); ok {
			out = append(out, fmt.Sprintf("%s, line %d", r.name, strings.Count(text[:at], "\n")+1))
		}
	}
	if n := len(listing.FindAllStringIndex(text, -1)); n >= listingLines {
		out = append(out, fmt.Sprintf("looks like a disassembly or hex listing (%d lines)", n))
	}
	return out
}

// targetHashes returns the SHA-256 of the game's files, which must never be committed: target.json's and those in
// .reddington/scaffold.toml (`sha256`, one or a list). Empty when neither says.
func targetHashes(root string) (map[string]bool, error) {
	out := map[string]bool{}
	if data, err := os.ReadFile(filepath.Join(root, "target.json")); err == nil { //nolint:gosec // G304: the project's own file
		var t struct {
			SHA256 string `json:"sha256"`
		}
		if err := json.Unmarshal(data, &t); err != nil || t.SHA256 == "" {
			return nil, errors.New("target.json: no sha256")
		}
		out[strings.ToLower(t.SHA256)] = true
	}
	if data, err := os.ReadFile(filepath.Join(root, ".reddington", "scaffold.toml")); err == nil { //nolint:gosec // G304: the project's own file
		var rec struct {
			SHA256 any `toml:"sha256"`
		}
		if err := toml.Unmarshal(data, &rec); err != nil {
			return nil, fmt.Errorf(".reddington/scaffold.toml: %w", err)
		}
		switch v := rec.SHA256.(type) {
		case string:
			if v != "" {
				out[strings.ToLower(v)] = true
			}
		case []any:
			for _, e := range v {
				if s, ok := e.(string); ok && s != "" {
					out[strings.ToLower(s)] = true
				}
			}
		}
	}
	return out, nil
}

// carriageReturn names the first carriage return of a text file and how many lines end with one, or says nothing when the
// file has none. A CR byte is a line end of the wrong kind (CRLF or the old Mac CR): the text in a repository ends its lines
// with LF alone. It never returns the content.
func carriageReturn(data []byte) []string {
	first := bytes.IndexByte(data, '\r')
	if first < 0 {
		return nil
	}
	return []string{fmt.Sprintf(carriageReturnFinding+", line %d (%d lines have one): line ends must be LF alone",
		bytes.Count(data[:first], []byte{'\n'})+1, bytes.Count(data, []byte{'\r'}))}
}

// carriageReturnFinding starts the text of a carriage return finding.
const carriageReturnFinding = "carriage return in the text"

// fileFindings are the reasons one file must not be published: its hash, type, magic bytes, binary content or text. With
// lineEnds it also refuses a carriage return in a text file.
func fileFindings(path string, data []byte, rules []rule, targets map[string]bool, lineEnds bool) []string {
	sum := sha256.Sum256(data)
	if targets[hex.EncodeToString(sum[:])] {
		return []string{"this is the original exe"}
	}
	var out []string
	base := path
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		base = path[i+1:]
	}
	if strings.Contains(base, ".") {
		if ext := strings.ToLower(path[strings.LastIndex(path, ".")+1:]); badExtensions[ext] {
			out = append(out, "file type ."+ext)
		}
	}
	head := data[:min(len(data), 512)]
	for _, m := range magics {
		if bytes.HasPrefix(data, m.prefix) && bytes.IndexByte(head, 0) >= 0 {
			return append(out, m.what)
		}
	}
	if len(data) >= 0x8006 && string(data[0x8001:0x8006]) == "CD001" {
		return append(out, "ISO disc image")
	}
	if bytes.IndexByte(data[:min(len(data), 8192)], 0) >= 0 {
		return append(out, "binary file")
	}
	out = append(out, textFindings(strings.ToValidUTF8(string(data), replacementChar), rules)...)
	if lineEnds {
		out = append(out, carriageReturn(data)...)
	}
	return out
}

// item is one thing to check: the label to print, the path the extension rules see, and its bytes.
type item struct {
	label, path string
	data        []byte
}

// Options select what to check.
type Options struct {
	// Staged limits the index mode to the files changed in the index.
	Staged bool
	// History checks every blob and commit message on every ref.
	History bool
	// Dir checks a folder outside the repository.
	Dir string
	// Repo is the repository the git modes run on; empty means Root.
	Repo string
	// Root is the repository whose rules (.public-check-local, target.json, scaffold.toml) apply.
	Root string
}

// Run checks and prints what it found; it returns the exit code.
func Run(opt Options, stdout, stderr io.Writer) int {
	rules := builtinRules()
	local, err := localRules(opt.Root)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "cannot check: "+err.Error())
		return ExitCannot
	}
	rules = append(rules, local...)
	targets, err := targetHashes(opt.Root)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "cannot check: "+err.Error())
		return ExitCannot
	}
	repo := opt.Repo
	if repo == "" {
		repo = opt.Root
	}
	if opt.Dir != "" {
		if st, err := os.Stat(opt.Dir); err != nil || !st.IsDir() {
			_, _ = fmt.Fprintf(stderr, "cannot check: no folder %s\n", opt.Dir)
			return ExitCannot
		}
	}
	count, bad := 0, 0
	visit := func(it item) {
		count++
		// The history is not checked for line ends: a blob that was committed with CRLF cannot be changed, and the files of the
		// tree now are what the rule is for.
		for _, f := range fileFindings(it.path, it.data, rules, targets, !opt.History) {
			bad++
			_, _ = fmt.Fprintf(stdout, "%s: %s\n", it.label, f)
		}
	}
	switch {
	case opt.History:
		err = fromHistory(repo, visit)
		if err == nil {
			// The old blobs are not checked for line ends, but the files of the tree now are, so a change that adds or keeps a
			// file with CRLF fails the check that runs on it. These files are already counted above; only the CR finding is new.
			err = fromHead(repo, func(it item) {
				for _, f := range fileFindings(it.path, it.data, rules, targets, true) {
					if strings.HasPrefix(f, carriageReturnFinding) {
						bad++
						_, _ = fmt.Fprintf(stdout, "%s: %s\n", it.label, f)
					}
				}
			})
		}
	case opt.Dir != "":
		err = fromDir(opt.Dir, visit)
	default:
		err = fromIndex(repo, opt.Staged, visit)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "cannot check: "+err.Error())
		return ExitCannot
	}
	if opt.History {
		out, err := git(repo, nil, "log", "--all", "--format=%h%x00%B%x01")
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "cannot check: "+err.Error())
			return ExitCannot
		}
		for _, rec := range strings.Split(strings.ToValidUTF8(string(out), replacementChar), "\x01") {
			if before, body, ok := strings.Cut(strings.Trim(rec, "\n"), "\x00"); ok {
				for _, f := range textFindings(body, rules) {
					bad++
					_, _ = fmt.Fprintf(stdout, "commit message %s: %s\n", before, f)
				}
			}
		}
		out, err = git(repo, nil, "log", "--all", "--format=%an <%ae>%n%cn <%ce>")
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "cannot check: "+err.Error())
			return ExitCannot
		}
		seen := map[string]bool{}
		var who []string
		for _, w := range splitLines(strings.ToValidUTF8(string(out), replacementChar)) {
			if !seen[w] {
				seen[w] = true
				who = append(who, w)
			}
		}
		sort.Strings(who)
		_, _ = fmt.Fprintln(stdout, "names and addresses in the history (publishing makes these public):")
		for _, w := range who {
			_, _ = fmt.Fprintln(stdout, "  "+w)
		}
	}
	_, _ = fmt.Fprintf(stdout, "checked %d files, %d findings\n", count, bad)
	if count == 0 && !opt.Staged {
		_, _ = fmt.Fprintln(stderr, "cannot check: nothing was checked")
		return ExitCannot
	}
	if bad > 0 {
		return ExitFindings
	}
	return ExitClean
}

// splitLines splits like Python's str.splitlines for the newline forms git writes.
func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// git runs git in repo and returns its output; a failure is an error that reads like the script's.
func git(repo string, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...) //nolint:gosec // G204: git with fixed arguments
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(errOut.String()))
	}
	return out.Bytes(), nil
}

// blobReader reads blobs through one `git cat-file --batch` process.
type blobReader struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

func newBlobReader(repo string) (*blobReader, error) {
	cmd := exec.Command("git", "-C", repo, "cat-file", "--batch") //nolint:gosec // G204: fixed arguments
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("git cat-file: %w", err)
	}
	return &blobReader{cmd, in, bufio.NewReaderSize(out, 1<<20)}, nil
}

func (b *blobReader) blob(sha string) ([]byte, error) {
	if _, err := io.WriteString(b.in, sha+"\n"); err != nil {
		return nil, fmt.Errorf("git cat-file: %w", err)
	}
	line, err := b.out.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("git cat-file: %w", err)
	}
	fields := strings.Fields(line)
	if len(fields) != 3 {
		return nil, fmt.Errorf("git cat-file: %s", strings.TrimSpace(line))
	}
	n, err := strconv.Atoi(fields[2])
	if err != nil {
		return nil, fmt.Errorf("git cat-file: %s", strings.TrimSpace(line))
	}
	data := make([]byte, n+1)
	if _, err := io.ReadFull(b.out, data); err != nil {
		return nil, fmt.Errorf("git cat-file: %w", err)
	}
	return data[:n], nil
}

func (b *blobReader) close() {
	_ = b.in.Close()
	_ = b.cmd.Wait()
}

// fromIndex visits every tracked file by its index content, or only the files changed in the index when staged.
func fromIndex(repo string, staged bool, visit func(item)) error {
	var only map[string]bool
	if staged {
		out, err := git(repo, nil, "diff", "--cached", "--name-only", "--no-renames", "--diff-filter=ACMT", "-z")
		if err != nil {
			return err
		}
		only = map[string]bool{}
		for _, p := range bytes.Split(out, []byte{0}) {
			only[string(p)] = true
		}
	}
	tracked, err := git(repo, nil, "ls-files", "-s", "-z")
	if err != nil {
		return err
	}
	reader, err := newBlobReader(repo)
	if err != nil {
		return err
	}
	defer reader.close()
	for _, rec := range bytes.Split(tracked, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		meta, path, _ := bytes.Cut(rec, []byte{'\t'})
		fields := strings.Fields(string(meta))
		if len(fields) != 3 || fields[0] == "160000" || (only != nil && !only[string(path)]) {
			continue
		}
		data, err := reader.blob(fields[1])
		if err != nil {
			return err
		}
		label := strings.ToValidUTF8(string(path), replacementChar)
		visit(item{label, label, data})
	}
	return nil
}

// fromHead visits the files of the commit HEAD names, which is the tree that is checked out. A repository with no commit has
// none.
func fromHead(repo string, visit func(item)) error {
	if _, err := git(repo, nil, "rev-parse", "--verify", "--quiet", "HEAD"); err != nil {
		return nil
	}
	tree, err := git(repo, nil, "ls-tree", "-r", "-z", "HEAD")
	if err != nil {
		return err
	}
	reader, err := newBlobReader(repo)
	if err != nil {
		return err
	}
	defer reader.close()
	for _, rec := range bytes.Split(tree, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		meta, path, _ := bytes.Cut(rec, []byte{'\t'})
		fields := strings.Fields(string(meta)) // mode, type, id
		if len(fields) != 3 || fields[1] != "blob" {
			continue
		}
		data, err := reader.blob(fields[2])
		if err != nil {
			return err
		}
		label := strings.ToValidUTF8(string(path), replacementChar)
		visit(item{label, label, data})
	}
	return nil
}

// fromHistory visits every blob reachable from any ref, labelled with its path and the start of its id.
func fromHistory(repo string, visit func(item)) error {
	out, err := git(repo, nil, "rev-list", "--objects", "--all")
	if err != nil {
		return err
	}
	type pair struct{ sha, path string }
	var pairs []pair
	for _, ln := range splitLines(strings.ToValidUTF8(string(out), replacementChar)) {
		if sha, path, ok := strings.Cut(ln, " "); ok {
			pairs = append(pairs, pair{sha, path})
		}
	}
	var in strings.Builder
	for _, p := range pairs {
		in.WriteString(p.sha + "\n")
	}
	kindsOut, err := git(repo, []byte(in.String()), "cat-file", "--batch-check=%(objecttype)")
	if err != nil {
		return err
	}
	kinds := strings.Fields(string(kindsOut))
	reader, err := newBlobReader(repo)
	if err != nil {
		return err
	}
	defer reader.close()
	for i, p := range pairs {
		if i >= len(kinds) || kinds[i] != "blob" {
			continue
		}
		data, err := reader.blob(p.sha)
		if err != nil {
			return err
		}
		visit(item{fmt.Sprintf("%s [%s]", p.path, p.sha[:10]), p.path, data})
	}
	return nil
}

// fromDir visits every regular file below top, the files of a folder before its sub-folders, each in name order. The
// folder named .git is skipped.
func fromDir(top string, visit func(item)) error {
	var walk func(dir string) error
	walk = func(dir string) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		var dirs []string
		for _, e := range entries {
			p := filepath.Join(dir, e.Name())
			switch {
			case e.IsDir():
				if e.Name() != ".git" {
					dirs = append(dirs, p)
				}
			case e.Type().IsRegular():
				data, err := os.ReadFile(p) //nolint:gosec // G304: a folder the user names
				if err != nil {
					return err
				}
				rel, _ := filepath.Rel(top, p)
				visit(item{rel, rel, data})
			}
		}
		for _, d := range dirs {
			if err := walk(d); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(top)
}

func setOf(words []string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

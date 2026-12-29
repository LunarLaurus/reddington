package scaffold

// untouched.go refreshes a project's template-owned files without overwriting anything a person changed. The scaffold
// records in WrittenFile the SHA-256 of each owned file as it wrote it; a file that still has that content is
// Reddington's to write again, and any other is kept. A project from before that record is read against the templates
// of that time (history.go).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
)

// WrittenFile holds one "<sha256>  <path>" line for each owned file as Reddington last wrote it.
const WrittenFile = ".reddington/written.sha256"

// removedHash stands in WrittenFile for a file the project did not have when its record was made. No content has it.
const removedHash = "removed"

const writtenHeader = `# The SHA-256 of each template file as Reddington wrote it (line ends taken as LF). "reddington refresh" writes a
# file again only while it still has this content, so a file a person changed is kept. Commit this file.
`

// contentHash is the hash of a file's text with CRLF taken as LF, as a checkout on Windows may convert it.
func contentHash(data []byte) string {
	sum := sha256.Sum256(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")))
	return hex.EncodeToString(sum[:])
}

func marshalWritten(hashes map[string]string) []byte {
	names := make([]string, 0, len(hashes))
	for name := range hashes {
		names = append(names, name)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	buf.WriteString(writtenHeader)
	for _, name := range names {
		_, _ = fmt.Fprintf(&buf, "%s  %s\n", hashes[name], name)
	}
	return buf.Bytes()
}

func parseWritten(data []byte) map[string]string {
	hashes := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		sum, name, ok := strings.Cut(strings.TrimSpace(line), "  ")
		if ok && !strings.HasPrefix(sum, "#") {
			hashes[name] = sum
		}
	}
	return hashes
}

// Untouched is what RefreshUntouched did, or with check would do.
type Untouched struct {
	// Changed are the files written again.
	Changed []string
	// Removed are the retired scripts deleted: Reddington's own commands do their work.
	Removed []string
	// Kept are the files that differ from the template and were left alone.
	Kept []string
	// Held are the files left as they were although unedited, because one they work with is in Kept.
	Held []string
	// HeldFor is the first file that holds one of them back; empty when Held is.
	HeldFor string
	// NoRecord says the project had no WrittenFile.
	NoRecord bool
}

// onPage says whether name is part of the progress page: the site files and the scripts that write the report they
// draw. They work only together, so they are refreshed together or all left as they are.
func onPage(name string) bool {
	return strings.HasPrefix(name, "site/") || name == "tools/progress.py" || strings.HasSuffix(name, "/tools/progress.py")
}

// RefreshUntouched writes the owned files of the project in dir again, only where the file is as Reddington wrote it, or
// is new in this version of the template. A file a person edited or removed, and a symlink, are kept, and when it is
// part of the progress page (onPage) the rest of the page is held back with it. In a project
// without WrittenFile a file is Reddington's when it equals an earlier template's, and a missing file stays missing.
// With check it writes nothing. Every path stays inside dir.
func RefreshUntouched(dir string, check bool) (Untouched, error) {
	var res Untouched
	options, err := recordedOptions(dir)
	if err != nil {
		return res, err
	}
	names, want, err := ownedContent(dir)
	if err != nil {
		return res, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return res, err
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(WrittenFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return res, fmt.Errorf("scaffold: read %s: %w", WrittenFile, err)
	}
	recorded := parseWritten(raw)
	hadRecord := len(recorded) > 0
	res.NoRecord = !hadRecord
	for _, name := range names {
		info, err := root.Lstat(name)
		missing := errors.Is(err, fs.ErrNotExist)
		if err != nil && !missing {
			return res, fmt.Errorf("scaffold: %s: %w", name, err)
		}
		known, wasWritten := recorded[name]
		switch {
		case missing:
			// Absent and never recorded: new in this template. Recorded: a person removed it.
			if wasWritten || !hadRecord {
				// Recorded as removed, so that no later run takes it for a file new in the template.
				if !wasWritten {
					recorded[name] = removedHash
				}
				res.Kept = append(res.Kept, name)
				continue
			}
		case !info.Mode().IsRegular():
			res.Kept = append(res.Kept, name)
			continue
		default:
			current, err := root.ReadFile(name)
			if err != nil {
				return res, fmt.Errorf("scaffold: %s: %w", name, err)
			}
			if contentHash(current) == contentHash(want[name]) {
				recorded[name] = contentHash(current)
				continue
			}
			// Without a record of this file, one that equals an earlier template's is as Reddington wrote it.
			as := contentHash(current)
			if wasWritten && as != known || !wasWritten && !earlierContent(options, name)[as] {
				res.Kept = append(res.Kept, name)
				continue
			}
		}
		res.Changed = append(res.Changed, name)
	}
	unchanged, edited, err := findRetired(root, options, recorded)
	if err != nil {
		return res, err
	}
	res.Kept = append(res.Kept, edited...)
	res.holdPage()
	res.holdCallers()
	after := map[string][]byte{}
	for _, name := range res.Changed {
		after[name] = want[name]
	}
	remove, held, err := stillNamed(root, unchanged, after)
	if err != nil {
		return res, err
	}
	for _, name := range unchanged {
		if user, ok := held[name]; ok {
			res.Held = append(res.Held, name)
			if res.HeldFor == "" {
				res.HeldFor = user
			}
		}
	}
	res.Removed = remove
	if !check {
		if err := removeRetired(root, remove, recorded); err != nil {
			return res, err
		}
	}
	for _, name := range res.Changed {
		if check {
			break
		}
		if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
			return res, fmt.Errorf("scaffold: %s: %w", name, err)
		}
		if err := root.WriteFile(name, want[name], 0o644); err != nil {
			return res, fmt.Errorf("scaffold: %s: %w", name, err)
		}
		recorded[name] = contentHash(want[name])
	}
	if !check && len(recorded) > 0 {
		if next := marshalWritten(recorded); !bytes.Equal(next, raw) {
			if err := root.WriteFile(WrittenFile, next, 0o644); err != nil {
				return res, fmt.Errorf("scaffold: write %s: %w", WrittenFile, err)
			}
		}
	}
	return res, nil
}

// holdPage moves the progress page's files from Changed to Held when another of them is kept.
func (u *Untouched) holdPage() {
	kept := slices.IndexFunc(u.Kept, onPage)
	if kept < 0 {
		return
	}
	var changed []string
	for _, name := range u.Changed {
		if onPage(name) {
			u.Held = append(u.Held, name)
		} else {
			changed = append(changed, name)
		}
	}
	u.Changed = changed
	if len(u.Held) > 0 {
		u.HeldFor = u.Kept[kept]
	}
}

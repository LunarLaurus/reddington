package prgate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/repoclone"
	"reddington/internal/treescope"
)

// Lists names the project's lists on the base branch, relative to the repository.
type Lists struct {
	Functions, Open, Symbols string
}

// maxTreeBytes is the most the sources and includes of one commit may hold together.
const maxTreeBytes = 128 << 20

// Tree is the part of a commit the gate sees: src/ and include/, by slash-separated path.
type Tree map[string][]byte

// Job is what one pull request asks of the gate.
type Job struct {
	Base, Head Tree
	// BaseList and HeadList are the functions to gate in each tree.
	BaseList, HeadList []gate.Function
	// Symbols is the base branch's symbol map, nil when the project has none.
	Symbols []byte
	// Claims hold everything but the gate's answers, which Judge needs.
	Claims []Claim
	// Digests name the changed function sources, for the author's daily limit.
	Digests []string
	// Refusals stop the pull request before anything is compiled.
	Refusals []string
	// newOpen are the open functions whose first scored source this is; checkSizes holds them to the target.
	newOpen []newOpen
}

// sourceExtensions are the files a contributor may change. Assembly sources are not judged yet.
var sourceExtensions = []string{".c", ".cpp", ".h", ".hpp", ".inl"}

func compiled(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	return ext == ".c" || ext == ".cpp"
}

// sourceFolder is the folder of the sources that the list declares: the folder beside a program's own list, else src.
func sourceFolder(functions string) string {
	if dir := path.Dir(functions); strings.HasPrefix(dir, "targets/") || strings.HasPrefix(dir, "shared/") {
		return dir + "/src"
	}
	return "src"
}

func inScope(name, src string) bool {
	return strings.HasPrefix(name, src+"/") || strings.HasPrefix(name, "include/")
}

// Gather reads the base commit and the head commit of a pull request from the clone and works out what to gate. Nothing
// is compiled and nothing of the head is written to disk.
func Gather(ctx context.Context, clone *repoclone.Clone, base, head string, lists Lists) (*Job, error) {
	mergeBase, err := clone.MergeBase(ctx, base, head)
	if err != nil {
		return nil, fmt.Errorf("prgate: the head shares no history with the base branch: %w", err)
	}
	changes, err := clone.Changes(ctx, mergeBase, head)
	if err != nil {
		return nil, err
	}
	since, err := clone.Changes(ctx, mergeBase, base)
	if err != nil {
		return nil, err
	}
	src := sourceFolder(lists.Functions)
	job := &Job{Refusals: refusedChanges(changes, since, src)}
	if len(job.Refusals) > 0 {
		return job, nil
	}
	job.Base, job.Head, err = trees(ctx, clone, base, src, changes)
	var refused *refusedError
	switch {
	case errors.As(err, &refused):
		job.Refusals = []string{refused.Error()}
		return job, nil
	case err != nil:
		return nil, err
	}

	functions, err := readList(ctx, clone, base, lists.Functions, false)
	if err != nil {
		return nil, err
	}
	open, err := readList(ctx, clone, base, lists.Open, true)
	if err != nil {
		return nil, err
	}
	if lists.Symbols != "" {
		job.Symbols, err = clone.Show(ctx, base, lists.Symbols)
		if errors.Is(err, repoclone.ErrNotFound) {
			job.Symbols, err = nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
	job.claim(append(functions, open...), changes, src)
	return job, nil
}

// refusedChanges lists what the pull request changes that no contributor may change.
func refusedChanges(changes, since []repoclone.Entry, src string) []string {
	moved := map[string]string{}
	for _, c := range since {
		moved[c.Path] = c.Blob
	}
	var out []string
	for _, c := range changes {
		switch {
		case !repoclone.ValidPath(c.Path):
			out = append(out, "a changed file has a path the verifier does not accept")
		case !inScope(c.Path, src):
			out = append(out, "`"+c.Path+"` is outside "+src+"/ and include/")
		case c.Mode != "100644" && c.Mode != "100755" && c.Mode != "000000":
			out = append(out, "`"+c.Path+"` is a link or a submodule, not a file")
		case strings.EqualFold(path.Ext(c.Path), ".asm"):
			out = append(out, "`"+c.Path+"` is an assembly source; those are not accepted yet")
		case !slices.Contains(sourceExtensions, strings.ToLower(path.Ext(c.Path))):
			out = append(out, "`"+c.Path+"` is not a C or C++ source")
		default:
			if blob, ok := moved[c.Path]; ok && blob != c.Blob {
				out = append(out, "`"+c.Path+"` also changed on the base branch; merge or rebase first")
			}
		}
	}
	return out
}

// refusedError is a fault of the pull request found while reading its files.
type refusedError struct{ reason string }

func (e *refusedError) Error() string { return e.reason }

// trees reads the sources and include/ of the base commit and applies the pull request's changes to a copy.
func trees(ctx context.Context, clone *repoclone.Clone, base, src string, changes []repoclone.Entry) (Tree, Tree, error) {
	listed, err := clone.Tree(ctx, base, treescope.Folders(src+"/")...)
	if err != nil {
		return nil, nil, err
	}
	var ids []string
	var files []repoclone.Entry
	for _, e := range listed {
		// Links and submodules on the base branch are left out, as the gate's scope leaves them out.
		if (e.Mode == "100644" || e.Mode == "100755") && repoclone.ValidPath(e.Path) {
			files = append(files, e)
			ids = append(ids, e.Blob)
		}
	}
	for _, c := range changes {
		if c.Mode != "000000" {
			ids = append(ids, c.Blob)
		}
	}
	if len(ids) > treescope.MaxFiles {
		return nil, nil, &refusedError{fmt.Sprintf("the tree holds more than %d files", treescope.MaxFiles)}
	}
	blobs, err := clone.Blobs(ctx, ids, treescope.MaxFileBytes, maxTreeBytes)
	if err != nil {
		return nil, nil, &refusedError{"a file is larger than the verifier reads, or the tree is"}
	}
	before := Tree{}
	for _, e := range files {
		before[e.Path] = blobs[e.Blob]
	}
	after := Tree{}
	for name, data := range before {
		after[name] = data
	}
	for _, c := range changes {
		if c.Mode == "000000" {
			delete(after, c.Path)
		} else {
			after[c.Path] = blobs[c.Blob]
		}
	}
	return before, after, nil
}

// readList reads one function list of the base commit. A missing open list is an empty one.
func readList(ctx context.Context, clone *repoclone.Clone, commit, name string, optional bool) ([]gate.Function, error) {
	raw, err := clone.Show(ctx, commit, name)
	if optional && (name == "" || errors.Is(err, repoclone.ErrNotFound)) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("prgate: %s of the base branch: %w", name, err)
	}
	list, err := gate.ParseFunctions(raw)
	if err != nil {
		return nil, fmt.Errorf("prgate: %s of the base branch: %w", name, err)
	}
	return list, nil
}

// declared is one header of one source.
type declared struct{ source, state string }

func index(tree Tree, src string) map[uint32][]declared {
	names := make([]string, 0, len(tree))
	for name := range tree {
		if strings.HasPrefix(name, src+"/") && compiled(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := map[uint32][]declared{}
	for _, name := range names {
		for _, h := range gate.HeaderLines(tree[name]) {
			out[h.Address] = append(out[h.Address], declared{name, h.State})
		}
	}
	return out
}

// pick is the source that counts for an address: the listed one when it declares it, else the only one.
func pick(listed string, all []declared) declared {
	for _, d := range all {
		if d.source == listed {
			return d
		}
	}
	if len(all) == 1 {
		return all[0]
	}
	return declared{}
}

// claim fills Claims, the lists and the refusals that need the headers.
func (job *Job) claim(functions []gate.Function, changes []repoclone.Entry, src string) {
	byAddress := map[uint32]gate.Function{}
	for _, f := range functions {
		if _, seen := byAddress[f.Address]; !seen {
			byAddress[f.Address] = f
		}
	}
	// A change to header files alone gates the whole project, so it counts as one piece of work against the limit.
	if d := headersDigest(job.Head, changes); d != "" {
		job.Digests = append(job.Digests, d)
	}
	before, after := index(job.Base, src), index(job.Head, src)
	changed := map[string]bool{}
	// A changed header file can change what any source compiles to, so every matched function is gated again.
	all := false
	for _, c := range changes {
		changed[c.Path] = true
		if strings.HasPrefix(c.Path, "include/") || !compiled(c.Path) {
			all = true
			continue
		}
		if data, ok := job.Head[c.Path]; ok && len(gate.HeaderLines(data)) == 0 {
			job.Refusals = append(job.Refusals, "`"+c.Path+"` has no function header")
		}
	}

	// A source that another one includes changes that one's code too.
	for _, c := range changes {
		if compiled(c.Path) && included(job.Base, c.Path, changed) {
			all = true
		}
	}

	touched := map[uint32]bool{}
	for address, list := range before {
		for _, d := range list {
			if changed[d.source] || all && d.state == stateMatch {
				touched[address] = true
			}
		}
	}
	for address, list := range after {
		for _, d := range list {
			if changed[d.source] || all && d.state == stateMatch {
				touched[address] = true
			}
		}
	}
	addresses := make([]uint32, 0, len(touched))
	for a := range touched {
		addresses = append(addresses, a)
	}
	slices.Sort(addresses)

	for _, address := range addresses {
		fn, known := byAddress[address]
		if !known {
			for _, d := range after[address] {
				if changed[d.source] {
					job.Refusals = append(job.Refusals, fmt.Sprintf("`%s` declares 0x%08x, which is no function of the project", d.source, address))
				}
			}
			continue
		}
		was, now := pick(fn.Source, before[address]), pick(fn.Source, after[address])
		for _, d := range after[address] {
			if changed[d.source] && d.source != now.source && !slices.Contains(before[address], d) {
				job.Refusals = append(job.Refusals, fmt.Sprintf("`%s` declares 0x%08x, which another source declares", d.source, address))
			}
		}
		c := Claim{Name: fn.Name, Address: address, BaseState: was.state, HeadState: now.state,
			Changed: now.source != "" && (now.source != was.source || changed[now.source])}
		// An open function has the size its source declares, so a smaller one would be scored against a part of it.
		if fn.Size == 0 && (was.state == stateMatch || was.state == stateOpen) && (now.state == stateMatch || now.state == stateOpen) {
			if !sameSize(job.Base[was.source], job.Head[now.source]) {
				job.Refusals = append(job.Refusals, fmt.Sprintf("`%s` declares another size than the base branch's source for 0x%08x", now.source, address))
			}
		}
		if fn.Size == 0 && was.state != stateMatch && was.state != stateOpen && (now.state == stateMatch || now.state == stateOpen) {
			job.newOpen = append(job.newOpen, newOpen{fn, now.source})
		}
		if was.state == stateMatch || was.state == stateOpen {
			entry := fn
			entry.Source = was.source
			job.BaseList = append(job.BaseList, entry)
		}
		if now.state == stateMatch || now.state == stateOpen {
			entry := fn
			entry.Source = now.source
			job.HeadList = append(job.HeadList, entry)
			// The size of a matched function is the base branch's: a shorter one would be matched by its beginning.
			if fn.Size > 0 && len(gate.HeaderLines(job.Head[now.source])) == 1 {
				if size, found, err := gate.HeaderSize(job.Head[now.source]); err != nil || found && size != fn.Size {
					job.Refusals = append(job.Refusals, fmt.Sprintf("`%s` declares another size than the base branch lists for 0x%08x", now.source, address))
				}
			}
			if c.Changed {
				job.Digests = append(job.Digests, digest(address, job.Head[now.source], job.Head, changes))
			}
		}
		job.Claims = append(job.Claims, c)
	}
}

// sameSize says whether two sources declare the same size for the gate to read.
func sameSize(a, b []byte) bool {
	as, af, aerr := gate.HeaderSize(a)
	bs, bf, berr := gate.HeaderSize(b)
	return aerr == nil && berr == nil && af == bf && as == bs
}

// included says whether a source that the pull request leaves alone names the file, as one that includes it does. A
// mention in a comment counts too: gating more is the safe side.
func included(base Tree, name string, changed map[string]bool) bool {
	// The whole name, so that a.c is not found in a.cpp, nor init.cpp in GameInit.cpp.
	needle := regexp.MustCompile(`(?:^|[^a-z0-9_])` + regexp.QuoteMeta(strings.ToLower(path.Base(name))) + `(?:$|[^a-z0-9_])`)
	for other, data := range base {
		if other != name && !changed[other] && needle.Match(bytes.ToLower(data)) {
			return true
		}
	}
	return false
}

// digest names the work of one function: its address, its source and every changed header file.
func digest(address uint32, source []byte, head Tree, changes []repoclone.Entry) string {
	h := sha256.New()
	h.Write([]byte(strconv.FormatUint(uint64(address), 16) + "\x00"))
	h.Write(source)
	h.Write([]byte(headersDigest(head, changes)))
	return hex.EncodeToString(h.Sum(nil))
}

// headersDigest names the changed header files and their contents, or is empty when none changed.
func headersDigest(head Tree, changes []repoclone.Entry) string {
	h := sha256.New()
	found := false
	for _, c := range changes {
		if !compiled(c.Path) || strings.HasPrefix(c.Path, "include/") {
			found = true
			h.Write([]byte("\x00" + c.Path + "\x00"))
			h.Write(bytes.TrimSpace(head[c.Path]))
		}
	}
	if !found {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

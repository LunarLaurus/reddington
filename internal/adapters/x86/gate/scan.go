package gate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// sourceExts are the file extensions the tree scan reads.
var sourceExts = map[string]bool{
	".c": true, ".cpp": true, ".cc": true, ".cxx": true, ".h": true, ".hpp": true, ".hh": true, ".inc": true,
}

// borlandConfig is the file BCC32 takes switches from in its working directory, read without regard to case.
const borlandConfig = "bcc32.cfg"

// maxScanFile is the largest source or header the scan reads; a larger one is refused.
const maxScanFile = 4 << 20

// allowedPragmas are the only #pragma directives a source may use. Everything else is refused, because pragmas can
// change compiler switches, emit code or write files.
var allowedPragmas = map[string]bool{
	"pack": true, "warn": true, "argsused": true, "message": true, "once": true, "hdrstop": true,
}

// libraryRe is the one form of #pragma comment a header may hold: the name of a library for the linker, which changes no
// code. The name has no folder.
var libraryRe = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*pragma[ \t]+comment[ \t]*\([ \t]*lib[ \t]*,[ \t]*"[A-Za-z0-9_.+-]+"` +
	`[ \t]*\)[ \t]*(?://[^\n\\]*)?\r?$`)

var (
	pragmaRe  = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*pragma(?:[ \t]+|$)([A-Za-z_0-9]*)`)
	includeRe = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*include[ \t]*(.*)$`)
)

// ScanSource checks one source or header for forbidden tokens, disallowed pragmas and unsafe includes. It returns the
// reason for refusing it, or "" when it is clean.
func ScanSource(src []byte) string {
	return ScanSourceWith(src, Policy{})
}

// ScanSourceWith is ScanSource with the forms that policy lets through. Inline assembly refused where the gate judged the
// file (Policy.Judged) is reported as the token and ForcedAsmRule.
func ScanSourceWith(src []byte, policy Policy) string {
	if policy.BasedExterns {
		src, _ = stripBased(src)
	}
	if tok := ScanForbiddenWith(src, policy); tok != "" {
		if policy.Judged && inList(asmWords, tok) {
			return tok + ForcedAsmRule
		}
		return fmt.Sprintf("the forbidden token %q", tok)
	}
	text := string(src)
	if lineDirectiveRe.MatchString(spliceRe.ReplaceAllString(text, "")) ||
		numberDirectiveRe.MatchString(spliceRe.ReplaceAllString(text, "")) {
		return "a #line directive"
	}
	if policy.Header {
		text = libraryRe.ReplaceAllString(text, "")
	}
	// The directives are read as written and again with continued lines joined and other spellings of "#" replaced.
	for _, form := range []string{text, joinedDirectives(text)} {
		for _, m := range pragmaRe.FindAllStringSubmatch(form, -1) {
			if !allowedPragmas[m[1]] {
				return fmt.Sprintf("the pragma %q", "#pragma "+m[1])
			}
		}
		for _, m := range includeRe.FindAllStringSubmatch(form, -1) {
			operand := strings.TrimSpace(m[1])
			if why := badInclude(operand); why != "" {
				return why
			}
			if why := unscannedInclude(operand); why != "" {
				return why
			}
		}
	}
	return ""
}

// badInclude judges the operand of an #include line.
func badInclude(operand string) string {
	if operand == "" || (operand[0] != '"' && operand[0] != '<') {
		return fmt.Sprintf("an #include whose operand %q is not a quoted or angle-bracket path", operand)
	}
	closer := byte('"')
	if operand[0] == '<' {
		closer = '>'
	}
	end := strings.IndexByte(operand[1:], closer)
	if end < 0 {
		return fmt.Sprintf("an unterminated #include %q", operand)
	}
	p := strings.ReplaceAll(operand[1:1+end], "\\", "/")
	if strings.HasPrefix(p, "/") || (len(p) > 1 && p[1] == ':') {
		return fmt.Sprintf("an #include of the absolute path %q", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Sprintf("an #include of a path with a .. segment: %q", p)
		}
	}
	return ""
}

// scratchDirs holds the scratch directories this process has made and not yet removed. Another job's directory in
// the tree holds only its object and is removed while a scan may walk past it, so the scan skips exactly these: a
// directory a patch adds is never one of them.
var scratchDirs sync.Map

// makeScratch makes a scratch directory under parent ("" for the system's), recorded in scratchDirs until remove has
// removed it.
func makeScratch(parent string) (dir string, remove func(), err error) {
	dir, err = os.MkdirTemp(parent, ".x86gate-")
	if err != nil {
		return "", nil, err
	}
	key := filepath.Clean(dir)
	scratchDirs.Store(key, struct{}{})
	return dir, func() {
		_ = os.RemoveAll(dir)
		scratchDirs.Delete(key)
	}, nil
}

// isCompilerPass reports whether name is one of cl's passes, in any case, bare or as a program or a library.
func isCompilerPass(name string) bool {
	name = strings.ToLower(name)
	if ext := filepath.Ext(name); ext == ".exe" || ext == ".dll" {
		name = strings.TrimSuffix(name, ext)
	}
	return name == "c1" || name == "c1xx" || name == "c2"
}

// ScanTree reads every source and header under root and refuses the first one that ScanSource rejects. A symbolic link
// with a source extension is refused too, since it could point outside the tree. Directories named .git are skipped.
func ScanTree(root string) error {
	return ScanTreeWith(root, TreePolicy{})
}

// ScanTreeWith is ScanTree with the forms that policy lets through, decided file by file. Beside that, a file may not
// include a source file (not a header) that holds inline assembly or a based extern: those are allowed in a file for the
// functions that have it as their source, and an include would bring them into another function.
func ScanTreeWith(root string, policy TreePolicy) error {
	carriers := map[string]bool{}
	includes := map[string][]string{}
	note := func(rel string, raw []byte) {
		carrier, names := fileFacts(raw)
		if carrier {
			carriers[rel] = true
		}
		if len(names) > 0 {
			includes[rel] = names
		}
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		return scanEntryWith(root, p, d, err, policy, note)
	})
	if err != nil {
		return err
	}
	for rel, names := range includes {
		for _, name := range names {
			if path.Ext(name) == "" {
				// An angle-bracket name without an extension means a compiler header; the tree may not answer to it.
				for _, cand := range includeCandidates(rel, name, policy.IncludeDirs) {
					if treeHolds(root, cand) {
						return &RefusedError{Token: "an #include of a file in the tree that the scan does not read", Detail: cand}
					}
				}
				continue
			}
			for _, cand := range includeCandidates(rel, name, policy.IncludeDirs) {
				if carriers[cand] && cand != rel {
					return &RefusedError{Token: "an #include of a source that holds assembly or a based extern", Detail: rel,
						Rule: "includes " + cand + ", which holds inline assembly or a based extern: only headers may be included here"}
				}
			}
		}
	}
	return nil
}

// fileFacts says whether raw holds inline assembly or a based extern (it carries what the policy judges), and which source
// files (not headers) it includes by a quoted path. A file with neither is judged the same under every policy.
func fileFacts(raw []byte) (carrier bool, includedSources []string) {
	_, decls := stripBased(raw)
	carrier = firstAsmWord(raw) != "" || len(decls) > 0
	for _, m := range includeRe.FindAllStringSubmatch(string(raw), -1) {
		if name := quotedInclude(m[1]); isSourceFile(name) {
			includedSources = append(includedSources, name)
		}
		if name, angle := includedName(m[1]); angle && name != "" && path.Ext(name) == "" {
			includedSources = append(includedSources, name)
		}
	}
	return carrier, includedSources
}

// quotedInclude returns the path of an #include "path" operand, or "" for any other operand.
func quotedInclude(operand string) string {
	operand = strings.TrimSpace(operand)
	if len(operand) < 2 || operand[0] != '"' {
		return ""
	}
	if end := strings.IndexByte(operand[1:], '"'); end >= 0 {
		return strings.ReplaceAll(operand[1:1+end], "\\", "/")
	}
	return ""
}

// includeCandidates are the files in the tree that an include of name from rel may mean: beside rel, from the root, and from
// each include directory.
func includeCandidates(rel, name string, dirs []string) []string {
	out := []string{path.Join(path.Dir(rel), name), path.Clean(name)}
	for _, d := range dirs {
		out = append(out, path.Join(filepath.ToSlash(d), name))
	}
	return out
}

// scanEntry scans one entry of the walk under root. An entry that is gone by the time the walk reads it is skipped:
// another job of the same run removes its scratch directory from the tree (a compiler that sees only the current
// directory works there), and what is not there cannot be compiled. The root itself must exist, since a scan of
// nothing has failed.
func scanEntry(root, p string, d fs.DirEntry, err error) error {
	return scanEntryWith(root, p, d, err, TreePolicy{}, nil)
}

// scanEntryWith is scanEntry with the forms that policy lets through. note, when not nil, is given each file that was read,
// by its slash path under root, and its bytes.
func scanEntryWith(root, p string, d fs.DirEntry, err error, policy TreePolicy, note func(rel string, raw []byte)) error {
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && p != root {
			return nil
		}
		return fmt.Errorf("scan %s: %w", p, err)
	}
	if d.IsDir() {
		if _, ours := scratchDirs.Load(filepath.Clean(p)); ours || d.Name() == ".git" {
			return filepath.SkipDir
		}
		return nil
	}
	// BCC32 and CPP32 read switches from this file in the directory they run in, which is the tree.
	if strings.EqualFold(d.Name(), borlandConfig) && filepath.Clean(filepath.Dir(p)) == filepath.Clean(root) {
		//nolint:gosec // G101: the text is a refusal, not a credential
		return &RefusedError{Token: "a compiler configuration file, whose switches no allow list sees", Detail: d.Name()}
	}
	// cl starts its passes by name from the directory it runs in, which for a recompiled one holds the tree's entries.
	if isCompilerPass(d.Name()) && filepath.Clean(filepath.Dir(p)) == filepath.Clean(root) {
		return &RefusedError{Token: "a file the compiler would run in place of its own pass", Detail: d.Name()}
	}
	if !sourceExts[strings.ToLower(filepath.Ext(p))] {
		return nil
	}
	if d.Type()&fs.ModeSymlink != 0 {
		return &RefusedError{Token: "a symbolic link", Detail: p}
	}
	info, err := d.Info()
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("scan %s: %w", p, err)
	}
	if info.Size() > maxScanFile {
		return &RefusedError{Token: "an oversize file (over 4 MiB)", Detail: p}
	}
	if cleanStamp(p, info) {
		return nil
	}
	raw, err := os.ReadFile(p) //nolint:gosec // G304: p comes from walking the scratch tree the gate was told to scan
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("scan %s: %w", p, err)
	}
	rel := p
	if r, relErr := filepath.Rel(root, p); relErr == nil {
		rel = r
	}
	rel = path.Clean(filepath.ToSlash(rel))
	if note != nil {
		note(rel, raw)
	}
	file := Policy{Judged: policy.HandWritten != nil, BasedExterns: policy.BasedExterns && isSourceFile(rel),
		Header: !isSourceFile(rel)}
	if isSourceFile(rel) && policy.HandWritten != nil && firstAsmWord(raw) != "" {
		file.AllowAsm = policy.HandWritten(rel)
	}
	if why := ScanSourceWith(raw, file); why != "" {
		if strings.HasSuffix(why, ForcedAsmRule) {
			return &RefusedError{Token: why, Detail: filepath.ToSlash(p), Rule: why}
		}
		return &RefusedError{Token: why, Detail: filepath.ToSlash(p)}
	}
	// A file that holds assembly or a based extern was judged under this scan's policy, and one that includes a source is
	// part of the include rule. Neither is remembered: the cache holds only files that pass under every policy, so it can
	// never pass, for another function, a file that was allowed for this one.
	if carrier, names := fileFacts(raw); !carrier && len(names) == 0 {
		rememberClean(p, info)
	}
	return nil
}

// Every compile scans the tree, and reading a folder of thousands of sources each time costs far more than the compile.
// A file found clean is not read again while its stamp stays the same. The stamp holds the size and the time of
// change, which anyone who writes the file can set back, so it also holds what a writer cannot set: the inode's own
// change time and its identity (see fileStamp). Where the system gives no such fields, nothing is remembered and every
// file is read on every scan. A file changed in the last settleTime is always read, so that a second write within the
// clock's grain cannot pass unseen.
const settleTime = 2 * time.Second

var cleanFiles sync.Map // absolute path to stamp

func cleanStamp(p string, info fs.FileInfo) bool {
	now, ok := fileStamp(info)
	if !ok {
		return false
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	was, ok := cleanFiles.Load(abs)
	return ok && was == now
}

func rememberClean(p string, info fs.FileInfo) {
	now, ok := fileStamp(info)
	if !ok || time.Since(info.ModTime()) <= settleTime || time.Since(time.Unix(0, now.inodeChanged)) <= settleTime {
		return
	}
	if abs, err := filepath.Abs(p); err == nil {
		cleanFiles.Store(abs, now)
	}
}

// knownClean reports whether the file at p would pass on its earlier scan.
func knownClean(p string) bool {
	info, err := os.Lstat(p)
	return err == nil && cleanStamp(p, info)
}

package gate

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// sourceExts are the file extensions the tree scan reads.
var sourceExts = map[string]bool{
	".c": true, ".cpp": true, ".cc": true, ".cxx": true, ".h": true, ".hpp": true, ".hh": true, ".inc": true,
}

// maxScanFile is the largest source or header the scan reads; a larger one is refused.
const maxScanFile = 4 << 20

// allowedPragmas are the only #pragma directives a source may use. Everything else is refused, because pragmas can
// change compiler switches, emit code or write files.
var allowedPragmas = map[string]bool{
	"pack": true, "warn": true, "argsused": true, "message": true, "once": true, "hdrstop": true,
}

var (
	pragmaRe  = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*pragma(?:[ \t]+|$)([A-Za-z_0-9]*)`)
	includeRe = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*include[ \t]*(.*)$`)
)

// ScanSource checks one source or header for forbidden tokens, disallowed pragmas and unsafe includes. It returns the
// reason for refusing it, or "" when it is clean.
func ScanSource(src []byte) string {
	if tok := ScanForbidden(src); tok != "" {
		return fmt.Sprintf("the forbidden token %q", tok)
	}
	text := string(src)
	for _, m := range pragmaRe.FindAllStringSubmatch(text, -1) {
		if !allowedPragmas[m[1]] {
			return fmt.Sprintf("the pragma %q", "#pragma "+m[1])
		}
	}
	for _, m := range includeRe.FindAllStringSubmatch(text, -1) {
		if why := badInclude(strings.TrimSpace(m[1])); why != "" {
			return why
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

// ScanTree reads every source and header under root and refuses the first one that ScanSource rejects. A symbolic link
// with a source extension is refused too, since it could point outside the tree. Directories named .git are skipped.
func ScanTree(root string) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("scan %s: %w", p, err)
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !sourceExts[strings.ToLower(filepath.Ext(p))] {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return &RefusedError{Token: "a symbolic link", Detail: p}
		}
		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("scan %s: %w", p, err)
		}
		if info.Size() > maxScanFile {
			return &RefusedError{Token: "an oversize file (over 4 MiB)", Detail: p}
		}
		raw, err := os.ReadFile(p) //nolint:gosec // G304: p comes from walking the scratch tree the gate was told to scan
		if err != nil {
			return fmt.Errorf("scan %s: %w", p, err)
		}
		if why := ScanSource(raw); why != "" {
			return &RefusedError{Token: why, Detail: filepath.ToSlash(p)}
		}
		return nil
	})
}

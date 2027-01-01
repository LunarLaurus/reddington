package gate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// writeTree writes the files the scan read, at their own relative paths, into dir and makes the include directories.
// The compiler runs there, so it can open nothing else of the tree, however it spells a name.
func writeTree(dir string, files map[string][]byte, includeDirs []string) error {
	for _, d := range append([]string{"."}, includeDirs...) {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(d)), 0o700); err != nil {
			return fmt.Errorf("copy the scanned files: %w", err)
		}
	}
	for name, raw := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			return fmt.Errorf("copy the scanned files: %w", err)
		}
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			return fmt.Errorf("copy the scanned files: %w", err)
		}
	}
	return nil
}

// lineCommentRe matches a // comment with the lines a backslash joins to it, and, so that no comment starts inside them,
// block comments and string and character literals.
var lineCommentRe = regexp.MustCompile(`(?s)//(?:\\\r?\n|[^\n])*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'`)

// stripLineComments takes the // comments out of a file, keeping its line numbers. IDO 5.3 honours -Xcpluscomm when it
// compiles but not when it only preprocesses, where an apostrophe in such a comment is an unterminated constant. The
// preprocessor's output is what is checked and compiled, so this changes nothing the check relies on.
func stripLineComments(src []byte) []byte {
	return lineCommentRe.ReplaceAllFunc(src, func(m []byte) []byte {
		if len(m) < 2 || m[0] != '/' || m[1] != '/' {
			return m
		}
		return bytes.Repeat([]byte{'\n'}, bytes.Count(m, []byte{'\n'}))
	})
}

// unit is one preprocessing run.
type unit struct {
	comp          Compiler
	mode, program string
	source        string
	flags         []string
	includes      []string
	tree, scratch string
}

// preprocess expands the source in the copied tree, checks what came out and returns the file to compile. Compiling that
// file, and not the source again, is what makes the text checked the text compiled.
func preprocess(ctx context.Context, run Runner, u unit) (string, []byte, error) {
	suffix := ".i"
	if filepath.Ext(u.source) != ".c" {
		suffix = ".ii"
	}
	out := filepath.Join(u.scratch, "unit"+suffix)
	// IDO's -P names its output itself, after the source, in the working directory.
	made := out
	if u.comp.namesPreprocessed {
		base := filepath.Base(u.source)
		made = filepath.Join(u.tree, strings.TrimSuffix(base, filepath.Ext(base))+".i")
		if _, err := os.Lstat(made); !errors.Is(err, fs.ErrNotExist) {
			return "", nil, &RefusedError{Token: "a file where the preprocessor writes", Detail: filepath.Base(made)}
		}
	}
	args := append([]string{u.comp.preprocessSwitch}, u.flags...)
	path := hostPath(u.mode)
	for _, inc := range u.includes {
		args = append(args, "-I", path(inc))
	}
	if !u.comp.namesPreprocessed {
		args = append(args, "-o", path(out))
	}
	args = append(args, path(u.source))
	name, args := hosted(u.mode, u.program, args)
	output, err := run.RunIn(ctx, u.tree, name, args, []string{"TMPDIR=" + u.scratch})
	if err != nil {
		return "", output, &CompileError{Output: string(output), Err: err}
	}
	text, err := readRegular(made)
	if err != nil {
		return "", output, &CompileError{Output: string(output), Err: fmt.Errorf("the preprocessor wrote no file: %w", err)}
	}
	if why := scanExpanded(text, u.comp.pragmas); why != "" {
		return "", output, &RefusedError{Token: why, Detail: "the preprocessed source"}
	}
	if made != out {
		if err := os.WriteFile(out, text, 0o600); err != nil {
			return "", output, fmt.Errorf("write the preprocessed source: %w", err)
		}
	}
	return out, output, nil
}

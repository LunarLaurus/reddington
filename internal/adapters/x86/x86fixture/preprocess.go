package x86fixture

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Preprocess stands in for the preprocessing run of a compile, for a test's stub compiler: it gives the source back as
// it is written, which is what a preprocessor makes of a source without macros. dir is the directory the run works in.
// A direct preprocessing run is answered here (done is true). For a wine batch file it writes what the file's
// preprocessing lines would and returns done false, so that the stub goes on to the compile lines.
func Preprocess(dir, name string, args []string) (out []byte, done bool) {
	if len(args) == 1 && strings.HasSuffix(args[0], ".bat") {
		raw, err := os.ReadFile(host(dir, args[0]))
		if err != nil {
			return nil, false
		}
		for _, line := range strings.Split(string(raw), "\r\n") {
			if IsPreprocessLine(line) {
				preprocessTo(dir, splitWords(line))
			}
		}
		return nil, false
	}
	borland := strings.Contains(strings.ToLower(filepath.Base(strings.ReplaceAll(name, `\`, "/"))), "cpp32")
	msvc := false
	for _, a := range args {
		msvc = msvc || a == "/E"
	}
	if !borland && !msvc {
		return nil, false
	}
	if borland {
		preprocessTo(dir, append([]string{name}, args...))
		return nil, true
	}
	return expanded(dir, args, false), true
}

// IsPreprocessLine reports whether a batch file's line preprocesses rather than compiles.
func IsPreprocessLine(line string) bool {
	return strings.Contains(line, " /E ") || strings.Contains(strings.ToLower(line), "cpp32")
}

// preprocessTo runs one preprocessing command of a batch file or of Borland, writing to its -o file or redirection.
func preprocessTo(dir string, words []string) {
	if len(words) < 2 {
		return
	}
	to, borland := "", strings.Contains(strings.ToLower(words[0]), "cpp32")
	var args []string
	for _, w := range words[1:] {
		switch {
		case strings.HasPrefix(w, ">"):
			to = strings.TrimPrefix(w, ">")
		case borland && strings.HasPrefix(w, "-o"):
			to = strings.TrimPrefix(w, "-o")
		default:
			args = append(args, w)
		}
	}
	if to != "" {
		//nolint:gosec // G703: a test's stub writes where the gate asked
		_ = os.WriteFile(host(dir, to), expanded(dir, args, borland), 0o600)
	}
}

func expanded(dir string, args []string, borland bool) []byte {
	if len(args) == 0 {
		return nil
	}
	src := strings.TrimPrefix(args[len(args)-1], "/Tc")
	raw, err := os.ReadFile(host(dir, src)) //nolint:gosec // G304: the source a test's stub was given
	if err != nil {
		return nil
	}
	var b strings.Builder
	if !borland {
		fmt.Fprintf(&b, "#line 1 \"%s\"\r\n%s", strings.ReplaceAll(src, `\`, `\\`), raw)
		return []byte(b.String())
	}
	for i, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		fmt.Fprintf(&b, "%s %d: %s\r\n", src, i+1, line)
	}
	return []byte(b.String())
}

// host maps a path the program was given to the path on this machine.
func host(dir, p string) string {
	if filepath.Separator == '/' {
		p = strings.ReplaceAll(strings.TrimPrefix(p, "Z:"), `\`, "/")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	return p
}

// splitWords splits a batch line into its words, without the quotes.
func splitWords(line string) []string {
	var (
		words  []string
		cur    strings.Builder
		quoted bool
	)
	for _, r := range line {
		switch {
		case r == '"':
			quoted = !quoted
		case r == ' ' && !quoted:
			words = append(words, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(words, cur.String())
}

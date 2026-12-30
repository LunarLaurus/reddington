// Package learn reads what a project's matched sources declare about functions and globals, and writes it into
// candidate sources that declare the same names differently. A matched source is the best witness there is for a
// signature: the gate has accepted the code that it compiles to.
//
// What is written into a candidate is made of plain types only, because it does not have another source's structures.
// Header gives the structures too, for a converter that writes the types a source needs.
package learn

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"reddington/internal/foreign"
)

var (
	matched = regexp.MustCompile(`(?m)^// 0x[0-9a-fA-F]{8} MATCH\b`)
	comment = regexp.MustCompile(`//[^\n]*`)
	// ret, calling convention, name, parameters, and what follows them
	function = regexp.MustCompile(`(?m)^(extern[ \t]+)?([A-Za-z_][\w \t]*?[ \t*]+)((?:__\w+[ \t]+)?)(fn_[0-9a-f]{8})\(([^()]*)\)[ \t\n]*([;{])`)
	global   = regexp.MustCompile(`(?m)^extern[ \t]+([A-Za-z_][\w \t]*?[ \t*]+)(g_[0-9a-f]{8})(\[\d*\])?;`)
	word     = regexp.MustCompile(`[A-Za-z_]\w*`)
)

var plainWords = map[string]bool{"void": true, "char": true, "short": true, "int": true, "long": true, "unsigned": true,
	"signed": true, "float": true, "double": true, "const": true}

type signature struct {
	ret, conv string
	params    []string // types only
	defined   bool
}

// Set is what has been learned.
type Set struct {
	functions map[string]signature
	globals   map[string]map[string]int // name -> declaration -> how often
	declared  []string                  // the matched sources and the headers, as they are
}

// New is an empty set.
func New() *Set { return &Set{functions: map[string]signature{}, globals: map[string]map[string]int{}} }

// Load reads every matched source under the folders.
func Load(dirs []string) (*Set, error) {
	s := New()
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(path) != ".cpp" && filepath.Ext(path) != ".c" && filepath.Ext(path) != ".h" {
				return err
			}
			raw, err := os.ReadFile(path) //nolint:gosec // G304: a file of the folder the caller names
			if err != nil {
				return err
			}
			if filepath.Ext(path) == ".h" {
				s.declared = append(s.declared, string(raw))
			} else {
				s.Add(string(raw))
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Add learns from one source, if it says that it matches.
func (s *Set) Add(text string) {
	text = strings.ReplaceAll(text, "\r", "")
	if !matched.MatchString(text) {
		return
	}
	s.declared = append(s.declared, text)
	text = comment.ReplaceAllString(text, "")
	for _, m := range function.FindAllStringSubmatch(text, -1) {
		sig := signature{ret: strings.TrimSpace(m[2]), conv: strings.TrimSpace(m[3]), defined: m[6] == "{"}
		ok := plain(sig.ret)
		for _, p := range split(m[5]) {
			t := typeOfParam(p)
			ok = ok && plain(t)
			sig.params = append(sig.params, t)
		}
		if old, have := s.functions[m[4]]; ok && (!have || sig.defined && !old.defined) {
			s.functions[m[4]] = sig
		}
	}
	for _, m := range global.FindAllStringSubmatch(text, -1) {
		t := strings.TrimSpace(m[1])
		if !plain(t) {
			continue
		}
		if s.globals[m[2]] == nil {
			s.globals[m[2]] = map[string]int{}
		}
		s.globals[m[2]][t+" "+m[2]+m[3]]++
	}
}

func plain(t string) bool {
	words := word.FindAllString(t, -1)
	for _, w := range words {
		if !plainWords[w] {
			return false
		}
	}
	return len(words) > 0
}

func split(list string) []string {
	list = strings.TrimSpace(list)
	if list == "" || list == "void" {
		return nil
	}
	return strings.Split(list, ",")
}

// typeOfParam is a parameter without its name.
func typeOfParam(p string) string {
	p = strings.TrimSpace(p)
	if i := strings.LastIndexAny(p, " \t*"); i >= 0 {
		if last := p[i+1:]; last != "" && !plainWords[last] {
			p = p[:i+1]
		}
	}
	return strings.TrimSpace(p)
}

// Teach is the source with what has been learned in place of its own declarations of functions and globals, and
// whether that changed anything. A function the source defines keeps the names of its parameters, and is changed only
// when it has as many as the learned one.
func (s *Set) Teach(text string) (string, bool) {
	out := function.ReplaceAllStringFunc(text, func(at string) string {
		m := function.FindStringSubmatch(at)
		sig, ok := s.functions[m[4]]
		if !ok {
			return at
		}
		params := sig.params
		if m[6] == "{" {
			own := split(m[5])
			if len(own) != len(sig.params) {
				return at
			}
			params = make([]string, len(own))
			for i, p := range own {
				p = strings.TrimSpace(p)
				params[i] = sig.params[i] + " " + strings.TrimSpace(p[len(typeOfParam(p)):])
			}
		}
		conv := m[3]
		if sig.conv != "" {
			conv = sig.conv + " "
		}
		list := strings.Join(params, ", ")
		tail := at[strings.LastIndex(at, ")"):]
		return m[1] + sig.ret + " " + conv + m[4] + "(" + list + tail
	})
	out = global.ReplaceAllStringFunc(out, func(at string) string {
		m := global.FindStringSubmatch(at)
		var best []string
		for d := range s.globals[m[2]] {
			best = append(best, d)
		}
		if len(best) == 0 {
			return at
		}
		sort.Slice(best, func(i, j int) bool {
			a, b := s.globals[m[2]][best[i]], s.globals[m[2]][best[j]]
			return a > b || a == b && best[i] < best[j]
		})
		return "extern " + best[0] + ";"
	})
	return out, out != text
}

// Header is what the matched sources and headers declare, structures included, as one header.
func (s *Set) Header() string { return foreign.Learn(s.declared) }

// Entries is Header one declaration at a time.
func (s *Set) Entries() []foreign.Entry { return foreign.Entries(s.declared) }

// Len counts the learned functions and globals.
func (s *Set) Len() (int, int) { return len(s.functions), len(s.globals) }

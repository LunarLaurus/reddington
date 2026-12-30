// Package settings is the one place a Reddington command declares what a deployment may configure. A setting is declared
// once, as a Spec: its flag, its environment variable (always REDDINGTON_ and upper case), optional older environment
// names, a key in the file layers, a default and its help text. A Set binds specs to a flag.FlagSet and resolves each
// value with the precedence flag, then environment, then file layers, then default.
//
// A secret setting never carries a secret by value into a log, a help text or an error from this package. Credentials
// themselves are not settings: a setting only names where a credential lives (see platform.Keyring), and the value is
// fetched by the code that uses it.
package settings

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Lookup reads one environment variable. An empty result means the variable is unset, as everywhere in Reddington.
type Lookup func(name string) string

// ProcessEnv is the Lookup over the process environment. It is the only place the settings read os.Getenv.
func ProcessEnv(name string) string { return os.Getenv(name) }

// Layer is one file-like source below the environment, such as a local settings file. Get returns the value for a Spec's
// FileKey, or an empty string when the layer has none.
type Layer struct {
	Name string
	Get  func(key string) string
}

// Kind is the type of a setting's value.
type Kind int

// The value kinds. A list is repeated on the command line and split on the OS path list separator in the environment.
const (
	KindString Kind = iota
	KindInt
	KindBool
	KindDuration
	KindList
)

// String names the kind for the reference document.
func (k Kind) String() string {
	return [...]string{"string", "integer", "boolean", "duration", "list"}[k]
}

// RedactedMark replaces a secret setting's value wherever settings are shown.
const RedactedMark = "<redacted>"

// Spec declares one setting.
type Spec struct {
	// Key is the unique dotted identifier, for example "worker.server". Errors name it.
	Key string
	// Command is the command (or "all") the setting belongs to; the reference document groups by it.
	Command string
	// Flag is the command-line flag name without dashes. Empty for a setting with no flag.
	Flag string
	// Env is the environment variable, REDDINGTON_ plus upper case words. Empty for a setting with no variable.
	Env string
	// EnvAliases are older variable names that still work. The primary Env wins when both are set.
	EnvAliases []string
	// SharesEnv allows the Env to be declared by more than one setting, for subcommands that share one meaning.
	SharesEnv bool
	// FileKey is the key the file layers are asked for. Empty for a setting no file layer can hold.
	FileKey string
	// Kind is the value type.
	Kind Kind
	// Default is the default as text. A secret has none.
	Default string
	// DefaultDoc describes a default that is computed (a directory under the user's config dir), for the document.
	DefaultDoc string
	// Help is the one-line description shown by --help and in the reference document.
	Help string
	// Secret marks a setting whose value must never be printed, logged or shown as a default.
	Secret bool
	// FlagOnly, when set, is the reason the setting has no environment variable or file key: a per-run argument, an
	// explicit opt-in or a check that must not be loosened from outside the command line.
	FlagOnly string
}

// EnvNames lists the primary variable first, then the aliases.
func (sp Spec) EnvNames() []string {
	var names []string
	if sp.Env != "" {
		names = append(names, sp.Env)
	}
	return append(names, sp.EnvAliases...)
}

// WithDefault returns the spec with a computed default.
func (sp Spec) WithDefault(def string) Spec {
	sp.Default = def
	return sp
}

// FromEnv returns the first non-empty value among the spec's variable names, or an empty string.
func FromEnv(lookup Lookup, sp Spec) string {
	value, _ := fromEnv(lookup, sp)
	return value
}

func fromEnv(lookup Lookup, sp Spec) (value, name string) {
	if lookup == nil || sp.FlagOnly != "" {
		return "", ""
	}
	for _, n := range sp.EnvNames() {
		if v := lookup(n); v != "" {
			return v, n
		}
	}
	return "", ""
}

type entry struct {
	spec   Spec
	fs     *flag.FlagSet
	name   string
	source string
}

// Set binds specs to one flag.FlagSet and resolves them.
type Set struct {
	fs      *flag.FlagSet
	hidden  *flag.FlagSet
	lookup  Lookup
	layers  []Layer
	entries []*entry
}

// New returns a Set over fs. lookup reads the environment (ProcessEnv when nil); layers are the file sources, highest
// precedence first.
func New(fs *flag.FlagSet, lookup Lookup, layers ...Layer) *Set {
	if lookup == nil {
		lookup = ProcessEnv
	}
	hidden := flag.NewFlagSet(fs.Name()+" settings", flag.ContinueOnError)
	return &Set{fs: fs, hidden: hidden, lookup: lookup, layers: layers}
}

func (s *Set) declare(sp Spec, want Kind, define func(fs *flag.FlagSet, name string)) {
	if sp.Kind != want {
		panic(fmt.Sprintf("settings: %s is declared as %v but bound as %v", sp.Key, sp.Kind, want))
	}
	if sp.Secret && sp.Default != "" {
		panic("settings: secret " + sp.Key + " must not have a default")
	}
	e := &entry{spec: sp, fs: s.hidden, name: sp.Key, source: "default"}
	if sp.Flag != "" {
		e.fs, e.name = s.fs, sp.Flag
	}
	define(e.fs, e.name)
	s.entries = append(s.entries, e)
}

// usageOf is the help text of a flag, with the name of its environment variable when it has one.
func usageOf(sp Spec) string {
	if sp.Env == "" || sp.FlagOnly != "" {
		return sp.Help
	}
	return sp.Help + " [env " + sp.Env + "]"
}

func defaultOf(sp Spec) string {
	if sp.Secret {
		return ""
	}
	return sp.Default
}

// StringVar binds a string setting to p.
func (s *Set) StringVar(p *string, sp Spec) {
	s.declare(sp, KindString, func(fs *flag.FlagSet, name string) { fs.StringVar(p, name, defaultOf(sp), usageOf(sp)) })
}

// String binds a string setting and returns its value pointer.
func (s *Set) String(sp Spec) *string {
	p := new(string)
	s.StringVar(p, sp)
	return p
}

// IntVar binds an integer setting to p.
func (s *Set) IntVar(p *int, sp Spec) {
	def := 0
	if d := defaultOf(sp); d != "" {
		n, err := strconv.Atoi(d)
		if err != nil {
			panic("settings: default of " + sp.Key + " is not an integer")
		}
		def = n
	}
	s.declare(sp, KindInt, func(fs *flag.FlagSet, name string) { fs.IntVar(p, name, def, usageOf(sp)) })
}

// Int binds an integer setting and returns its value pointer.
func (s *Set) Int(sp Spec) *int {
	p := new(int)
	s.IntVar(p, sp)
	return p
}

// BoolVar binds a boolean setting to p.
func (s *Set) BoolVar(p *bool, sp Spec) {
	def := defaultOf(sp) == "true"
	s.declare(sp, KindBool, func(fs *flag.FlagSet, name string) { fs.BoolVar(p, name, def, usageOf(sp)) })
}

// Bool binds a boolean setting and returns its value pointer.
func (s *Set) Bool(sp Spec) *bool {
	p := new(bool)
	s.BoolVar(p, sp)
	return p
}

// DurationVar binds a duration setting to p.
func (s *Set) DurationVar(p *time.Duration, sp Spec) {
	var def time.Duration
	if d := defaultOf(sp); d != "" {
		parsed, err := time.ParseDuration(d)
		if err != nil {
			panic("settings: default of " + sp.Key + " is not a duration")
		}
		def = parsed
	}
	s.declare(sp, KindDuration, func(fs *flag.FlagSet, name string) { fs.DurationVar(p, name, def, usageOf(sp)) })
}

// Duration binds a duration setting and returns its value pointer.
func (s *Set) Duration(sp Spec) *time.Duration {
	p := new(time.Duration)
	s.DurationVar(p, sp)
	return p
}

// List binds a repeatable setting and returns its value pointer. The values keep the order they were given in.
func (s *Set) List(sp Spec) *[]string {
	p := new([]string)
	s.ListVar(p, sp)
	return p
}

// ListVar binds a repeatable setting to p.
func (s *Set) ListVar(p *[]string, sp Spec) {
	s.declare(sp, KindList, func(fs *flag.FlagSet, name string) { fs.Var((*listValue)(p), name, usageOf(sp)) })
}

// listValue collects each use of a repeatable flag.
type listValue []string

func (l *listValue) String() string {
	if l == nil {
		return ""
	}
	return strings.Join(*l, string(os.PathListSeparator))
}

func (l *listValue) Set(v string) error {
	*l = append(*l, v)
	return nil
}

// Parse parses args on the flag set, then resolves every setting the command line did not give.
func (s *Set) Parse(args []string) error {
	if Capture(s.fs) {
		return ErrDescribe
	}
	if err := s.fs.Parse(args); err != nil {
		return err
	}
	return s.Resolve()
}

// Resolve applies environment, file layers and defaults to every setting no flag gave. It is for a caller that parsed the
// flag set itself.
func (s *Set) Resolve() error {
	given := map[string]bool{}
	s.fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	for _, e := range s.entries {
		if e.fs == s.fs && given[e.name] {
			e.source = "flag"
			continue
		}
		if err := s.apply(e); err != nil {
			return err
		}
	}
	return nil
}

func (s *Set) apply(e *entry) error {
	if value, name := fromEnv(s.lookup, e.spec); value != "" {
		e.source = "env " + name
		return setValue(e, value, "environment variable "+name)
	}
	if e.spec.FileKey != "" && e.spec.FlagOnly == "" {
		for _, layer := range s.layers {
			if layer.Get == nil {
				continue
			}
			if value := layer.Get(e.spec.FileKey); value != "" {
				e.source = layer.Name
				return setValue(e, value, layer.Name)
			}
		}
	}
	e.source = "default"
	return nil
}

func setValue(e *entry, value, from string) error {
	f := e.fs.Lookup(e.name)
	parts := []string{value}
	if e.spec.Kind == KindList {
		parts = strings.Split(value, string(os.PathListSeparator))
	}
	for _, part := range parts {
		if part == "" {
			continue
		}
		if err := f.Value.Set(part); err != nil {
			if e.spec.Secret {
				return fmt.Errorf("setting %q from %s: the value is not a valid %v (not shown)", e.spec.Key, from, e.spec.Kind)
			}
			return fmt.Errorf("setting %q from %s: %w", e.spec.Key, from, err)
		}
	}
	return nil
}

// MapDefaults passes every string setting that was left at its default through place, by its key and default, and takes
// what place gives. Call it after Parse: a command uses it to put a default file into the folder of the program it acts on.
func (s *Set) MapDefaults(place func(key, value string) (string, error)) error {
	for _, e := range s.entries {
		if e.source != "default" || e.spec.Kind != KindString {
			continue
		}
		f := e.fs.Lookup(e.name)
		value, err := place(e.spec.Key, f.Value.String())
		if err != nil {
			return err
		}
		if value != f.Value.String() {
			if err := f.Value.Set(value); err != nil {
				return fmt.Errorf("setting %q: %w", e.spec.Key, err)
			}
		}
	}
	return nil
}

// Source says where a setting's value came from: "flag", "env NAME", a layer's name or "default".
func (s *Set) Source(key string) string {
	for _, e := range s.entries {
		if e.spec.Key == key {
			return e.source
		}
	}
	return ""
}

// Dump lists every setting with its value and source, one per line and sorted by key. A secret shows RedactedMark when it
// has a value, so the output is safe to log.
func (s *Set) Dump() string {
	lines := make([]string, 0, len(s.entries))
	for _, e := range s.entries {
		value := e.fs.Lookup(e.name).Value.String()
		if e.spec.Secret && value != "" {
			value = RedactedMark
		}
		lines = append(lines, fmt.Sprintf("%s = %s (%s)", e.spec.Key, value, e.source))
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

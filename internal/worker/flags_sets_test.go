package worker

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
	"reddington/internal/engine"
	"reddington/internal/protocol"
)

// matchedList writes a function list of one entry per switch set, the first being ww_1 (the function the run works on).
func matchedList(sets ...string) string {
	var b strings.Builder
	for i, set := range sets {
		fmt.Fprintf(&b, "[[function]]\nname = \"ww_%d\"\nsource = \"src/ww_%d.cpp\"\naddress = \"0x%08x\"\nsize = 6\nflags = %q\n",
			i+1, i+1, 0x401000+0x10*i, set)
	}
	return b.String()
}

func flagNames(t *testing.T, gen engine.Generator) []string {
	t.Helper()
	got, err := gen.Generate("h", 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range got {
		out = append(out, strings.TrimPrefix(c.Name, "flags:"))
	}
	return out
}

func flagsConfig(compilerID, list string) (*config.Config, Options, string) {
	cfg := &config.Config{}
	cfg.Toolchain.CompilerID = compilerID
	return cfg, Options{Function: "ww_1", served: protocol.RunData{Functions: sha(list)}}, list
}

func runFlags(t *testing.T, compilerID, list string) ([]string, error) {
	t.Helper()
	cfg, opts, text := flagsConfig(compilerID, list)
	path, _ := listFile(t, text)
	opts.FunctionsFile = path
	gen, err := newGenerator("flags", flagsBase(), cfg, opts)
	if err != nil {
		return nil, err
	}
	return flagNames(t, gen), nil
}

// A Borland project is offered the sets its own matched functions use, the most used first, then the family's default sets
// the list never used, up to six.
func TestFlagsOffersTheSetsOfTheProjectsMatchedList(t *testing.T) {
	got, err := runFlags(t, "borland-cpp-4.5", matchedList("-3 -O1", "-3 -O1", "-3 -r-", "-3"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "-3 -O1|-3|-3 -r-|-3 -O1 -r-|-3 -O2|-3 -O2 -r-"; strings.Join(got, "|") != want {
		t.Fatalf("candidates = %q, want %q", strings.Join(got, "|"), want)
	}
}

// A matched set plus a default the list never used: the function's real switches need not have been used by the project yet.
func TestFlagsAddsTheFamilysDefaultsTheListNeverUsed(t *testing.T) {
	got, err := runFlags(t, "borland-cpp-4.5", matchedList("-3 -O1"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "-3 -O1|-3|-3 -r-|-3 -O1 -r-|-3 -O2|-3 -O2 -r-"; strings.Join(got, "|") != want {
		t.Fatalf("candidates = %q, want the matched set first, then the defaults it lacks: %q", strings.Join(got, "|"), want)
	}
	found := false
	for _, s := range got {
		found = found || s == "-3 -O2"
	}
	if !found {
		t.Error("-3 -O2, a default the list never used, was not offered")
	}
}

// A Visual C++ project gets cl switches checked against the coff allow list, and never a Borland one.
func TestFlagsOffersClSwitchesToAMsvcProject(t *testing.T) {
	got, err := runFlags(t, "msvc-6.0", matchedList("/O2", "/O2", "/O1", "/O2 /Oy-"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "/O2|/O1|/O2 /Oy-|/Ox|/Od|/O1 /Oy-"; strings.Join(got, "|") != want {
		t.Fatalf("candidates = %q, want %q", strings.Join(got, "|"), want)
	}
	for _, name := range got {
		if strings.HasPrefix(name, "-") {
			t.Errorf("a Borland switch set %q was offered to a Visual C++ project", name)
		}
	}
}

// A matched list holding a switch the family's allow list refuses is an error, never a proposal the gate would refuse.
func TestFlagsRefusesAMatchedSetOutsideTheAllowList(t *testing.T) {
	if _, err := runFlags(t, "msvc-6.0", matchedList("/O2", "-3 -O1")); err == nil {
		t.Fatal("a Borland set in a Visual C++ project's matched list was accepted")
	}
	if _, err := runFlags(t, "borland-cpp-4.5", matchedList("-3", "/O2")); err == nil {
		t.Fatal("a cl set in a Borland project's matched list was accepted")
	}
}

// Never more than six sets: the cost per function is what the fixed Borland list was.
func TestFlagsOffersAtMostSixSets(t *testing.T) {
	got, err := runFlags(t, "borland-cpp-4.5", matchedList("-3", "-3 -O1", "-3 -O2", "-3 -r-", "-3 -O1 -r-", "-3 -O2 -r-", "-3 -O1 -O2"))
	if err != nil || len(got) != 6 {
		t.Fatalf("%d candidates (%v), err %v, want 6", len(got), got, err)
	}
}

// Entries with no switches say nothing, and the set the header already declares is left out.
func TestFlagsSkipsEmptyEntriesAndTheHeadersOwnSet(t *testing.T) {
	list := matchedList("", "-3 -O1", "-3 -O2")
	cfg, opts, text := flagsConfig("borland-cpp-4.5", list)
	path, _ := listFile(t, text)
	opts.FunctionsFile = path
	base := flagsBase()
	base["src/ww_1.cpp"] = []byte("// 0x00401000 OPEN flags=-3 -O1\nvoid f();\n")
	gen, err := newGenerator("flags", base, cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(flagNames(t, gen), "|"); got != "-3 -O2|-3|-3 -r-|-3 -O1 -r-|-3 -O2 -r-" {
		t.Fatalf("candidates = %q, want every set but the header's -3 -O1", got)
	}
}

// An open run reads the function from the open list and the sets from the matched list beside the config; with nothing
// matched the family's starting switches are the one set.
func TestFlagsOnAnOpenFunctionTakesItsSetsFromTheMatchedListBesideTheConfig(t *testing.T) {
	open := "[[function]]\nname = \"ww_1\"\nsource = \"src/ww_1.cpp\"\naddress = \"0x00401000\"\ngap = 16\n"
	cases := []struct {
		compiler, matched, want string
	}{
		{"msvc-6.0", matchedList("/O1", "/O1", "/O2"), "/O1|/O2|/Ox|/Od|/O2 /Oy-|/O1 /Oy-"},
		{"msvc-6.0", "", "/O2|/O1|/Ox|/Od|/O2 /Oy-|/O1 /Oy-"},
		{"borland-cpp-4.5", "", "-3|-3 -r-|-3 -O1|-3 -O1 -r-|-3 -O2|-3 -O2 -r-"},
		{"borland-4.52", matchedList("-3 -O2"), "-3 -O2|-3|-3 -r-|-3 -O1|-3 -O1 -r-|-3 -O2 -r-"},
	}
	for _, c := range cases {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "open.toml"), []byte(open), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "functions.toml"), []byte(c.matched), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{}
		cfg.Toolchain.CompilerID = c.compiler
		cfg.Work.Functions = "functions.toml"
		opts := Options{Function: "ww_1", FunctionsFile: filepath.Join(dir, "open.toml"), OpenList: true,
			ConfigPath: filepath.Join(dir, "config.toml"), served: protocol.RunData{Functions: sha(c.matched), Open: sha(open)}}
		gen, err := newGenerator("flags", flagsBase(), cfg, opts)
		if err != nil {
			t.Fatalf("%s: %v", c.compiler, err)
		}
		if got := strings.Join(flagNames(t, gen), "|"); got != c.want {
			t.Errorf("%s with %q matched: candidates %q, want %q", c.compiler, c.matched, got, c.want)
		}
	}
}

// A compiler with no switch rules in the gate gets no flags candidates at all.
func TestFlagsRefusesACompilerWithNoSwitchRules(t *testing.T) {
	if _, err := runFlags(t, "ido5.3-recomp", matchedList("-3")); err == nil {
		t.Fatal("a compiler of no known family was given switch sets")
	}
}

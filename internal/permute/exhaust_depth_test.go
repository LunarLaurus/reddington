package permute

import (
	"strings"
	"testing"

	"reddington/internal/csrc"
)

type asked struct{ same bool }

func (a asked) Same() bool             { return a.same }
func (a asked) Distance() float64      { return 1 }
func (a asked) Wrong() map[int]float64 { return nil }

// Both matches that had to be written by hand for Borland: arms the wrong way round, one of them with its own return.
func TestByDepthReachesSwappedArmsWithTheirOwnReturns(t *testing.T) {
	for name, pair := range map[string][2]string{
		"swapped": {"void f(int a)\n{\n    if (a > 8) {\n        g();\n    } else {\n        h();\n        return;\n    }\n}\n",
			"void f(int a)\n{\n    if (a <= 8) {\n        h();\n        return;\n    } else {\n        g();\n    }\n}\n"},
		"own return": {"void f(int a)\n{\n    if (a > 8) {\n        g();\n    } else {\n        h();\n        return;\n    }\n}\n",
			"void f(int a)\n{\n    if (a <= 8) {\n        h();\n        return;\n    } else {\n        g();\n        return;\n    }\n}\n"},
	} {
		draft, err := csrc.Parse(pair[0])
		if err != nil {
			t.Fatal(err)
		}
		want, err := csrc.Parse(pair[1])
		if err != nil {
			t.Fatal(err)
		}
		compile := func(texts []string) ([]Compiled, error) {
			var out []Compiled
			for i, text := range texts {
				same := text == want.String()
				out = append(out, Compiled{Index: i, Code: asked{same}, Equal: func() bool { return same }})
			}
			return out, nil
		}
		res, err := ByDepth(Options{Batch: 4}, []*csrc.File{draft}, compile, 50, 2)
		if err != nil || !res.Found {
			t.Errorf("%s: not reached in %d spellings (%v)", name, res.Tried, err)
		}
	}
}

// A compiler's own endings are spelled from text, and the search has to try them on what it reaches, not only on the
// drafts.
func TestByDepthTriesTheCompilersSpellingsOnWhatItReaches(t *testing.T) {
	draft, err := csrc.Parse("int f(int a)\n{\n    if (a) {\n        g();\n    } else {\n        h();\n    }\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	compile := func(texts []string) ([]Compiled, error) {
		var out []Compiled
		for i, text := range texts {
			same := strings.Contains(text, "if (!a)") && strings.HasSuffix(text, "// ending\n")
			out = append(out, Compiled{Index: i, Code: asked{same}, Equal: func() bool { return same }})
		}
		return out, nil
	}
	also := func(text string) []string { return []string{text + "// ending\n"} }
	res, err := ByDepth(Options{Batch: 4, Also: also}, []*csrc.File{draft}, compile, 50, 1)
	if err != nil || !res.Found || !strings.HasSuffix(res.Source, "// ending\n") {
		t.Errorf("not reached in %d spellings (%v)", res.Tried, err)
	}
}

func TestByDepthGivesTheSameResultTwice(t *testing.T) {
	text := "int f(int a)\n{\n    if (a) {\n        g();\n    } else {\n        h();\n    }\n}\n"
	run := func() Result {
		draft, err := csrc.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		compile := func(texts []string) ([]Compiled, error) {
			var out []Compiled
			for i := range texts {
				out = append(out, Compiled{Index: i, Code: asked{false}, Equal: func() bool { return false }})
			}
			return out, nil
		}
		res, err := ByDepth(Options{Batch: 4}, []*csrc.File{draft}, compile, 5, 2)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if a, b := run(), run(); a.Source != b.Source || a.Tried != b.Tried {
		t.Errorf("%d %q, then %d %q", a.Tried, a.Source, b.Tried, b.Source)
	}
}

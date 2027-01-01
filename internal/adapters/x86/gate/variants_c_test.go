package gate

import (
	"context"
	"os"
	"reddington/internal/adapters/x86/x86fixture"
	"strings"
	"testing"
)

type spellingRecorder struct{ file, text string }

func (r *spellingRecorder) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	r.file = args[len(args)-1]
	raw, err := os.ReadFile(r.file)
	r.text = string(raw)
	return []byte("stop"), err
}

// A C source must be spelled and compiled as C: a .cpp file or a namespace would make the compiler read it as C++.
func TestSpellingsOfACSourceAreCompiledAsC(t *testing.T) {
	cfg := workspace(t, []byte{0xc3}, "")
	cfg.Function.Source = "f.c"
	run := &spellingRecorder{}
	v, err := NewVariants(cfg, run)
	if err != nil {
		t.Fatal(err)
	}
	v.Batch = maxBatch
	if _, err := v.Compile(context.Background(), cfg.Function, []string{"void a(void) {}\n", "void b(void) {}\n"}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(run.file, ".c") || strings.Contains(run.text, "namespace") {
		t.Errorf("compiled %s:\n%s", run.file, run.text)
	}
}

// Every command names a candidate after its source's language.
func TestSourceExtKeepsTheLanguage(t *testing.T) {
	for source, want := range map[string]string{"a.c": ".c", "A.C": ".c", "a.cpp": ".cpp", "": ".cpp"} {
		if got := SourceExt(source); got != want {
			t.Errorf("%q: %s, want %s", source, got, want)
		}
	}
}

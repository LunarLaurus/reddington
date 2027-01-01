package gate

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"reddington/internal/adapters/x86/x86fixture"
)

// spaceRunner compiles a batch: "right" in a namespace gives the target's getter, "wrong" another one. A namespace that
// holds "broken" is an error on its line, as Visual C++ prints it.
// With decoy set, each namespace also holds a function whose name merely ends in the symbol, "?xfn_00401000@...".
type spaceRunner struct {
	runs  int
	decoy bool
}

var spaceRE = regexp.MustCompile(`^namespace (v\d+) \{$`)

func (r *spaceRunner) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	r.runs++
	src, err := os.ReadFile(args[len(args)-1])
	if err != nil {
		return nil, err
	}
	if strings.Contains(string(src), "endless") {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	var funcs []x86fixture.Func
	space, out := "", ""
	for i, l := range strings.Split(string(src), "\n") {
		if m := spaceRE.FindStringSubmatch(l); m != nil {
			space = m[1]
		}
		switch {
		case strings.Contains(l, "broken"):
			out += fmt.Sprintf("variants.cpp(%d) : error C2065: 'broken' : undeclared identifier\n", i+1)
		case strings.Contains(l, "right"), strings.Contains(l, "wrong"):
			code := []byte{0x8b, 0x41, 0x08, 0xc3}
			if strings.Contains(l, "wrong") {
				code[2] = 0x0c
			}
			funcs = append(funcs, x86fixture.Func{Name: "?fn_00401000@" + space + "@@YAHXZ", Code: code})
			if r.decoy {
				funcs = append(funcs, x86fixture.Func{Name: "?xfn_00401000@" + space + "@@YAHXZ", Code: code})
			}
		}
	}
	if out != "" {
		return []byte(out), fmt.Errorf("exit status 2")
	}
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "/Fo"); ok {
			return nil, os.WriteFile(p, x86fixture.COFF(funcs), 0o600)
		}
	}
	return nil, fmt.Errorf("no /Fo argument")
}

func TestVariantsAreCompiledTogetherAndJudgedOneByOne(t *testing.T) {
	cfg := workspace(t, []byte{0x8b, 0x41, 0x08, 0xc3}, "int f();")
	cfg.ObjFormat, cfg.SymbolsFromNames = "coff", true
	cfg.Function.Flags, cfg.Function.Size = "/O2", 4
	cfg.Function.Symbol = ""
	run := &spaceRunner{}
	v, err := NewVariants(cfg, run)
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{"#include <string.h>\n// wrong\n", "// broken\n", "#include <string.h>\n\n// right\n", "// __asm right\n", "// right\n"}
	got, err := v.Compile(context.Background(), cfg.Function, texts)
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	for _, x := range got {
		said = append(said, fmt.Sprint(x.Index, v.Judge(cfg.Function, x).Same))
	}
	if want := "0 false, 2 true, 4 true"; strings.Join(said, ", ") != want {
		t.Errorf("judged %v, want %s", said, want)
	}
	if run.runs != 2 {
		t.Errorf("%d runs of the compiler, want one for the batch and one without the broken spelling", run.runs)
	}
	raw, err := os.ReadFile("variants.cpp")
	if err != nil || strings.Count(string(raw), "#include") != 1 || !strings.HasPrefix(string(raw), "#include") {
		t.Errorf("the include is not in front, once (%v):\n%s", err, raw)
	}
}

func TestAFunctionWhoseNameOnlyEndsInTheSymbolIsNotTakenForIt(t *testing.T) {
	cfg := workspace(t, []byte{0x8b, 0x41, 0x08, 0xc3}, "int f();")
	cfg.ObjFormat, cfg.SymbolsFromNames = "coff", true
	cfg.Function.Flags, cfg.Function.Size, cfg.Function.Symbol = "/O2", 4, ""
	v, err := NewVariants(cfg, &spaceRunner{decoy: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.Compile(context.Background(), cfg.Function, []string{"// wrong\n", "// right\n"})
	if err != nil || len(got) != 2 {
		t.Fatalf("%d compiled (%v), want both spellings found among the decoys", len(got), err)
	}
	if v.Judge(cfg.Function, got[0]).Same || !v.Judge(cfg.Function, got[1]).Same {
		t.Error("a decoy was judged in place of the symbol")
	}
}

func TestASpellingTheCompilerNeverFinishesIsLeftOut(t *testing.T) {
	cfg := workspace(t, []byte{0x8b, 0x41, 0x08, 0xc3}, "int f();")
	cfg.ObjFormat = "coff"
	cfg.Function.Flags, cfg.Function.Size, cfg.Function.Symbol = "/O2", 4, ""
	v, err := NewVariants(cfg, &spaceRunner{})
	if err != nil {
		t.Fatal(err)
	}
	v.Limit = 40 * time.Millisecond
	texts := make([]string, 40)
	for i := range texts {
		texts[i] = "// right\n"
	}
	texts[13] = "// endless\n"
	got, err := v.Compile(context.Background(), cfg.Function, texts)
	have := map[int]bool{}
	for _, x := range got {
		have[x.Index] = true
	}
	if err != nil || have[13] || len(got) < 35 || !have[0] || !have[39] {
		t.Errorf("%d compiled (%v), want all but the endless one's group", len(got), err)
	}
	// Once runs have been timed the limit follows them, however long Limit is. How long the runs above took depends on
	// the machine, so the time is set here.
	if v.typical <= 0 {
		t.Error("no run was timed")
	}
	for typical, want := range map[time.Duration]time.Duration{
		time.Millisecond:       1500 * time.Millisecond,
		200 * time.Millisecond: 2400 * time.Millisecond,
	} {
		if v.Limit, v.typical = time.Hour, typical; v.limit() != want {
			t.Errorf("with runs of %v a run may take %v, want %v", typical, v.limit(), want)
		}
	}
	v.Limit = 40 * time.Millisecond
	if v.Endless == 0 {
		t.Error("the run stopped at the limit was not counted")
	}
	before := v.Endless
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.Compile(stopped, cfg.Function, []string{"// endless\n"}); err == nil {
		t.Error("a stopped run gave no error")
	}
	if v.Endless != before {
		t.Errorf("a run its caller stopped was counted as endless: %d, was %d", v.Endless, before)
	}
}

func TestAnUnusableCompilerStopsTheVariants(t *testing.T) {
	cfg := workspace(t, []byte{0xc3}, "int f();")
	cfg.ObjFormat, cfg.CompilerDir = "coff", ""
	v, err := NewVariants(cfg, &spaceRunner{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Compile(context.Background(), cfg.Function, []string{"int f();"}); err == nil {
		t.Error("no error without a compiler directory")
	}
}

// oneRunner is a compiler without namespaces: it gets one spelling at a time and writes OMF.
type oneRunner struct{ runs int }

func (r *oneRunner) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	r.runs++
	src, err := os.ReadFile(args[len(args)-1])
	if err != nil {
		return nil, err
	}
	if strings.Contains(string(src), "namespace") || strings.Contains(string(src), "broken") {
		return []byte("Error variants.cpp 1: Declaration syntax error\n"), fmt.Errorf("exit status 1")
	}
	code := []byte{0x8b, 0x41, 0x0c, 0xc3}
	if strings.Contains(string(src), "right") {
		code[2] = 0x08
	}
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "-o"); ok {
			return nil, os.WriteFile(p, x86fixture.OMF([]x86fixture.Func{{Name: "@fn_00401000$qv", Code: code}}), 0o600)
		}
	}
	return nil, fmt.Errorf("no -o argument")
}

func TestACompilerWithoutNamespacesGetsOneSpellingAtATime(t *testing.T) {
	cfg := workspace(t, []byte{0x8b, 0x41, 0x08, 0xc3}, "int f();")
	cfg.Function.Size, cfg.Function.Symbol = 4, "fn_00401000"
	run := &oneRunner{}
	v, err := NewVariants(cfg, run)
	if err != nil || v.Batch != 1 {
		t.Fatalf("batch %d, %v", v.Batch, err)
	}
	got, err := v.Compile(context.Background(), cfg.Function, []string{"// wrong\n", "// broken\n", "// right\n"})
	if err != nil || len(got) != 2 || run.runs != 3 || v.Judge(cfg.Function, got[0]).Same || !v.Judge(cfg.Function, got[1]).Same || got[1].Index != 2 {
		t.Errorf("%d compiled in %d runs (%v)", len(got), run.runs, err)
	}
}

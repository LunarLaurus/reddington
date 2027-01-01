package gate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reddington/internal/adapters/x86/x86fixture"
	"regexp"
	"strings"
	"testing"
)

// manyStub stands in for wine running a batch file of one or many compiles. What a source gives is said by its name:
// "fail" exits with an error, "none" writes no object, "other" writes other code, and any other writes the function.
type manyStub struct {
	t *testing.T
	// runs holds the sources of each run, in order.
	runs [][]string
}

func (s *manyStub) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	raw, err := os.ReadFile(unwine(args[0]))
	if err != nil {
		return nil, err
	}
	var sources []string
	var last error
	for _, line := range strings.Split(string(raw), "\r\n") {
		if status, ok := strings.CutSuffix(line, " echo %ERRORLEVEL%"); ok {
			code := "0\r\n"
			if last != nil {
				code = "2\r\n"
			}
			if err := os.WriteFile(unwine(strings.Trim(strings.TrimPrefix(status, ">"), `"`)), []byte(code), 0o600); err != nil {
				return nil, err
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "@echo") || strings.HasPrefix(line, "set ") ||
			strings.HasPrefix(line, "if ") || x86fixture.IsPreprocessLine(line) || strings.HasPrefix(line, "exit ") {
			continue
		}
		words := batchWords(line)
		source := words[len(words)-1]
		sources = append(sources, source)
		last = nil
		if strings.HasPrefix(source, "fail") {
			last = errors.New("exit status 2")
			continue
		}
		if strings.HasPrefix(source, "none") {
			continue
		}
		code := body
		if strings.HasPrefix(source, "other") {
			code = otherBit
		}
		for _, w := range words {
			for _, p := range []string{"-o", "/Fo"} {
				if strings.HasPrefix(w, p) {
					if err := os.WriteFile(unwine(strings.TrimPrefix(w, p)), omfWith(code), 0o600); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	s.runs = append(s.runs, sources)
	if len(sources) == 1 {
		return []byte("Error " + sources[0]), last
	}
	return nil, nil
}

// manyList writes one source for each name and returns the list of functions.
func manyList(t *testing.T, cfg Config, names ...string) []Function {
	t.Helper()
	var list []Function
	for _, name := range names {
		if err := os.WriteFile(name+".cpp", []byte("int f() { return 0; }"), 0o600); err != nil {
			t.Fatal(err)
		}
		fn := cfg.Function
		fn.Name, fn.Source = name, name+".cpp"
		if name == "refused" {
			fn.Flags = "-B"
		}
		list = append(list, fn)
	}
	return list
}

// scratchName is the part of a path that is another each run.
var scratchName = regexp.MustCompile(`\.x86gate-\d+`)

func outcomes(results []Result) []string {
	var out []string
	for _, r := range results {
		line := fmt.Sprintf("%s same=%v resolved=%d masked=%d reason=%q err=%v", r.Function.Name, r.Verdict.Same,
			r.Verdict.Resolved, r.Verdict.Masked, r.Verdict.Reason, r.Err)
		out = append(out, scratchName.ReplaceAllString(line, ".x86gate-N"))
	}
	return out
}

func TestABatchGivesWhatSingleCompilesGive(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	cfg.Runner = "wine"
	withProgramFile(t, cfg)
	list := manyList(t, cfg, "good", "other", "fail", "none", "refused", "last")

	alone := outcomes(RunAll(context.Background(), cfg, list, 1, &manyStub{t: t}))
	cfg.Batch = DefaultBatch
	stub := &manyStub{t: t}
	sessions, objects := Batches()
	got := outcomes(RunAll(context.Background(), cfg, list, 1, stub))

	if len(got) != len(alone) {
		t.Fatalf("%d results, want %d", len(got), len(alone))
	}
	for i := range got {
		if got[i] != alone[i] {
			t.Errorf("batched: %s\n  alone: %s", got[i], alone[i])
		}
	}
	// One batch of the five that may be compiled, then the two without an object again, each alone.
	want := "[[good.cpp other.cpp fail.cpp none.cpp last.cpp] [fail.cpp] [none.cpp]]"
	if ran := fmt.Sprint(stub.runs); ran != want {
		t.Errorf("runs %s, want %s", ran, want)
	}
	if s, o := Batches(); s-sessions != 1 || o-objects != 3 {
		t.Errorf("%d sessions gave %d objects, want 1 and 3", s-sessions, o-objects)
	}
}

func TestAListIsCutIntoBatchesAndReadAgainForEach(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	cfg.Runner, cfg.Batch = "wine", 2
	withProgramFile(t, cfg)
	list := manyList(t, cfg, "a", "b", "c", "d")
	stub := &manyStub{t: t}
	// The first batch is followed by a change to the tree that the scan refuses.
	run := argsRunner(func(ctx context.Context, name string, args []string) ([]byte, error) {
		out, err := stub.Run(ctx, name, args)
		if werr := os.WriteFile("late.h", []byte("#pragma comment(lib, \"x\")\n"), 0o600); werr != nil {
			return nil, werr
		}
		return out, err
	})
	results := RunAll(context.Background(), cfg, list, 1, run)
	var refused *RefusedError
	for i, r := range results {
		if i < 2 && r.Err == nil && r.Verdict.Same {
			continue
		}
		if i >= 2 && errors.As(r.Err, &refused) {
			continue
		}
		t.Errorf("%s: same=%v err=%v", r.Function.Name, r.Verdict.Same, r.Err)
	}
	if len(stub.runs) != 1 {
		t.Errorf("runs %v, want the first batch alone", stub.runs)
	}
}

type argsRunner func(ctx context.Context, name string, args []string) ([]byte, error)

func (f argsRunner) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	return f(ctx, name, args)
}

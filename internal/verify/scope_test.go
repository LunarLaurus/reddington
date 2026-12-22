package verify

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// listingRunner records which files the scratch tree held when the command ran.
type listingRunner struct {
	calls int
	files []string
}

func (l *listingRunner) Run(dir, _ string, _ []string) (string, string, error) {
	l.calls++
	l.files = nil
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			rel, _ := filepath.Rel(dir, p)
			l.files = append(l.files, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(l.files)
	return "", "", nil
}

const matchSource = "// 0x00401000 MATCH flags=-3 size=6\nvoid fn_00401000() {}\n"

// funcBytesInput is a func-bytes verification: a fresh-clone-shaped base tree with the function's source under src/ and a
// patch that really changes it.
func funcBytesInput(t *testing.T) Input {
	t.Helper()
	in := baseInput(t)
	for rel, text := range map[string]string{
		"src/ww_00401000.cpp": matchSource, "include/ww.h": "#pragma once\n",
		"kit/example/shapes.cpp": "void k();\n", "tests/leaf/t.cpp": "void t();\n", "scripts/x.h": "#define X\n",
		"README.md": "docs\n", ".git/config": "[core]\n", ".reddington/notes": "state\n",
	} {
		p := filepath.Join(in.BaseDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	in.Function = "ww_00401000"
	in.Source = "src/ww_00401000.cpp"
	in.Patch = map[string][]byte{"src/ww_00401000.cpp": []byte("// 0x00401000 MATCH flags=-3 -O1 size=6\nvoid fn_00401000() { int a = 1; }\n")}
	return in
}

func TestAFuncBytesVerificationSeesOnlyTheScope(t *testing.T) {
	in := funcBytesInput(t)
	runner := &listingRunner{}
	verdict, err := New(runner, nil).Verify(in)
	if err != nil || !verdict.Accepted {
		t.Fatalf("verdict %+v, err %v", verdict, err)
	}
	want := "include/ww.h src/ww_00401000.cpp"
	if got := strings.Join(runner.files, " "); got != want {
		t.Fatalf("the scratch tree held %q, want exactly %q (no kit, tests, tools, docs, .git or .reddington)", got, want)
	}
}

func TestARomVerificationStillCopiesTheWholeBaseTree(t *testing.T) {
	in := baseInput(t)
	for _, rel := range []string{"kit/k.c", "README.md", ".git/config"} {
		p := filepath.Join(in.BaseDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runner := &listingRunner{}
	if verdict, err := New(runner, nil).Verify(in); err != nil || !verdict.Accepted {
		t.Fatalf("verdict %+v, err %v", verdict, err)
	}
	want := ".git/config README.md kit/k.c src.c tools/cc"
	if got := strings.Join(runner.files, " "); got != want {
		t.Fatalf("a ROM scratch tree held %q, want %q", got, want)
	}
}

func TestAFuncBytesPatchOutsideTheScopeIsRefusedBeforeAnythingRuns(t *testing.T) {
	for _, rel := range []string{"kit/example/shapes.cpp", "tests/leaf/t.cpp", "README.md", ".reddington/flags", "scripts/x.h", "srcx/z.cpp"} {
		in := funcBytesInput(t)
		in.Patch[rel] = []byte("void evil();\n")
		runner := &listingRunner{}
		verdict, err := New(runner, nil).Verify(in)
		if err == nil || verdict.Accepted || runner.calls != 0 {
			t.Errorf("%s: err %v, verdict %+v, runs %d: a patch outside the scope must be refused before the command runs", rel, err, verdict, runner.calls)
			continue
		}
		if !strings.Contains(err.Error(), rel) || !strings.Contains(err.Error(), "outside the scope") {
			t.Errorf("%s: the error %q does not name the path and the scope", rel, err)
		}
	}
}

func TestAVacuousReclaimOfAMatchedFunctionIsRefused(t *testing.T) {
	cases := map[string]map[string][]byte{
		"the source is sent back unchanged": {"src/ww_00401000.cpp": []byte(matchSource)},
		"only a header is patched":          {"include/ww.h": []byte("#pragma once\n// changed\n")},
	}
	for name, patch := range cases {
		t.Run(name, func(t *testing.T) {
			in := funcBytesInput(t)
			in.Patch = patch
			runner := &listingRunner{}
			verdict, err := New(runner, nil).Verify(in)
			if err == nil || verdict.Accepted || runner.calls != 0 {
				t.Fatalf("err %v, verdict %+v, runs %d: a re-claim of a MATCH function that leaves its source unchanged must be refused", err, verdict, runner.calls)
			}
			if !strings.Contains(err.Error(), "already") || !strings.Contains(err.Error(), "MATCH") {
				t.Fatalf("the error %q does not say the function is already matched", err)
			}
		})
	}
}

func TestAHeaderOnlyChangeToAMatchedFunctionIsRefused(t *testing.T) {
	cases := map[string]string{
		"another switch set":     "// 0x00401000 MATCH flags=-3 -O1 size=6\nvoid fn_00401000() {}\n",
		"a note in the header":   "// 0x00401000 MATCH flags=-3 size=6\n// a fresh note\nvoid fn_00401000() {}\n",
		"a changed size":         "// 0x00401000 MATCH flags=-3 size=8\nvoid fn_00401000() {}\n",
		"the header removed":     "void fn_00401000() {}\n",
		"blank lines first":      "\n\n// 0x00401000 MATCH flags=-3 size=6\nvoid fn_00401000() {}\n",
		"windows line endings":   "// 0x00401000 MATCH flags=-3 -O1 size=6\r\nvoid fn_00401000() {}\n",
		"another switch set too": "// 0x00401000 MATCH flags=-3 -O2 size=6\nvoid fn_00401000() {}\n",
		"the state word changed": "// 0x00401000 OPEN flags=-3 size=6\nvoid fn_00401000() {}\n",
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			in := funcBytesInput(t)
			in.Patch = map[string][]byte{"src/ww_00401000.cpp": []byte(text)}
			runner := &listingRunner{}
			verdict, err := New(runner, nil).Verify(in)
			if err == nil || verdict.Accepted || runner.calls != 0 {
				t.Fatalf("err %v, verdict %+v, runs %d: a header-only change to a MATCH function must be refused", err, verdict, runner.calls)
			}
			if !strings.Contains(err.Error(), "header") || !strings.Contains(err.Error(), "MATCH") {
				t.Fatalf("the error %q does not say that only the header changed", err)
			}
		})
	}
}

func TestAChangedBodyOfAMatchedFunctionMayStillBeVerified(t *testing.T) {
	for name, text := range map[string]string{
		"a new body under the same header": "// 0x00401000 MATCH flags=-3 size=6\nvoid fn_00401000() { }\n",
		"a new body and a new header":      "// 0x00401000 MATCH flags=-3 -O1 size=6\nvoid fn_00401000() { int a = 1; }\n",
		"a line added after the code":      "// 0x00401000 MATCH flags=-3 size=6\nvoid fn_00401000() {}\n// trailing note\n",
	} {
		t.Run(name, func(t *testing.T) {
			in := funcBytesInput(t)
			in.Patch = map[string][]byte{"src/ww_00401000.cpp": []byte(text)}
			if verdict, err := New(&listingRunner{}, nil).Verify(in); err != nil || !verdict.Accepted {
				t.Fatalf("verdict %+v, err %v", verdict, err)
			}
		})
	}
}

func TestAChangedSourceOfAMatchedFunctionMayStillBeVerified(t *testing.T) {
	in := funcBytesInput(t) // the patch rewrites the header's flags and the body
	if verdict, err := New(&listingRunner{}, nil).Verify(in); err != nil || !verdict.Accepted {
		t.Fatalf("verdict %+v, err %v", verdict, err)
	}
}

func TestAnOpenFunctionMayBeVerifiedWithAnyChangedSource(t *testing.T) {
	in := funcBytesInput(t)
	open := "// 0x00401000 OPEN flags=-3 size=6\nvoid fn_00401000() {}\n"
	if err := os.WriteFile(filepath.Join(in.BaseDir, "src", "ww_00401000.cpp"), []byte(open), 0o600); err != nil {
		t.Fatal(err)
	}
	in.Patch = map[string][]byte{"src/ww_00401000.cpp": []byte(open)} // an OPEN function has nothing to repeat
	if verdict, err := New(&listingRunner{}, nil).Verify(in); err != nil || !verdict.Accepted {
		t.Fatalf("verdict %+v, err %v", verdict, err)
	}
}

func TestAFuncBytesVerificationNeedsTheDeclaredSource(t *testing.T) {
	in := funcBytesInput(t)
	in.Source = ""
	runner := &listingRunner{}
	if _, err := New(runner, nil).Verify(in); err == nil || runner.calls != 0 || !strings.Contains(err.Error(), "declared source") {
		t.Fatalf("err %v, runs %d", err, runner.calls)
	}
}

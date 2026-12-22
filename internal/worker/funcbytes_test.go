package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/engine"
)

// fakeRunner stands in for the pinned gate command. It records what it was given, reads the scratch tree while it
// still exists, and answers with a fixed exit code.
type fakeRunner struct {
	exit int
	// output is what the command printed.
	output string
	err    error
	calls  int
	argv   []string
	dir    string
	files  map[string]string
}

func (f *fakeRunner) Run(_ context.Context, dir string, argv []string) (int, string, error) {
	f.calls++
	f.argv = append([]string(nil), argv...)
	f.dir = dir
	f.files = map[string]string{}
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, path)
		data, _ := os.ReadFile(path)
		f.files[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	return f.exit, f.output, f.err
}

func newScorer(r CommandRunner) FuncBytesScorer {
	return FuncBytesScorer{
		Command: "reddington-x86gate --target {target} --function {function} --compiler-dir {compiler_dir}",
		Values: map[string]string{
			"function": "ww_0044081d", "target": "/t/WIDGET.EXE", "compiler_dir": "/c/BC45",
		},
		Runner: r,
	}
}

func candidate(files map[string]string) engine.Candidate {
	out := map[string][]byte{}
	for path, body := range files {
		out[path] = []byte(body)
	}
	return engine.Candidate{Name: "flags:-O1", Kind: "flags", Files: out}
}

func score(t *testing.T, r *fakeRunner) (engine.Outcome, error) {
	t.Helper()
	base := map[string][]byte{"src/ww_0044081d.cpp": []byte("base"), "include/a.h": []byte("hdr")}
	c := candidate(map[string]string{"src/ww_0044081d.cpp": "changed"})
	return newScorer(r).Score(context.Background(), "key1", base, c)
}

func TestExitZeroIsAMatch(t *testing.T) {
	out, err := score(t, &fakeRunner{exit: 0})
	if err != nil || out.Outcome != "match" || out.BuildError {
		t.Fatalf("exit 0: outcome %+v err %v, want a match", out, err)
	}
}

func TestExitOneIsNotAMatch(t *testing.T) {
	out, err := score(t, &fakeRunner{exit: 1})
	if err != nil || out.Outcome == "match" || out.BuildError {
		t.Fatalf("exit 1: outcome %+v err %v, want a scored non-match", out, err)
	}
}

func TestAMismatchScoresByItsPackedDistanceTuple(t *testing.T) {
	cases := []struct {
		name   string
		output string
		want   int
	}{
		{"bytes only", "DIFFERENT byte 3 (address 0x00401003) differs; DISTANCE order=0 size=0 slots=0 regs_local=0 regs_eval=0 bytes=4\n",
			gate.Distance{Bytes: 4}.Packed()},
		{"a register row ranks above bytes", "DIFFERENT byte 3 (address 0x00401003) differs; DISTANCE order=0 size=0 slots=0 regs_local=0 regs_eval=1 bytes=1\n",
			gate.Distance{RegsEval: 1, Bytes: 1}.Packed()},
		{"a size mismatch still has a distance", "DIFFERENT size differs: the object's function \"f\" is 264 bytes, declared 263; DISTANCE order=1 size=1 slots=0 regs_local=0 regs_eval=0 bytes=0\n",
			gate.Distance{Order: 1, Size: 1}.Packed()},
		{"only the first DIFFERENT line is read", "\nDIFFERENT x; DISTANCE order=2 size=0 slots=0 regs_local=0 regs_eval=0 bytes=0\nDIFFERENT y; DISTANCE order=9 size=9 slots=9 regs_local=9 regs_eval=9 bytes=9\n",
			gate.Distance{Order: 2}.Packed()},
		{"wine noise ahead of the line is skipped", "wine: cannot find L\"C:\\\\windows\\\\system32\\\\rundll32.exe\"\nfixme:ntdll:NtQuerySystemInformation info_class SYSTEM_PERFORMANCE_INFORMATION\nDIFFERENT x; DISTANCE order=1 size=0 slots=0 regs_local=0 regs_eval=0 bytes=2\n",
			gate.Distance{Order: 1, Bytes: 2}.Packed()},
		{"a distance on a line that is not a DIFFERENT line is ignored", "note: DISTANCE order=0 size=0 slots=0 regs_local=0 regs_eval=0 bytes=1\n", unknownDistance},
		{"an all-zero distance on a non-match is not a match", "DIFFERENT fixup at 0x00401004 to \"g\": expected address 0x00402000; DISTANCE order=0 size=0 slots=0 regs_local=0 regs_eval=0 bytes=0\n", 1},
		{"no distance ranks worst", "DIFFERENT byte 3 (address 0x00401003) differs\n", unknownDistance},
		{"an empty output ranks worst", "", unknownDistance},
		{"a malformed distance ranks worst", "DIFFERENT x; DISTANCE order=x size=0 slots=0 regs_local=0 regs_eval=0 bytes=0\n", unknownDistance},
		{"a distance with a missing field ranks worst", "DIFFERENT x; DISTANCE order=1 size=0\n", unknownDistance},
	}
	for _, tc := range cases {
		out, err := score(t, &fakeRunner{exit: 1, output: tc.output})
		if err != nil || out.Outcome != "scored" || out.Score != tc.want {
			t.Errorf("%s: outcome %+v err %v, want a scored non-match with score %d", tc.name, out, err, tc.want)
		}
	}
}

func TestAnUnreadableDistanceNeverBeatsAReadableOne(t *testing.T) {
	worst := gate.Distance{Order: 5000, Size: 5000, Slots: 5000, RegsLocal: 5000, RegsEval: 5000, Bytes: 5000}
	if worst.Packed() >= unknownDistance {
		t.Fatalf("the largest packed distance %d must stay below the unreadable score %d", worst.Packed(), unknownDistance)
	}
}

func TestAMatchScoresZero(t *testing.T) {
	out, err := score(t, &fakeRunner{exit: 0, output: "SAME 10 bytes at 0x00401000 (resolved 0, masked 0)\n"})
	if err != nil || out.Outcome != "match" || out.Score != 0 {
		t.Fatalf("outcome %+v err %v, want a match with distance 0", out, err)
	}
}

func TestExitTwoIsABuildError(t *testing.T) {
	out, err := score(t, &fakeRunner{exit: 2})
	if err != nil || !out.BuildError || out.Outcome == "match" {
		t.Fatalf("exit 2: outcome %+v err %v, want a build error", out, err)
	}
}

func TestExitThreeFailsTheRunAndMakesNoRow(t *testing.T) {
	_, err := score(t, &fakeRunner{exit: 3})
	if err == nil {
		t.Fatal("exit 3 (bad arguments or files) produced a row instead of an error")
	}
}

func TestAnUnknownExitCodeIsAnError(t *testing.T) {
	if _, err := score(t, &fakeRunner{exit: 9}); err == nil {
		t.Fatal("exit 9 was accepted")
	}
}

func TestARunnerFailureIsAnError(t *testing.T) {
	if _, err := score(t, &fakeRunner{err: errors.New("cannot start")}); err == nil {
		t.Fatal("a runner failure produced a row")
	}
}

func TestTheCommandIsExpandedAndRunInAScratchTreeHoldingBaseWithTheCandidateOverlaid(t *testing.T) {
	r := &fakeRunner{exit: 0}
	if _, err := score(t, r); err != nil {
		t.Fatal(err)
	}
	want := []string{"reddington-x86gate", "--target", "/t/WIDGET.EXE", "--function", "ww_0044081d",
		"--compiler-dir", "/c/BC45"}
	if strings.Join(r.argv, " ") != strings.Join(want, " ") {
		t.Fatalf("argv = %v, want %v", r.argv, want)
	}
	if r.files["src/ww_0044081d.cpp"] != "changed" || r.files["include/a.h"] != "hdr" || len(r.files) != 2 {
		t.Fatalf("scratch tree = %v, want the candidate over the base", r.files)
	}
	if _, err := os.Stat(r.dir); !os.IsNotExist(err) {
		t.Fatalf("scratch tree %s was not removed (stat err %v)", r.dir, err)
	}
}

func TestACandidatePathOutsideTheTreeIsRefusedBeforeAnythingRuns(t *testing.T) {
	for _, path := range []string{"../x.cpp", "/abs.cpp", "a/../../x.cpp", `C:\x.cpp`, ""} {
		r := &fakeRunner{}
		base := map[string][]byte{"src/a.cpp": []byte("b")}
		c := candidate(map[string]string{path: "x"})
		if _, err := newScorer(r).Score(context.Background(), "k", base, c); err == nil || r.calls != 0 {
			t.Fatalf("path %q: err %v, runner calls %d, want a refusal and no run", path, err, r.calls)
		}
	}
}

func TestAMissingPlaceholderValueIsAnErrorAndNothingRuns(t *testing.T) {
	r := &fakeRunner{}
	s := newScorer(r)
	delete(s.Values, "compiler_dir")
	if _, err := s.Score(context.Background(), "k", map[string][]byte{"a.cpp": []byte("b")},
		candidate(map[string]string{"a.cpp": "c"})); err == nil || r.calls != 0 {
		t.Fatalf("err %v, calls %d, want an error and no run", err, r.calls)
	}
}

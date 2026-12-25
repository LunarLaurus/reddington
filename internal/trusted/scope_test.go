package trusted

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheDeclaredSourceComesFromThePinnedListNotFromTheSubmission(t *testing.T) {
	dir, run, target := funcBytesSetup(t)
	runner := &recordingRunner{}
	_, err := run(runner, &FuncBytes{Function: "ww_9", Target: target, FunctionsFile: filepath.Join(dir, "functions.toml"), Symbols: filepath.Join(dir, "s.toml")})
	if err == nil || !strings.Contains(err.Error(), "ww_9") || len(runner.commands) != 0 {
		t.Fatalf("err = %v, commands %v: a function the pinned list does not name must be refused before the gate", err, runner.commands)
	}
}

func TestAListThatIsNotTheServedOneIsRefused(t *testing.T) {
	dir, run, target := funcBytesSetup(t)
	runData := served(t, dir) // the manifest the run verified, before the list was swapped
	if err := os.WriteFile(filepath.Join(dir, "functions.toml"), []byte(listText("ww_1", "evil.cpp", 6)), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &recordingRunner{}
	_, err := run(runner, &FuncBytes{Function: "ww_1", Target: target, FunctionsFile: filepath.Join(dir, "functions.toml"), Symbols: filepath.Join(dir, "s.toml"),
		RunData: runData})
	if err == nil || !strings.Contains(err.Error(), "the coordinator serves") || len(runner.commands) != 0 {
		t.Fatalf("err = %v, commands %v", err, runner.commands)
	}
}

func TestAPatchOutsideTheScopeIsNotVerifiedOrPublished(t *testing.T) {
	for _, rel := range []string{"kit/k.cpp", "README.md", ".reddington/flags", "tests/t.cpp"} {
		dir, run, target := funcBytesSetupPatch(t, map[string][]byte{"f.cpp": []byte("// 0x1 OPEN\n"), rel: []byte("x")})
		runner := &recordingRunner{}
		sink := &recordingVerifiedSink{}
		_, err := run(runner, &FuncBytes{Function: "ww_1", Target: target, FunctionsFile: filepath.Join(dir, "functions.toml"), Symbols: filepath.Join(dir, "s.toml")}, WithSink(sink))
		if err == nil || !strings.Contains(err.Error(), "outside the scope") || !strings.Contains(err.Error(), rel) {
			t.Errorf("%s: err = %v", rel, err)
		}
		if len(runner.commands) != 0 || len(sink.verified) != 0 {
			t.Errorf("%s: the gate ran (%v) or a claim was published (%v)", rel, runner.commands, sink.verified)
		}
	}
}

package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func targetFile(t *testing.T, content string) (path, sum string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "WIDGET.EXE")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256([]byte(content))
	return path, hex.EncodeToString(s[:])
}

func TestVerifyRefusesATargetThatIsNotPinned(t *testing.T) {
	in := baseInput(t)
	in.VerifyCommand = "gate --target {target}"
	path, sum := targetFile(t, "the real exe")
	other, _ := targetFile(t, "something else")
	in.TargetSHA256 = []string{sum}

	runner := &fakeRunner{}
	in.Target = other
	verdict, err := New(runner, nil).Verify(in)
	if err == nil || verdict.Accepted || runner.calls != 0 || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("verdict %+v, err %v, runner calls %d: want a refusal before the command runs", verdict, err, runner.calls)
	}

	in.Target = path
	verdict, err = New(runner, nil).Verify(in)
	if err != nil || !verdict.Accepted || runner.calls != 1 {
		t.Fatalf("the pinned target: verdict %+v, err %v, calls %d", verdict, err, runner.calls)
	}
}

func TestVerifyRefusesAMissingTarget(t *testing.T) {
	in := baseInput(t)
	in.VerifyCommand = "gate --target {target}"
	in.Target = filepath.Join(t.TempDir(), "gone.exe")
	in.TargetSHA256 = []string{strings.Repeat("a", 64)}
	runner := &fakeRunner{}
	if _, err := New(runner, nil).Verify(in); err == nil || runner.calls != 0 {
		t.Fatalf("err %v, calls %d", err, runner.calls)
	}
}

func TestVerifyWithoutPinsKeepsItsOldBehaviour(t *testing.T) {
	in := baseInput(t)
	runner := &fakeRunner{}
	if verdict, err := New(runner, nil).Verify(in); err != nil || !verdict.Accepted {
		t.Fatalf("verdict %+v, err %v", verdict, err)
	}
}

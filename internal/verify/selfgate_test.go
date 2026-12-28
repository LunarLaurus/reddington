package verify

import (
	"runtime"
	"strings"
	"testing"

	"reddington/internal/selfgate"
)

func TestCommandRunnerRunsTheOwnGate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs /bin/echo")
	}
	defer selfgate.Use("")
	selfgate.Use("/bin/echo")
	t.Setenv("PATH", t.TempDir())
	stdout, stderr, err := CommandRunner{}.Run(t.TempDir(), selfgate.Name+" own-gate", nil)
	if err != nil || strings.TrimSpace(stdout) != "own-gate" {
		t.Errorf("stdout %q, stderr %q, err %v", stdout, stderr, err)
	}
}

package worker

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"reddington/internal/selfgate"
)

func TestExecRunnerRunsTheOwnGate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs /bin/echo")
	}
	defer selfgate.Use("")
	selfgate.Use("/bin/echo")
	t.Setenv("PATH", t.TempDir())
	code, out, err := ExecRunner{}.Run(context.Background(), t.TempDir(), []string{selfgate.Name, "own-gate"})
	if err != nil || code != 0 || strings.TrimSpace(out) != "own-gate" {
		t.Errorf("code %d, out %q, err %v", code, out, err)
	}
}

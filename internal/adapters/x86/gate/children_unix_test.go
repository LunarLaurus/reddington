//go:build !windows

package gate

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAStoppedCompilerTakesItsPassesAlong(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// The command is stopped once the driver has written the pass's process id whole. A stop on a timer can come before
	// that on a loaded host, and leaves nothing to look for.
	go func() {
		for ctx.Err() == nil {
			if raw, err := os.ReadFile(file); err == nil && strings.HasSuffix(string(raw), "\n") { //nolint:gosec // G304: the test's own file
				cancel()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	began := time.Now()
	// A driver that waits for a pass which never ends and which holds the driver's output.
	if _, err := (ExecRunner{}).RunIn(ctx, "", "/bin/sh", []string{"-c", "sleep 60 & echo $! > " + file + "; wait"}, nil); err == nil {
		t.Fatal("no error")
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Fatalf("it waited %v", took)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	for range 50 {
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if syscall.Kill(pid, 0) != nil || err == nil && strings.Contains(string(stat), ") Z ") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("the pass still runs")
}
